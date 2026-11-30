//! The action panel's strike rules: the strike preview before submit; a
//! record takedown that crosses a threshold and its account takedown; the already-taken-down
//! classification and the escalation pair with its `suspensionStart`
//! marker; `needsTakedown`; a refused re-takedown and its retry; and a
//! record reversal that drops a tier, with time served measured from the
//! marker. Strike fixtures are written to the log directly (as XRPC
//! events), so no fixture is a UI threshold event.

use chrono::{DateTime, TimeDelta, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::db::OrderedTx;
use crate::intake::tests::e5_version;
use crate::model::events::{Event, EventType, mod_tool, write_event};
use crate::model::settings::{self, ROLE_ADMIN, Scope, Upsert};
use crate::model::strikes::Thresholds;
use crate::model::subject::Subject;
use crate::ui::strikes::{
    self as rules, ENDED, ESCALATION, NOT_REDUCED, PREVIEW_PATH, REAPPLY, REDUCTION, RETRY_PATH,
    TOOL,
};

const ADMIN: &str = "did:plc:paneladminzaaaaaaaaaaaaa";

fn panel(thresholds: &str) -> PanelConfig {
    PanelConfig {
        thresholds: Thresholds::parse(thresholds).unwrap(),
        ..with_targets()
    }
}

async fn configure(pool: &PgPool) {
    let svc = config_with("postgres://u@h/d", "/k", "")
        .config
        .service
        .did
        .as_str()
        .to_owned();
    for (key, value) in [
        (
            settings::POLICY_LIST,
            json!({"spam": {"name": "spam", "description": "d"}}),
        ),
        (
            settings::SEVERITY_LEVELS,
            json!({
                "minor": {"strikeCount": 1},
                "major": {"strikeCount": 3, "expiryInDays": 90},
                "ban": {"needsTakedown": true}
            }),
        ),
    ] {
        settings::upsert(
            pool,
            crate::model::labeler::PRIMARY,
            &svc,
            ADMIN,
            Role::Admin,
            &Upsert {
                key: key.into(),
                scope: Scope::Instance,
                value,
                description: None,
                manager_role: Some(ROLE_ADMIN.into()),
            },
        )
        .await
        .unwrap();
    }
}

async fn write(pool: &PgPool, ev: &Event) -> i64 {
    let mut tx = OrderedTx::begin(pool).await.unwrap();
    let w = write_event(&mut tx, ev).await.unwrap();
    tx.commit().await.unwrap();
    w.event_id
}

fn post(did: &str, rkey: &str) -> String {
    format!("at://{did}/app.bsky.feed.post/{rkey}")
}

/// A record takedown carrying `strikes` (as sent by XRPC).
async fn struck(pool: &PgPool, did: &str, rkey: &str, strikes: i32, expires: Option<TimeDelta>) {
    let mut ev = Event::new(
        EventType::Takedown,
        Subject::record(&post(did, rkey)).unwrap(),
        OTHER_MOD,
    );
    ev.strike_count = Some(strikes);
    ev.policies = vec!["spam".into()];
    ev.strike_expires_at = expires.map(|d| Utc::now() + d);
    write(pool, &ev).await;
}

/// An account suspension of `hours`, marked as starting `ago` (a
/// replacement cairn's UI sent), or unmarked.
async fn suspended(pool: &PgPool, did: &str, hours: i32, ago: Option<TimeDelta>) -> i64 {
    let mut ev = Event::new(
        EventType::Takedown,
        Subject::account(did).unwrap(),
        OTHER_MOD,
    );
    ev.duration_in_hours = Some(hours);
    if let Some(a) = ago {
        ev.mod_tool = Some(marker_bytes(Utc::now() - a));
    }
    write(pool, &ev).await
}

fn marker_bytes(at: DateTime<Utc>) -> Vec<u8> {
    let v = json!({"name": TOOL, "meta": {
        "suspensionStart": at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)}});
    mod_tool::parse(&v).unwrap().into_bytes()
}

/// `(duration, comment, strike_count, policies, severity, suspensionStart)`
/// of the account events after `after`, in order, with their actions.
async fn account_events(pool: &PgPool, did: &str, after: i64) -> Vec<(String, AccountRow)> {
    type Raw = (
        String,
        Option<i32>,
        Option<String>,
        Option<i32>,
        Option<String>,
        Option<String>,
        Option<Vec<u8>>,
    );
    let raw: Vec<Raw> =
        sqlx::query_as(
            "SELECT action, duration_in_hours, comment, strike_count, policies, severity_level, mod_tool
             FROM moderation_event WHERE subject_did = $1 AND subject_record_path = '' AND id > $2
               AND action <> 'modEventTag'
             ORDER BY id",
        )
        .bind(did)
        .bind(after)
        .fetch_all(pool)
        .await
        .unwrap();
    raw.into_iter()
        .map(|(a, d, c, s, p, sev, tool)| {
            let start = tool.as_deref().and_then(mod_tool::decode).and_then(|t| {
                t.pointer("/meta/suspensionStart")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            });
            (
                a,
                AccountRow {
                    duration: d,
                    comment: c,
                    strikes: s,
                    policies: p,
                    severity: sev,
                    start,
                },
            )
        })
        .collect()
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct AccountRow {
    duration: Option<i32>,
    comment: Option<String>,
    strikes: Option<i32>,
    policies: Option<String>,
    severity: Option<String>,
    start: Option<String>,
}

async fn max_id(pool: &PgPool) -> i64 {
    count(pool, "SELECT coalesce(max(id), 0) FROM moderation_event").await
}

fn script(intake: &crate::intake::tests::FakeIntake, text: &str) {
    let v = json!({"$type": "app.bsky.feed.post", "text": text,
                   "createdAt": "2026-01-01T00:00:00Z"});
    *intake.index.answer.lock().unwrap() = Some(e5_version(&v));
}

async fn take_down(
    e: &Env,
    cookie: &str,
    csrf: &str,
    uri: &str,
    severity: &str,
) -> (u16, String, String) {
    e.post(
        cookie,
        &[
            ("csrf", csrf),
            ("subject", uri),
            ("action", "modEventTakedown"),
            ("policy", "spam"),
            ("severity", severity),
            ("comment", "crossing"),
        ],
    )
    .await
}

async fn preview(e: &Env, cookie: &str, uri: &str, severity: &str) -> String {
    let (status, body) = e
        .get(
            cookie,
            PREVIEW_PATH,
            &[("subject", uri), ("policy", "spam"), ("severity", severity)],
        )
        .await;
    assert_eq!(status, 200, "{body}");
    body
}

async fn marker_of(pool: &PgPool, id: i64) -> String {
    let at: DateTime<Utc> =
        sqlx::query_scalar("SELECT created_at FROM moderation_event WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .unwrap();
    at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

/// The crossing cases: 5 → 6 says so before submit, then writes
/// the record takedown and a 72-hour account takedown with its policy,
/// severity and comment and no strikes (`!suspend`, the target's outbox
/// row); a takedown that crosses nothing writes one event; 72 hours to
/// `Infinity` escalates (the reversal, then a permanent takedown carrying
/// the marker of the replaced suspension); a permanent account writes only
/// the record takedown; `needsTakedown` applies 0 strikes.
#[crate::testing::cairn_test]
async fn a_crossing_takedown_and_its_escalation(pool: PgPool) {
    let (e, intake, _) = env_with(&pool, panel("3:24,6:72,9:Infinity")).await;
    configure(&pool).await;
    let (cookie, csrf) = sign_in(&pool, MODERATOR, Role::Moderator).await;
    for (i, n) in [3, 2].into_iter().enumerate() {
        struck(&pool, AUTHOR, &format!("old{i}"), n, None).await;
    }
    let p1 = post(AUTHOR, "p1");
    // The takedown form asks for the preview as its pickers change.
    let page = e.screen(&cookie, &p1).await;
    let td = form(&page, "action-takedown");
    assert!(
        td.contains(&format!("hx-get=\"{PREVIEW_PATH}?subject=")),
        "{td}"
    );
    assert!(!page.contains("<script>"), "no inline script");
    let said = preview(&e, &cookie, &p1, "minor").await;
    assert!(
        said.contains("6 total strikes - the account will be suspended for 72 hours"),
        "{said}"
    );
    assert!(said.contains("taken down for 72 hours"), "{said}");
    assert_eq!(
        preview(&e, &cookie, &p1, "").await.trim(),
        "",
        "no severity"
    );

    let before = max_id(&pool).await;
    script(&intake, "p1");
    let (status, _, body) = take_down(&e, &cookie, &csrf, &p1, "minor").await;
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains("The threshold's account takedown: event"),
        "{body}"
    );
    let record: (Option<i32>, String) = sqlx::query_as(
        "SELECT strike_count, policies FROM moderation_event
         WHERE subject_record_path = 'app.bsky.feed.post/p1' AND action = 'modEventTakedown'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(record, (Some(1), "spam".to_owned()));
    let acct = account_events(&pool, AUTHOR, before).await;
    assert_eq!(
        acct,
        [(
            "modEventTakedown".to_owned(),
            AccountRow {
                duration: Some(72),
                comment: Some("crossing".into()),
                strikes: None,
                policies: Some("spam".into()),
                severity: Some("minor".into()),
                start: None,
            }
        )]
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM label WHERE val = '!suspend' AND NOT neg"
        )
        .await,
        1
    );
    assert_eq!(
        count(
            &pool,
            &format!("SELECT count(*) FROM enforcement_outbox WHERE kind = 'account' AND did = '{AUTHOR}'")
        )
        .await,
        1,
        "the target's row, in any mode"
    );
    let suspension: i64 = sqlx::query_scalar(
        "SELECT max(id) FROM moderation_event WHERE subject_did = $1 AND subject_record_path = ''
           AND action = 'modEventTakedown'",
    )
    .bind(AUTHOR)
    .fetch_one(&pool)
    .await
    .unwrap();

    // 6 → 7 crosses nothing: one event, back to the screen.
    let before = max_id(&pool).await;
    script(&intake, "p2");
    let (status, _, body) = take_down(&e, &cookie, &csrf, &post(AUTHOR, "p2"), "minor").await;
    assert_eq!(status, 303, "{body}");
    assert!(account_events(&pool, AUTHOR, before).await.is_empty());

    // 7 → 10 crosses Infinity on a 72-hour suspension: escalated.
    let p3 = post(AUTHOR, "p3");
    let said = preview(&e, &cookie, &p3, "major").await;
    assert!(said.contains("will be escalated"), "{said}");
    let before = max_id(&pool).await;
    script(&intake, "p3");
    let (status, _, body) = take_down(&e, &cookie, &csrf, &p3, "major").await;
    assert_eq!(status, 200, "{body}");
    let acct = account_events(&pool, AUTHOR, before).await;
    assert_eq!(acct.len(), 2, "{acct:?}");
    assert_eq!(acct[0].0, "modEventReverseTakedown");
    assert_eq!(acct[0].1.comment.as_deref(), Some(ESCALATION));
    assert_eq!(acct[1].0, "modEventTakedown");
    assert_eq!(acct[1].1.duration, None, "permanent");
    assert_eq!(acct[1].1.strikes, None);
    assert_eq!(
        acct[1].1.start.as_deref(),
        Some(marker_of(&pool, suspension).await.as_str()),
        "the replaced suspension's start"
    );
    let notes: Vec<Value> = sqlx::query_scalar(
        "SELECT target FROM inbox_notification WHERE recipient_did = $1 ORDER BY id",
    )
    .bind(AUTHOR)
    .fetch_all(&pool)
    .await
    .unwrap();
    let kinds: Vec<String> = notes
        .iter()
        .filter_map(|t| t["actionType"].as_str().map(str::to_owned))
        .collect();
    assert!(
        kinds.ends_with(&["accountRestored".to_owned(), "accountTakedown".to_owned()]),
        "{kinds:?}"
    );

    // Permanently taken down: needsTakedown writes only the record takedown.
    let p4 = post(AUTHOR, "p4");
    let said = preview(&e, &cookie, &p4, "ban").await;
    assert!(said.contains("already permanently taken down"), "{said}");
    let before = max_id(&pool).await;
    script(&intake, "p4");
    let (status, _, body) = take_down(&e, &cookie, &csrf, &p4, "ban").await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("already permanently taken down"), "{body}");
    assert!(account_events(&pool, AUTHOR, before).await.is_empty());
    let n: Option<i32> = sqlx::query_scalar(
        "SELECT strike_count FROM moderation_event
         WHERE subject_record_path = 'app.bsky.feed.post/p4' AND action = 'modEventTakedown'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(n, Some(0), "needsTakedown applies no strikes");
}

/// `needsTakedown` on an account in good standing: 0 strikes and a
/// permanent account takedown. A suspension ended but not yet reversed (the
/// timed reverser held) is classified as a suspension and escalated.
#[crate::testing::cairn_test]
async fn needs_takedown_and_an_unreversed_suspension(pool: PgPool) {
    let (e, intake, _) = env_with(&pool, panel("3:24,6:72")).await;
    configure(&pool).await;
    let (cookie, csrf) = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let before = max_id(&pool).await;
    script(&intake, "b1");
    let (status, _, body) = take_down(&e, &cookie, &csrf, &post(AUTHOR, "b1"), "ban").await;
    assert_eq!(status, 200, "{body}");
    let acct = account_events(&pool, AUTHOR, before).await;
    assert_eq!(acct.len(), 1);
    assert_eq!((acct[0].1.duration, acct[0].1.strikes), (None, None));

    // Another author: a 24-hour suspension whose end has passed, unreversed.
    let other = "did:plc:heldauthorzaaaaaaaaaaaaa";
    struck(&pool, other, "h0", 3, None).await;
    let first = suspended(&pool, other, 24, None).await;
    sqlx::query(
        "UPDATE moderation_subject_status SET suspend_until = clock_timestamp() - interval '1 hour'
         WHERE did = $1 AND record_path = ''",
    )
    .bind(other)
    .execute(&pool)
    .await
    .unwrap();
    let before = max_id(&pool).await;
    script(&intake, "h1");
    let (status, _, body) = take_down(&e, &cookie, &csrf, &post(other, "h1"), "major").await;
    assert_eq!(status, 200, "{body}");
    let acct = account_events(&pool, other, before).await;
    let actions: Vec<&str> = acct.iter().map(|(a, _)| a.as_str()).collect();
    assert_eq!(actions, ["modEventReverseTakedown", "modEventTakedown"]);
    assert_eq!(acct[1].1.duration, Some(72));
    assert_eq!(
        acct[1].1.start.as_deref(),
        Some(marker_of(&pool, first).await.as_str())
    );
}

/// An emitter that refuses its `n`th event and passes the rest to the
/// service layer.
struct RefuseNth<'a> {
    inner: rules::UiEmitter<'a>,
    n: usize,
    seen: std::sync::atomic::AtomicUsize,
}

impl rules::Emit for RefuseNth<'_> {
    async fn emit_one(&self, ev: Event) -> Result<i64, crate::error::XrpcError> {
        let i = self.seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        if i == self.n {
            return Err(crate::error::XrpcError::invalid_request(
                "refused for the test",
            ));
        }
        self.inner.emit_one(ev).await
    }
}

/// An escalation whose re-takedown is refused leaves the account restored
/// and says so; the page offers the takedown again as prepared, and the
/// retry writes it with its marker.
#[crate::testing::cairn_test]
async fn a_refused_retakedown_is_offered_again(pool: PgPool) {
    let (e, _, route) = env_with(&pool, panel("3:24,6:72")).await;
    let (cookie, csrf) = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let first = suspended(&pool, AUTHOR, 24, None).await;
    let mut record = Event::new(
        EventType::Takedown,
        Subject::record(&post(AUTHOR, "r1")).unwrap(),
        MODERATOR,
    );
    record.policies = vec!["spam".into()];
    record.comment = Some("again".into());
    let refuse = RefuseNth {
        inner: rules::UiEmitter {
            svc: route.as_ref(),
            role: Role::Moderator.into(),
        },
        n: 2,
        seen: Default::default(),
    };
    let before = max_id(&pool).await;
    let steps = rules::after_record_takedown(
        &pool,
        &refuse,
        &record,
        crate::model::strikes::Hours::Finite(72),
    )
    .await
    .unwrap();
    assert!(steps.failed);
    assert!(
        steps
            .lines
            .iter()
            .any(|l| l.contains("The account is restored")),
        "{:?}",
        steps.lines
    );
    let acct = account_events(&pool, AUTHOR, before).await;
    assert_eq!(acct.len(), 1, "the reversal alone committed");
    let up: bool = sqlx::query_scalar(
        "SELECT NOT takendown FROM moderation_subject_status WHERE did = $1 AND record_path = ''",
    )
    .bind(AUTHOR)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(up, "restored");
    let retry = steps.retry.clone().expect("offered again");
    let page = rules::steps_page(1, &steps, &csrf, "/ui/subject");
    let bytes = axum::body::to_bytes(page.into_body(), usize::MAX)
        .await
        .unwrap();
    let html = unescape(std::str::from_utf8(&bytes).unwrap());
    assert!(html.contains(&format!("action=\"{RETRY_PATH}\"")), "{html}");
    let start = marker_of(&pool, first).await;
    assert!(html.contains(&start), "the marker travels with the retry");
    // The retry, as the form posts it.
    let r = e
        .http
        .post(format!("http://{}{RETRY_PATH}", e.addr))
        .header("cookie", &cookie)
        .form(&[
            ("csrf", csrf.as_str()),
            ("subject", AUTHOR),
            ("duration", "72"),
            ("comment", "again"),
            ("policy", "spam"),
            ("severity", ""),
            ("suspension_start", start.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 303);
    let acct = account_events(&pool, AUTHOR, before).await;
    assert_eq!(acct.len(), 2);
    assert_eq!(acct[1].0, "modEventTakedown");
    assert_eq!(acct[1].1.duration, retry.duration_in_hours);
    assert_eq!(acct[1].1.start.as_deref(), Some(start.as_str()));
}

/// The chain ("3:24,6:72,9:168"): a 168-hour suspension started
/// at t0 = 21 hours ago drops to 72 (51 hours re-applied) and then to 24 (3
/// hours), both measured from t0 through the marker, unchanged by an
/// account comment and an account report with its auto-tag between them.
#[crate::testing::cairn_test]
async fn time_served_follows_the_marker_chain(pool: PgPool) {
    let (e, _, _) = env_with(&pool, panel("3:24,6:72,9:168")).await;
    let (cookie, csrf) = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let did = "did:plc:chainedzaaaaaaaaaaaaaaaa";
    for rkey in ["a", "c", "b"] {
        struck(&pool, did, rkey, 3, None).await;
    }
    let t0 = Utc::now() - TimeDelta::hours(21);
    let mut ev = Event::new(
        EventType::Takedown,
        Subject::account(did).unwrap(),
        OTHER_MOD,
    );
    ev.duration_in_hours = Some(168);
    ev.mod_tool = Some(marker_bytes(t0));
    write(&pool, &ev).await;
    let t0 = t0.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let before = max_id(&pool).await;
    let (_, status, body) = reverse(&e, &cookie, &csrf, &post(did, "c")).await;
    assert_eq!(status, 200, "{body}");
    let acct = account_events(&pool, did, before).await;
    assert_eq!(acct.len(), 2, "{acct:?}");
    assert_eq!(acct[1].1.duration, Some(51));
    assert_eq!(acct[1].1.start.as_deref(), Some(t0.as_str()));
    // Account events between the two reductions.
    let comment = Event::new(
        EventType::Comment,
        Subject::account(did).unwrap(),
        OTHER_MOD,
    );
    write(&pool, &comment).await;
    let mut report = Event::new(
        EventType::Report,
        Subject::account(did).unwrap(),
        REPORTER_DID,
    );
    report.report_type = Some("com.atproto.moderation.defs#reasonSpam".into());
    write(&pool, &report).await;
    let mut tag = Event::new(EventType::Tag, Subject::account(did).unwrap(), OTHER_MOD);
    tag.add_tags = vec!["report:spam".into()];
    write(&pool, &tag).await;
    let before = max_id(&pool).await;
    let (said, status, body) = reverse(&e, &cookie, &csrf, &post(did, "b")).await;
    assert!(said.contains("re-applied for 3 hours"), "{said}");
    assert_eq!(status, 200, "{body}");
    let acct = account_events(&pool, did, before).await;
    let actions: Vec<&str> = acct.iter().map(|(a, _)| a.as_str()).collect();
    assert_eq!(actions, ["modEventReverseTakedown", "modEventTakedown"]);
    assert_eq!(acct[1].1.duration, Some(3));
    assert_eq!(acct[1].1.start.as_deref(), Some(t0.as_str()));
}

/// POST one workspace chunk: `(status, body)`.
async fn workspace(e: &Env, cookie: &str, form: &[(&str, &str)]) -> (u16, String) {
    let r = e
        .http
        .post(format!(
            "http://{}{}",
            e.addr,
            crate::ui::workspace::SUBMIT_PATH
        ))
        .header("cookie", cookie)
        .form(form)
        .send()
        .await
        .unwrap();
    (r.status().as_u16(), unescape(&r.text().await.unwrap()))
}

/// A workspace takedown of two of an
/// author's records at 5 strikes ("3:24,6:72,9:Infinity", "minor" = 1
/// strike) writes the record takedowns in order (6, then 7 active), then
/// one 72-hour account takedown for the crossing, with the record's
/// comment, policy and severity and no strikes, listed as the account's
/// row; a second author's record that crosses nothing writes no account
/// event. A workspace reversal of both records drops the total to 5, below
/// 6: the account reversal, then 24 hours re-applied after time served.
#[crate::testing::cairn_test]
async fn a_workspace_takedown_applies_the_thresholds(pool: PgPool) {
    use crate::ui::workspace::FOLLOW_UP_LEAD;
    let (e, intake, _) = env_with(&pool, panel("3:24,6:72,9:Infinity")).await;
    configure(&pool).await;
    let (cookie, csrf) = sign_in(&pool, MODERATOR, Role::Moderator).await;
    for (i, n) in [3, 2].into_iter().enumerate() {
        struck(&pool, AUTHOR, &format!("old{i}"), n, None).await;
    }
    let other = "did:plc:wsquietzaaaaaaaaaaaaaaaa";
    let (p1, p2, q) = (post(AUTHOR, "w1"), post(AUTHOR, "w2"), post(other, "q"));
    script(&intake, "w");
    let before = max_id(&pool).await;
    let (status, body) = workspace(
        &e,
        &cookie,
        &[
            ("csrf", csrf.as_str()),
            ("action", "modEventTakedown"),
            ("mode", "permanent"),
            ("policy", "spam"),
            ("severity", "minor"),
            ("comment", "batch"),
            ("subject", p1.as_str()),
            ("subject", q.as_str()),
            ("subject", p2.as_str()),
        ],
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains(&format!(
            "{FOLLOW_UP_LEAD} The threshold's account takedown: event"
        )),
        "{body}"
    );
    let strikes: Vec<(String, Option<i32>)> = sqlx::query_as(
        "SELECT subject_record_path, strike_count FROM moderation_event
         WHERE id > $1 AND subject_record_path <> '' AND action = 'modEventTakedown'
         ORDER BY id",
    )
    .bind(before)
    .fetch_all(&pool)
    .await
    .unwrap();
    let mine: Vec<_> = strikes
        .iter()
        .filter(|(p, _)| p.ends_with("/w1") || p.ends_with("/w2"))
        .cloned()
        .collect();
    assert_eq!(
        mine,
        [
            ("app.bsky.feed.post/w1".to_owned(), Some(1)),
            ("app.bsky.feed.post/w2".to_owned(), Some(1))
        ],
        "the author's records in order"
    );
    assert_eq!(rules::live_active(&pool, 1, AUTHOR).await.unwrap(), 7);
    let acct = account_events(&pool, AUTHOR, before).await;
    assert_eq!(
        acct,
        [(
            "modEventTakedown".to_owned(),
            AccountRow {
                duration: Some(72),
                comment: Some("batch".into()),
                strikes: None,
                policies: Some("spam".into()),
                severity: Some("minor".into()),
                start: None,
            }
        )],
        "one account takedown for the group"
    );
    assert!(account_events(&pool, other, before).await.is_empty());

    // Reverse both from the workspace: 7 - 2 = 5, below 6.
    let before = max_id(&pool).await;
    let (status, body) = workspace(
        &e,
        &cookie,
        &[
            ("csrf", csrf.as_str()),
            ("action", "modEventReverseTakedown"),
            ("subject", p1.as_str()),
            ("subject", p2.as_str()),
        ],
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(rules::live_active(&pool, 1, AUTHOR).await.unwrap(), 5);
    let acct = account_events(&pool, AUTHOR, before).await;
    let actions: Vec<&str> = acct.iter().map(|(a, _)| a.as_str()).collect();
    assert_eq!(
        actions,
        ["modEventReverseTakedown", "modEventTakedown"],
        "{body}"
    );
    assert_eq!(acct[0].1.comment.as_deref(), Some(REDUCTION));
    assert_eq!(acct[1].1.comment.as_deref(), Some(REAPPLY));
    assert_eq!(acct[1].1.duration, Some(24));
    assert!(body.contains("The re-applied suspension: event"), "{body}");
}

const REPORTER_DID: &str = "did:plc:chainreporterzaaaaaaaaaa";

/// The reversal panel on `uri`, then its submit: `(preview lines, page)`.
async fn reverse(e: &Env, cookie: &str, csrf: &str, uri: &str) -> (String, u16, String) {
    let page = e.screen(cookie, uri).await;
    let rv = form(&page, "action-reverse").to_owned();
    let (status, _, body) = e
        .post(
            cookie,
            &[
                ("csrf", csrf),
                ("subject", uri),
                ("action", "modEventReverseTakedown"),
            ],
        )
        .await;
    (rv, status, body)
}

/// The strike fields of the reversal of `did`'s post `b`.
async fn reversal_strikes(pool: &PgPool, did: &str) -> (Option<i32>, Option<DateTime<Utc>>) {
    sqlx::query_as(
        "SELECT strike_count, strike_expires_at FROM moderation_event
         WHERE subject_did = $1 AND subject_record_path = 'app.bsky.feed.post/b'
           AND action = 'modEventReverseTakedown'",
    )
    .bind(did)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// The reduction cases ("3:24,6:72"): 6 → 3 strikes on a
/// 72-hour suspension started 10.5 hours ago (the marker of an earlier
/// replacement) re-applies 14 hours; more than 24 served reverses only; an
/// ended suspension and a permanent takedown write no account event;
/// expired strikes are not subtracted again; 90-day strikes are subtracted
/// with the takedown's own expiry.
#[crate::testing::cairn_test]
async fn a_reversal_that_drops_a_tier(pool: PgPool) {
    let (e, _, _) = env_with(&pool, panel("3:24,6:72")).await;
    let (cookie, csrf) = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let cases: [(&str, Option<f64>, &str); 4] = [
        ("did:plc:servedlozaaaaaaaaaaaaaaa", Some(10.5), "reapply"),
        ("did:plc:served3ozaaaaaaaaaaaaaaa", Some(30.0), "served"),
        ("did:plc:endedzaaaaaaaaaaaaaaaaaa", None, "ended"),
        ("did:plc:permanentzaaaaaaaaaaaaaa", None, "permanent"),
    ];
    for (did, served, case) in cases {
        struck(&pool, did, "a", 3, None).await;
        struck(&pool, did, "b", 3, None).await;
        match case {
            "ended" => {}
            "permanent" => {
                let ev = Event::new(
                    EventType::Takedown,
                    Subject::account(did).unwrap(),
                    OTHER_MOD,
                );
                write(&pool, &ev).await;
            }
            _ => {
                let ms = (served.unwrap() * 3_600_000.0) as i64;
                suspended(&pool, did, 72, Some(TimeDelta::milliseconds(ms))).await;
            }
        }
        let uri = post(did, "b");
        let before = max_id(&pool).await;
        let (said, status, body) = reverse(&e, &cookie, &csrf, &uri).await;
        assert!(
            said.contains("removes the takedown's 3 active strikes (6 active now)"),
            "{case}: {said}"
        );
        assert_eq!(status, 200, "{case}: {body}");
        assert_eq!(reversal_strikes(&pool, did).await.0, Some(-3), "{case}");
        let acct = account_events(&pool, did, before).await;
        let actions: Vec<&str> = acct.iter().map(|(a, _)| a.as_str()).collect();
        match case {
            "reapply" => {
                assert!(said.contains("re-applied for 14 hours"), "{said}");
                assert_eq!(actions, ["modEventReverseTakedown", "modEventTakedown"]);
                assert_eq!(acct[0].1.comment.as_deref(), Some(REDUCTION));
                assert_eq!(acct[1].1.comment.as_deref(), Some(REAPPLY));
                assert_eq!(acct[1].1.duration, Some(14));
                assert!(
                    acct[1].1.start.is_some(),
                    "the marker carries the suspension start"
                );
            }
            "served" => {
                assert!(said.contains("already served"), "{said}");
                assert_eq!(actions, ["modEventReverseTakedown"]);
                assert!(body.contains("already served"), "{body}");
            }
            "ended" => {
                assert!(said.contains(ENDED), "{said}");
                assert!(actions.is_empty());
            }
            _ => {
                assert!(said.contains(NOT_REDUCED), "{said}");
                assert!(actions.is_empty());
                assert!(body.contains(NOT_REDUCED), "{body}");
            }
        }
    }

    // Expired strikes: the reversal carries no strike fields and nothing
    // follows; 90-day strikes: −3 with the takedown's own expiry.
    let gone = "did:plc:expiredzaaaaaaaaaaaaaaaa";
    struck(&pool, gone, "a", 3, None).await;
    struck(&pool, gone, "b", 3, Some(TimeDelta::hours(-1))).await;
    suspended(&pool, gone, 24, None).await;
    let before = max_id(&pool).await;
    let (said, status, body) = reverse(&e, &cookie, &csrf, &post(gone, "b")).await;
    assert!(!said.contains("strike-preview"), "{said}");
    assert_eq!(status, 303, "{body}");
    assert_eq!(reversal_strikes(&pool, gone).await, (None, None));
    assert!(account_events(&pool, gone, before).await.is_empty());
    let live = "did:plc:ninetydayzaaaaaaaaaaaaaa";
    struck(&pool, live, "b", 3, Some(TimeDelta::days(90))).await;
    let expires: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT strike_expires_at FROM moderation_event WHERE subject_did = $1 AND strike_count = 3",
    )
    .bind(live)
    .fetch_one(&pool)
    .await
    .unwrap();
    let (_, status, body) = reverse(&e, &cookie, &csrf, &post(live, "b")).await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains(ENDED), "not suspended: {body}");
    assert_eq!(reversal_strikes(&pool, live).await, (Some(-3), expires));
    assert_eq!(
        rules::live_active(&pool, 1, live).await.unwrap(),
        0,
        "the negative row is active exactly while the positive one is"
    );
}
