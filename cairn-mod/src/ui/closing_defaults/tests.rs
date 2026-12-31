//! The report screen's forms with the labeler's closing settings: the
//! fields they fill in, what a submitted form closes, and the refusals.

use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::intake::tests::{AUTHOR, e5_version};
use crate::testing::fixtures::{ReportFixture, TestSubject};
use crate::ui::reports_tests::{Env, MODERATOR, SPAM, TRIAGE, Who, env, signed_in_as};

const APPEAL: &str = "tools.ozone.report.defs#reasonAppeal";
const OTHER: &str = "tools.ozone.report.defs#reasonSexualOther";
const SEXUAL: &str = "tools.ozone.report.defs#reasonSexualDeepfake";
const LEGAL: &str = "tools.ozone.report.defs#reasonSexualAnimal";

/// The settings `value`, stored as the instance's.
async fn set(pool: &PgPool, value: Value) {
    Config::parse(&value).unwrap();
    sqlx::query(
        "INSERT INTO setting (key, scope, did, value, manager_role, created_by,
                              last_updated_by, created_at, updated_at)
         VALUES ($1, 'instance', $2, $3, 'tools.ozone.team.defs#roleAdmin', $2, $2,
                 clock_timestamp(), clock_timestamp())",
    )
    .bind(settings::REPORT_CLOSURE)
    .bind("did:web:mod.example")
    .bind(value)
    .execute(pool)
    .await
    .unwrap();
}

fn permanent_account() -> Value {
    json!({
        "version": 1,
        "global": {"no-actioned": {"excludedReportTypes": [LEGAL]}},
        "defaults": [{
            "when": {
                "event": {"$type": report_closure::TAKEDOWN, "durationInHours": 0},
                "subject": {"$type": report_closure::ACCOUNT},
                "reportTypes": "all",
            },
            "actioned": {"subjectTypes": ["account", "record"]},
            "no-actioned": {"includeAllOwned": true},
        }],
    })
}

/// The hidden key in the fields `html`.
fn key_in(html: &str) -> String {
    html.split_once("name=\"closing_key\" value=\"")
        .and_then(|(_, r)| r.split_once('"'))
        .map(|(k, _)| k.to_owned())
        .unwrap_or_default()
}

async fn statuses(pool: &PgPool, ids: &[i64]) -> Vec<String> {
    let mut out = Vec::new();
    for id in ids {
        out.push(
            sqlx::query_scalar("SELECT status FROM report WHERE id = $1")
                .bind(id)
                .fetch_one(pool)
                .await
                .unwrap(),
        );
    }
    out
}

async fn act(e: &Env, who: &Who, id: i64, form: &[(&str, &str)]) -> (u16, String, String) {
    let mut f = vec![("csrf", who.csrf.as_str())];
    f.extend_from_slice(form);
    e.post(&format!("/ui/reports/{id}/action"), who, &f).await
}

/// A permanent account takedown fills in the rule's choice; the same picks
/// again leave the form alone; submitted, the matching reports close with
/// it, the others as no action, and appeals and left-out reasons stay open.
#[crate::testing::cairn_test]
async fn a_rule_fills_in_and_closes_what_the_form_shows(pool: PgPool) {
    let e = env(&pool, true).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    set(&pool, permanent_account()).await;
    let acct = TestSubject::account(AUTHOR);
    let post = TestSubject::public_post(AUTHOR, "1");
    let mut ids = Vec::new();
    for (s, reason) in [
        (&acct, SPAM),
        (&post, SPAM),
        (&acct, OTHER),
        (&post, SEXUAL),
        (&acct, APPEAL),
        (&post, LEGAL),
    ] {
        ids.push(ReportFixture::new(s).reason(reason).insert(&pool).await.0);
    }
    let id = ids[0];
    let (_, html) = e.get(&format!("/ui/reports/{id}"), &m).await;
    assert!(
        html.contains(&format!("hx-get=\"/ui/reports/{id}/closing\"")),
        "{html}"
    );
    let url = format!("/ui/reports/{id}/closing?action=modEventTakedown&duration=0");
    let (s, html) = e.get(&url, &m).await;
    assert_eq!(s, 200);
    let key = key_in(&html);
    assert!(!key.is_empty(), "{html}");
    assert!(
        html.contains("closes the ones on the account and its posts and other records")
            && html.contains("name=\"close_others\" checked")
            && html.contains(LEGAL)
            && html.contains(&format!("name=\"types\" value=\"{SPAM}\"")),
        "{html}"
    );
    let (s, _) = e.get(&format!("{url}&closing_key={key}"), &m).await;
    assert_eq!(s, 204, "nothing changed: the member's picks stay");
    // A suspension matches no rule: the usual fields come back.
    let day =
        format!("/ui/reports/{id}/closing?action=modEventTakedown&duration=24&closing_key={key}");
    let (s, html) = e.get(&day, &m).await;
    assert_eq!((s, key_in(&html)), (200, String::new()), "{html}");

    let form = |duration| {
        [
            ("action", "modEventTakedown"),
            ("duration", duration),
            ("scope", "types"),
            ("types", SPAM),
            ("close_others", "on"),
            ("closing_key", key.as_str()),
        ]
    };
    // Sent with other picks than the fields were drawn for: nothing is done.
    let (s, _, body) = act(&e, &m, id, &form("24")).await;
    assert_eq!(s, 400);
    assert!(body.contains(CHANGED), "{body}");
    let done: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM moderation_event WHERE action = 'modEventTakedown'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(done, 0);

    *e.index().answer.lock().unwrap() = Some(e5_version(&json!({
        "$type": "app.bsky.actor.profile", "displayName": "a"
    })));
    let (s, _, body) = act(&e, &m, id, &form("0")).await;
    assert_eq!(s, 303, "{body}");
    assert_eq!(
        statuses(&pool, &ids).await,
        ["closed", "closed", "closed", "closed", "open", "open"]
    );
    let linked: Vec<i64> = sqlx::query_scalar(
        "SELECT id FROM report WHERE cardinality(action_event_ids) > 0 ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(linked, ids[..2], "the rest closed as no action");
}

/// An appeal's forms never ask, nor do those of a labeler without rules; an
/// appeal's reason typed into the list is refused.
#[crate::testing::cairn_test]
async fn appeals_and_labelers_without_rules_keep_the_usual_forms(pool: PgPool) {
    let e = env(&pool, true).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let post = TestSubject::public_post(AUTHOR, "1");
    let (id, _) = ReportFixture::new(&post).insert(&pool).await;
    let (appeal, _) = ReportFixture::new(&post).reason(APPEAL).insert(&pool).await;
    let asks = async |id: i64| {
        let (_, html) = e.get(&format!("/ui/reports/{id}"), &t).await;
        html.contains("/closing\"")
    };
    assert!(!asks(id).await, "no settings");
    set(
        &pool,
        json!({"version": 1, "global": {}, "defaults": [{
            "when": {"event": {"$type": report_closure::LABEL},
                     "subject": {"$type": report_closure::RECORD}, "reportTypes": "all"},
            "no-actioned": {},
        }]}),
    )
    .await;
    assert!(asks(id).await);
    assert!(!asks(appeal).await, "an appeal");
    let label = "closing?action=modEventLabel";
    let (s, _) = e.get(&format!("/ui/reports/{appeal}/{label}"), &t).await;
    assert_eq!(s, 204);
    let (_, html) = e.get(&format!("/ui/reports/{id}/{label}"), &t).await;
    let key = key_in(&html);
    assert!(!key.is_empty(), "{html}");
    let (s, _, body) = act(
        &e,
        &t,
        id,
        &[
            ("action", "modEventLabel"),
            ("create", "parody"),
            ("scope", "types"),
            ("types", APPEAL),
            ("closing_key", &key),
        ],
    )
    .await;
    assert_eq!(s, 400, "{body}");
    assert_eq!(statuses(&pool, &[id, appeal]).await, ["open", "open"]);
}

/// A rule for actions of `event` on `subject`, with `blocks`.
fn rule(event: Value, subject: &str, blocks: Value) -> Value {
    let mut r = json!({
        "when": {"event": event, "subject": {"$type": subject}, "reportTypes": "all"},
    });
    for (k, v) in blocks.as_object().unwrap() {
        r[k] = v.clone();
    }
    json!({"version": 1, "global": {}, "defaults": [r]})
}

fn hours(h: u32) -> Value {
    json!({"$type": report_closure::TAKEDOWN, "durationInHours": h})
}

/// Applied to the account from a post's report, the fields say the reports on
/// the post and on the account close, and both do. The others' reasons are
/// listed, without the report's own.
#[crate::testing::cairn_test]
async fn an_account_action_from_a_post_says_where_it_closes(pool: PgPool) {
    let e = env(&pool, true).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let others = json!({"no-actioned": {"reportTypes": [SPAM, OTHER]}});
    set(&pool, rule(hours(24), report_closure::ACCOUNT, others)).await;
    let acct = TestSubject::account(AUTHOR);
    let post = TestSubject::public_post(AUTHOR, "1");
    let mut ids = Vec::new();
    for (s, reason) in [
        (&post, SPAM),
        (&post, SPAM),
        (&acct, SPAM),
        (&acct, OTHER),
        (&acct, SEXUAL),
    ] {
        ids.push(ReportFixture::new(s).reason(reason).insert(&pool).await.0);
    }
    let id = ids[0];
    let url =
        format!("/ui/reports/{id}/closing?action=modEventTakedown&duration=24&apply_account=on");
    let (s, html) = e.get(&url, &m).await;
    assert_eq!(s, 200);
    assert!(
        html.contains("closes the ones on the post and the account, and this report."),
        "{html}"
    );
    assert!(html.contains("Only for these reasons (1)"), "{html}");
    assert!(html.contains(&format!("<li><code>{OTHER}</code></li>")));
    assert!(html.contains(&format!("own reason (<code>{SPAM}</code>)")));
    assert!(!html.contains(SEXUAL), "not one that closes: {html}");
    assert!(html.contains("id=\"closing-said-modEventTakedown\" hx-swap-oob"));
    let key = key_in(&html);
    *e.index().answer.lock().unwrap() = Some(e5_version(&json!({
        "$type": "app.bsky.actor.profile", "displayName": "a"
    })));
    let form = [
        ("action", "modEventTakedown"),
        ("duration", "24"),
        ("apply_account", "on"),
        ("scope", "types"),
        ("types", SPAM),
        ("close_others", "on"),
        ("closing_key", key.as_str()),
    ];
    let (s, _, body) = act(&e, &m, id, &form).await;
    assert_eq!(s, 303, "{body}");
    assert_eq!(
        statuses(&pool, &ids).await,
        ["closed", "closed", "closed", "closed", "open"]
    );
}

/// A permanent takedown's rule that names no other subjects reaches the
/// account's own reports, and of the post's only the one it was sent from.
#[crate::testing::cairn_test]
async fn a_permanent_takedown_from_a_post_says_what_stays_open(pool: PgPool) {
    let e = env(&pool, true).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    set(
        &pool,
        rule(hours(0), report_closure::ACCOUNT, json!({"actioned": {}})),
    )
    .await;
    let post = TestSubject::public_post(AUTHOR, "1");
    let (id, _) = ReportFixture::new(&post).insert(&pool).await;
    let (_, html) = e
        .get(
            &format!(
                "/ui/reports/{id}/closing?action=modEventTakedown&duration=0&apply_account=on"
            ),
            &m,
        )
        .await;
    assert!(
        html.contains(
            "closes the ones on the account, and this report. Other reports on the post stay open."
        ),
        "{html}"
    );
}

/// The box that closes everything is refused beside a choice that keeps
/// reports open or closes them as no action, and so is a note with no report
/// to go with. A refusal for a changed rule has the form ask again.
#[crate::testing::cairn_test]
async fn choices_that_contradict_are_refused(pool: PgPool) {
    let e = env(&pool, true).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    set(&pool, permanent_account()).await;
    let acct = TestSubject::account(AUTHOR);
    let (id, _) = ReportFixture::new(&acct).insert(&pool).await;
    let (_, page) = e.get(&format!("/ui/reports/{id}"), &m).await;
    assert!(
        page.contains("closing-changed from:closest form")
            && page.contains("id=\"closing-said-modEventTakedown\" aria-live=\"polite\"")
            && page.contains("id=\"closing-said-resolve\" aria-live=\"polite\""),
        "{page}"
    );
    let url = format!("/ui/reports/{id}/closing?action=modEventTakedown&duration=0");
    let (_, html) = e.get(&url, &m).await;
    let key = key_in(&html);
    let send = async |more: &[(&str, &str)], key: &str| {
        let mut f = vec![
            ("action", "modEventTakedown"),
            ("duration", "0"),
            ("types", SPAM),
            ("closing_key", key),
        ];
        f.extend_from_slice(more);
        let (s, _, body) = act(&e, &m, id, &f).await;
        assert_eq!(s, 400, "{more:?}");
        body
    };
    for more in [
        [("scope", "none"), ("cascade", "on")].as_slice(),
        &[
            ("scope", "types"),
            ("cascade", "on"),
            ("close_others", "on"),
        ],
    ] {
        let body = send(more, &key).await;
        assert!(body.contains("closes them all"), "{body}");
    }
    let body = send(&[("scope", "none"), ("reporter_note", "Thanks.")], &key).await;
    assert!(body.contains("would not be sent"), "{body}");
    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM moderation_event WHERE action = 'modEventTakedown'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(events, 0);
    assert_eq!(statuses(&pool, &[id]).await, ["open"]);
    let live = e
        .http
        .post(e.url(&format!("/ui/reports/{id}/action")))
        .header("cookie", &m.cookie)
        .header("hx-request", "true")
        .header(crate::ui::live::LIVE_HEADER, "1")
        .form(&[
            ("csrf", m.csrf.as_str()),
            ("action", "modEventTakedown"),
            ("scope", "this"),
            ("closing_key", "old"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(live.headers()["hx-trigger"], ASK_AGAIN);
    assert!(live.text().await.unwrap().contains("so nothing was sent"));
}

/// An appeal reason in the queue's list is never filled in.
#[crate::testing::cairn_test]
async fn a_queues_appeal_reason_is_left_out(pool: PgPool) {
    let e = env(&pool, true).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let label = json!({"$type": report_closure::LABEL});
    let others = json!({"no-actioned": {}});
    set(&pool, rule(label, report_closure::RECORD, others)).await;
    let q = crate::ui::reports_tests::queue(&pool, "Both", false).await;
    sqlx::query("UPDATE report_queue SET report_types = $2 WHERE id = $1")
        .bind(q)
        .bind(vec![SPAM, APPEAL])
        .execute(&pool)
        .await
        .unwrap();
    let post = TestSubject::public_post(AUTHOR, "1");
    let (id, _) = ReportFixture::new(&post).queue(q).insert(&pool).await;
    let (_, html) = e
        .get(
            &format!("/ui/reports/{id}/closing?action=modEventLabel"),
            &m,
        )
        .await;
    assert!(
        html.contains(&format!("name=\"types\" value=\"{SPAM}\"")),
        "{html}"
    );
}
