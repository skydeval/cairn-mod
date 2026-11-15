//! The replay end to end against a restored scratch database (H-04
//! acceptance): cairn's real XRPC routes over a real database, the
//! moderator's PDS a stub that mints service tokens. The database holds the
//! "backup" (events written before `cairn admin restored`); what came after
//! it lives only in the team's records and the link service's copy. Then
//! `restored`, `release-labels`, a post-restore decision by another
//! moderator, the dry run, the run, and a second run.
//!
//! Checked: no email is sent (the send path records no send, the stub PDS
//! no `sendEmail`, no `modEventEmail` is written); strikes are attached once
//! and never double-counted; the ends pass's re-issued suspension carries
//! its original start; re-issues write fresh inbox notifications and
//! `target_services`; the scheduled step cancels and re-schedules; link
//! safety restores X past the guard and records its writes; the statistics
//! refresh never marks a day final; the second run sends nothing again.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::Json;
use axum::extract::{Query, State};
use axum::routing::{get, post};
use chrono::{DateTime, TimeDelta, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;
use url::Url;

use super::link_safety::{self, LinkInput, ServiceCopy, ServiceRow};
use super::*;
use crate::auth::roles::Role;
use crate::auth::service::tests::Issuer;
use crate::clients::http::{FetchPolicy, HttpClient};
use crate::communication::send::Mailer;
use crate::communication::send::fake::FakeMailer;
use crate::config::{Did, Mode, PdsIdentity, PdsTarget, normalize_url};
use crate::intake::tests::{Index, cid_of, intake, scoped, value};
use crate::model::label_values::LabelValues;
use crate::model::reasons::ReasonList;
use crate::outbox::pusher::PusherHandle;
use crate::xrpc::emit_event::EmitRoute;

const SERVICE: &str = "did:web:mod.example";
const MOD: &str = "did:plc:replaymoderatorzaaaaaaaa";
const OTHER: &str = "did:plc:othermoderatorzaaaaaaaaa";
/// A suspension made before the backup, lengthened after it.
const A: &str = "did:plc:replayazaaaaaaaaaaaaaaaa";
/// Taken down after the backup (permanent), with strikes.
const C: &str = "did:plc:replayczaaaaaaaaaaaaaaaa";
/// Scheduled before the backup, cancelled after it.
const B: &str = "did:plc:replaybzaaaaaaaaaaaaaaaa";
/// Scheduled after the backup, still pending at the restore.
const E: &str = "did:plc:replayezaaaaaaaaaaaaaaaa";

fn target() -> PdsTarget {
    PdsTarget {
        current: PdsIdentity {
            url: normalize_url("https://pds.example").unwrap(),
            did: Did::parse("did:web:pds.example").unwrap(),
        },
        previous: Vec::new(),
    }
}

/// The moderator's PDS: a session, service tokens minted by the moderator's
/// key, and a log of every path asked for.
#[derive(Clone)]
struct Pds {
    issuer: Arc<Issuer>,
    paths: Arc<Mutex<Vec<String>>>,
}

async fn moderator_pds(pds: Pds) -> Url {
    let app = axum::Router::new()
        .route(
            "/xrpc/com.atproto.server.createSession",
            post(|State(p): State<Pds>| async move {
                p.paths.lock().unwrap().push("createSession".into());
                Json(json!({"accessJwt": "access", "refreshJwt": "r", "did": MOD}))
            }),
        )
        .route(
            "/xrpc/com.atproto.server.getServiceAuth",
            get(
                |State(p): State<Pds>, Query(q): Query<BTreeMap<String, String>>| async move {
                    assert_eq!(q["aud"], SERVICE);
                    let lxm = q["lxm"].clone();
                    p.paths
                        .lock()
                        .unwrap()
                        .push(format!("getServiceAuth {lxm}"));
                    Json(json!({"token": p.issuer.token(|_, c| c.lxm = lxm)}))
                },
            ),
        )
        .fallback(|State(p): State<Pds>, uri: axum::http::Uri| async move {
            p.paths.lock().unwrap().push(uri.path().to_owned());
            axum::http::StatusCode::NOT_FOUND
        })
        .with_state(pds);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Url::parse(&format!("http://{addr}")).unwrap()
}

struct AllOnTarget;

impl TargetMatch for AllOnTarget {
    async fn on_target(&self, _did: &str) -> Result<bool, String> {
        Ok(true)
    }
}

/// cairn's public origin with `emitEvent` and `scheduleAction` merged, as
/// `cairn serve` merges them.
async fn cairn(e: &crate::xrpc::tests::Env, pool: &PgPool, mailer: Arc<FakeMailer>) -> Url {
    let mut h = intake(pool, scoped(Mode::Community));
    let mut c = (*h.config).clone();
    c.enforcement.pds = vec![target()];
    h.config = Arc::new(c);
    let route = EmitRoute {
        app: e.state.clone(),
        intake: Arc::new(h),
        background: Arc::new(Index::default()),
        reasons: ReasonList::default_list().into(),
        label_values: LabelValues::default_set().into(),
        pusher: Some(PusherHandle::new()),
        mailer: Some(mailer as Arc<dyn Mailer>),
    };
    let app = crate::xrpc::router(e.state.clone())
        .merge(crate::xrpc::emit_event::routes(route.clone()))
        .merge(crate::xrpc::scheduled::routes(route));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Url::parse(&format!("http://{addr}")).unwrap()
}

async fn call(base: &Url, nsid: &str, who: &Issuer, body: &Value) -> Value {
    let r = reqwest::Client::new()
        .post(format!("{base}xrpc/{nsid}"))
        .bearer_auth(who.token(|_, c| c.lxm = nsid.into()))
        .json(body)
        .send()
        .await
        .unwrap();
    let status = r.status().as_u16();
    let v: Value = r.json().await.unwrap_or(Value::Null);
    assert_eq!(status, 200, "{nsid}: {v}");
    v
}

fn ms(t: DateTime<Utc>) -> String {
    crate::xrpc::compat::time(t)
}

async fn strikes_of(pool: &PgPool, did: &str) -> (i64, i64) {
    sqlx::query_as(
        "SELECT active_strike_count, total_strike_count FROM account_strike WHERE did = $1",
    )
    .bind(did)
    .fetch_optional(pool)
    .await
    .unwrap()
    .unwrap_or((0, 0))
}

async fn count(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

#[allow(clippy::too_many_lines)]
#[crate::testing::cairn_test]
async fn the_parity_steps_replay_a_restored_database(pool: PgPool) {
    let e = crate::xrpc::tests::env(&pool).await;
    let moderator = Arc::new(e.member(MOD, Role::Moderator).await);
    let other = e.member(OTHER, Role::Moderator).await;
    let mailer = Arc::new(FakeMailer::default());
    let base = cairn(&e, &pool, mailer.clone()).await;
    let now = Utc::now();
    let x0 = now + TimeDelta::days(20);
    let x1 = now + TimeDelta::days(30);
    let x2 = now + TimeDelta::days(40);

    // ---- The backup: what cairn holds before the restore. ----
    let ev = |name: &str, fields: Value, did: &str| {
        let mut ev = fields;
        ev["$type"] = format!("tools.ozone.moderation.defs#{name}").into();
        json!({"event": ev, "subject": {"$type": "com.atproto.admin.defs#repoRef", "did": did},
               "createdBy": MOD})
    };
    let a_takedown = call(
        &base,
        EMIT_EVENT,
        &moderator,
        &ev(
            "modEventTakedown",
            json!({"durationInHours": 24, "strikeCount": 1, "strikeExpiresAt": ms(x0)}),
            A,
        ),
    )
    .await;
    let a_start: DateTime<Utc> =
        DateTime::parse_from_rfc3339(a_takedown["createdAt"].as_str().unwrap())
            .unwrap()
            .with_timezone(&Utc);
    let a_strikes = strikes_of(&pool, A).await;
    assert_eq!(a_strikes, (1, 1));
    call(
        &base,
        SCHEDULE_ACTION,
        &moderator,
        &json!({"action": {"$type": scheduled::TAKEDOWN_TYPE}, "subjects": [B],
                "createdBy": MOD, "scheduling": {"executeAt": ms(now + TimeDelta::days(10))}}),
    )
    .await;
    for (url, pattern, action) in [
        ("https://keep.example/a", "url", "block"),
        ("gone.example", "domain", "warn"),
        ("https://changed.example", "url", "warn"),
    ] {
        call(
            &base,
            crate::xrpc::safelink::ADD_RULE,
            &moderator,
            &json!({"url": url, "pattern": pattern, "action": action, "reason": "spam",
                    "createdBy": MOD}),
        )
        .await;
    }
    let today = crate::stats::read::today(&pool).await.unwrap();
    let (d1, d2) = (today - TimeDelta::days(3), today - TimeDelta::days(2));
    let aggregate = crate::stats::groups::Group::aggregate().key();
    for (d, finalized) in [(d1, true), (d2, false)] {
        sqlx::query(
            "INSERT INTO report_stat (date, group_key, inbound_count, computed_at, finalized)
             VALUES ($1, $2, 99, '2000-01-01T00:00:00Z', $3)",
        )
        .bind(d)
        .bind(&aggregate)
        .bind(finalized)
        .execute(&pool)
        .await
        .unwrap();
    }
    // Steps 0 and 1: the replaced database and the backup are one here.
    let backup = link_safety::extract(&pool).await.unwrap();
    assert_eq!(backup.events.len(), 3);
    let m = backup.head;
    let id = |n: i64| backup.events[usize::try_from(n).unwrap()].id;

    // ---- The restore. ----
    crate::outbox::restore::restored(&pool, &[target()], false)
        .await
        .unwrap();
    crate::outbox::restore::release_labels(&pool).await.unwrap();
    // A decision after the restore, by another moderator: the guard keeps it.
    let (status, _) = e
        .post(
            crate::xrpc::safelink::ADD_RULE,
            &json!({"url": "https://guard.example/x", "pattern": "url", "action": "warn",
                    "reason": "spam", "createdBy": OTHER}),
            Some(&other),
        )
        .await;
    assert_eq!(status, 200);

    // ---- The inputs. ----
    let records: TeamRecords = serde_json::from_value(json!({
        "subjects": [
            {"subject": A, "taken_down": true, "until": (now + TimeDelta::hours(72)).to_rfc3339()},
            {"subject": C, "taken_down": true, "permanent": true}
        ],
        "strikes": [
            // A's backup strike, listed again by the team: already counted.
            {"did": A, "count": 1, "expires_at": x0.to_rfc3339()},
            // A's post-backup strike: only the ends pass acts on A.
            {"did": A, "count": 1, "expires_at": x1.to_rfc3339()},
            {"did": C, "count": 1, "expires_at": x1.to_rfc3339(), "severity": "sev-1",
             "policies": ["spam"], "event": "modEventTakedown"},
            {"did": C, "count": 1, "expires_at": x1.to_rfc3339(), "event": "modEventTakedown"},
            {"did": C, "count": 1, "expires_at": x2.to_rfc3339(), "event": "modEventTakedown"},
            {"did": C, "count": 4, "expires_at": x2.to_rfc3339(), "event": "modEventEmail"}
        ],
        "scheduled": [
            {"subject": B, "pending": false},
            {"subject": E, "pending": true, "execute_at": (now + TimeDelta::days(5)).to_rfc3339(),
             "duration_in_hours": 48, "comment": "spam wave"}
        ]
    }))
    .unwrap();
    let row = |id: i64, url: &str, pattern: &str, action: &str| ServiceRow {
        id,
        event_type: Some("addRule".into()),
        url: url.into(),
        pattern: pattern.into(),
        action: action.into(),
        created_at: now + TimeDelta::seconds(id),
    };
    let ledger = crate::testing::temp_path("ledger.json");
    let restore_log = crate::testing::temp_path("restore-log.json");
    let link = LinkInput {
        backup_name: Some("scratch".into()),
        backup: backup.clone(),
        replaced: Some(backup.clone()),
        restore_log: Some(restore_log.clone()),
        unfinished: None,
        services: vec![ServiceCopy {
            name: "horizon".into(),
            cursor: Some((m + 4).to_string()),
            rows: vec![
                ServiceRow {
                    created_at: backup.events[0].created_at,
                    ..row(id(0), "keep.example/a", "url", "block")
                },
                ServiceRow {
                    created_at: backup.events[2].created_at,
                    ..row(id(2), "changed.example", "url", "warn")
                },
                row(m + 2, "changed.example", "url", "block"),
                row(m + 3, "added.example/x", "url", "block"),
                row(m + 4, "guard.example/x", "url", "block"),
            ],
        }],
        feeds: Vec::new(),
        log_lines: Vec::new(),
        decisions: Vec::new(),
        ledger: ledger.clone(),
        reset_done: false,
    };
    let files = Files {
        records,
        export: PrismExport::default(),
        link: Some(link),
    };

    // ---- The moderator. ----
    let pds = Pds {
        issuer: moderator.clone(),
        paths: Arc::default(),
    };
    let pds_url = moderator_pds(pds.clone()).await;
    let http = HttpClient::with_policy(FetchPolicy {
        allow_http: true,
        allow_private: true,
    });
    let api = CairnApi {
        base: base.clone(),
        aud: SERVICE.into(),
        moderator: Moderator::login(&http, &pds_url, MOD, "app-password")
            .await
            .unwrap(),
    };
    let gate = replay_gate(&pool).await.unwrap();
    assert_eq!(gate_refusal(&gate), None);

    // ---- The dry run shows every step. ----
    let plan = gather(&api, &pool, gate.now, &files, &AllOnTarget, Some(d1))
        .await
        .unwrap();
    let text = render(&plan);
    for want in [
        "[takedowns] did:plc:replayczaaaaaaaaaaaaaaaa: takedown, no duration (!takedown), carrying 2 strike(s)",
        "[ends] did:plc:replayazaaaaaaaaaaaaaaaa: reverse takedown",
        "[ends] did:plc:replayazaaaaaaaaaaaaaaaa: takedown for 72 h, suspensionStart",
        "[scheduled] did:plc:replaybzaaaaaaaaaaaaaaaa: cancel the pending scheduled takedown",
        "[scheduled] did:plc:replayezaaaaaaaaaaaaaaaa: schedule a takedown at",
        "[link-safety] domain gone.example: removeRule gone.example",
        "[link-safety] url added.example/x: addRule https://added.example/x block",
        "[link-safety] url changed.example: updateRule https://changed.example to block",
        "[stats]",
        "url guard.example/x",
        "(guard)",
        "carried by a lost email event",
        "already in cairn's strike history",
        "report: inbox: inbox appeals",
    ] {
        assert!(text.contains(want), "missing {want:?} in\n{text}");
    }
    let lost = format!("{C}: 1 strike(s) expiring");
    assert!(text.contains(&lost), "{text}");
    assert!(
        text.contains(&format!("{A}: 1 strike(s) expiring")),
        "{text}"
    );
    let events_before = count(&pool, "SELECT count(*) FROM moderation_event").await;

    // ---- The run. ----
    let sent = run_plan(&api, &pool, &files, &plan).await.unwrap();
    assert_eq!(sent, plan.steps.len());

    // No email, anywhere.
    assert!(mailer.sends().is_empty(), "the send path sent nothing");
    let paths = pds.paths.lock().unwrap().clone();
    assert!(
        !paths.iter().any(|p| p.contains("sendEmail")),
        "the stub PDS saw no sendEmail: {paths:?}"
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM moderation_event WHERE action = 'modEventEmail'"
        )
        .await,
        0
    );
    assert!(count(&pool, "SELECT count(*) FROM moderation_event").await > events_before);

    // Strikes: C carries the one group its re-issued takedown could carry;
    // A keeps the backup's (nothing added by the ends pass).
    assert_eq!(strikes_of(&pool, C).await, (2, 2));
    assert_eq!(strikes_of(&pool, A).await, a_strikes);

    // A's re-issued suspension keeps its original start.
    let (hours, tool): (Option<i32>, Option<Vec<u8>>) = sqlx::query_as(
        "SELECT duration_in_hours, mod_tool FROM moderation_event
         WHERE subject_did = $1 AND action = 'modEventTakedown' ORDER BY id DESC LIMIT 1",
    )
    .bind(A)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(hours, Some(72));
    let tool = crate::model::events::mod_tool::decode(&tool.unwrap()).unwrap();
    assert_eq!(tool["name"], json!("cairn-ui"));
    assert_eq!(
        tool["meta"]["suspensionStart"],
        json!(a_start.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
    );
    assert_eq!(
        crate::ui::strikes::suspension_start(&pool, 1, A)
            .await
            .unwrap(),
        Some(a_start),
        "time served reads the original start"
    );

    // C's re-issue went through the common event path: target_services from
    // the current target match (null: its PDS is a target and the row to
    // push was written; S11), and the author's notification.
    let services: Option<String> = sqlx::query_scalar(
        "SELECT target_services FROM moderation_event
         WHERE subject_did = $1 AND action = 'modEventTakedown'",
    )
    .bind(C)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(services, None);
    let rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM enforcement_outbox
         WHERE did = $1 AND kind = 'account' AND applied AND target_did = 'did:web:pds.example'",
    )
    .bind(C)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        rows, 1,
        "the re-issued takedown wrote its row at the target"
    );
    let notified: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM inbox_notification WHERE recipient_did = $1 AND reason = 'actionTaken'",
    )
    .bind(C)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(notified, 1);

    // Scheduled actions.
    let status_of = |did: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query_as::<_, (String, Option<DateTime<Utc>>, String)>(
                "SELECT status, execute_at, created_by FROM scheduled_action
                 WHERE did = $1 ORDER BY id DESC LIMIT 1",
            )
            .bind(did)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    assert_eq!(status_of(B).await.0, "cancelled");
    let (st, at, by) = status_of(E).await;
    assert_eq!(st, "pending");
    assert!(
        (at.unwrap() - (now + TimeDelta::days(5)))
            .num_seconds()
            .abs()
            < 1
    );
    assert_eq!(by, MOD);

    // Link safety: X restored, the guarded key left, the writes recorded.
    let rules: Vec<(String, String, String)> =
        sqlx::query_as("SELECT url, action, source FROM safelink_rule ORDER BY url")
            .fetch_all(&pool)
            .await
            .unwrap();
    let find = |u: &str| rules.iter().find(|r| r.0 == u).cloned();
    assert_eq!(find("gone.example"), None);
    assert_eq!(
        find("https://changed.example").map(|r| r.1),
        Some("block".into())
    );
    assert_eq!(
        find("https://added.example/x"),
        Some((
            "https://added.example/x".into(),
            "block".into(),
            "ozone/default".into()
        ))
    );
    assert_eq!(
        find("https://guard.example/x").map(|r| r.1),
        Some("warn".into()),
        "a newer decision stands"
    );
    assert_eq!(link_safety::read_ledger(&ledger).unwrap().len(), 3);
    record_restore(&pool, files.link.as_ref().unwrap(), &restore_log)
        .await
        .unwrap();
    let log = link_safety::read_log(&restore_log).unwrap();
    assert_eq!(log.len(), 1);
    assert_eq!((log[0].head, log[0].epoch.as_str()), (m, "0"));
    assert_ne!(log[0].new_epoch, "0");

    // Statistics: recomputed, never marked final.
    let finals = count(&pool, "SELECT count(*) FROM report_stat WHERE finalized").await;
    assert_eq!(finals, 1, "only the day finalized before the backup");
    let d2_at: DateTime<Utc> = sqlx::query_scalar(
        "SELECT computed_at FROM report_stat WHERE date = $1 AND group_key = $2",
    )
    .bind(d2)
    .bind(&aggregate)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(d2_at > now - TimeDelta::minutes(5), "d2 was recomputed");

    // ---- A second run sends nothing again (only the refresh repeats). ----
    let gate = replay_gate(&pool).await.unwrap();
    let again = gather(&api, &pool, gate.now, &files, &AllOnTarget, Some(d1))
        .await
        .unwrap();
    assert!(
        again.steps.iter().all(|s| s.stage == Stage::Stats),
        "{}",
        render(&again)
    );
    assert!(render(&again).contains("sent by an earlier run"));
    run_plan(&api, &pool, &files, &again).await.unwrap();
    assert_eq!(strikes_of(&pool, C).await, (2, 2), "not double-counted");
    assert_eq!(
        count(&pool, "SELECT count(*) FROM report_stat WHERE finalized").await,
        1
    );
    assert!(mailer.sends().is_empty());
    assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());
}

/// cairn's routes and the replay's moderator, logged in at its PDS.
async fn with_moderator(pool: &PgPool) -> (crate::xrpc::tests::Env, Url, CairnApi, Arc<Issuer>) {
    let e = crate::xrpc::tests::env(pool).await;
    let moderator = Arc::new(e.member(MOD, Role::Moderator).await);
    let base = cairn(&e, pool, Arc::new(FakeMailer::default())).await;
    let pds_url = moderator_pds(Pds {
        issuer: moderator.clone(),
        paths: Arc::default(),
    })
    .await;
    let http = HttpClient::with_policy(FetchPolicy {
        allow_http: true,
        allow_private: true,
    });
    let api = CairnApi {
        base: base.clone(),
        aud: SERVICE.into(),
        moderator: Moderator::login(&http, &pds_url, MOD, "app-password")
            .await
            .unwrap(),
    };
    (e, base, api, moderator)
}

async fn restore(pool: &PgPool) {
    crate::outbox::restore::restored(pool, &[target()], false)
        .await
        .unwrap();
    crate::outbox::restore::release_labels(pool).await.unwrap();
}

async fn plan_now(api: &CairnApi, pool: &PgPool, files: &Files) -> Plan {
    let gate = replay_gate(pool).await.unwrap();
    assert_eq!(gate_refusal(&gate), None);
    gather(api, pool, gate.now, files, &AllOnTarget, None)
        .await
        .unwrap()
}

/// The re-run rule end to end. A subject reversed at its end whose takedown came after
/// the backup is taken down and reversed by the first run only, an account
/// suspension and a record alike: `ZF` and `RF` run whole and a re-run
/// sends nothing for them; `ZP` and `RP` stop between the takedown and the
/// reversal, and the re-run sends only their reversals. A third run sends
/// nothing. Each subject ends with one takedown and one reversal.
#[crate::testing::cairn_test]
async fn a_subject_reversed_after_the_backup_is_taken_down_once_across_runs(pool: PgPool) {
    const ZF: &str = "did:plc:replayzfullzaaaaaaaaaaaa";
    const ZP: &str = "did:plc:replayzpartzaaaaaaaaaaaa";
    const RF: &str = "at://did:plc:replayrfullzaaaaaaaaaaaa/app.bsky.feed.post/3kfull";
    const RP: &str = "at://did:plc:replayrpartzaaaaaaaaaaaa/app.bsky.feed.post/3kpart";
    let (_e, _base, api, _) = with_moderator(&pool).await;
    restore(&pool).await;
    let cid = |n| cid_of(&value("app.bsky.feed.post", n));
    let records: TeamRecords = serde_json::from_value(json!({"subjects": [
        {"subject": ZF, "taken_down_after_backup": true},
        {"subject": ZP, "taken_down_after_backup": true},
        {"subject": RF, "cid": cid(1), "taken_down_after_backup": true},
        {"subject": RP, "cid": cid(2), "taken_down_after_backup": true}
    ]}))
    .unwrap();
    let files = Files {
        records,
        export: PrismExport::default(),
        link: None,
    };
    let reversal = |s: &str| (Stage::Reversals, s.to_owned(), Action::Reverse);
    let got = |p: &Plan| -> Vec<(Stage, String, Action)> {
        p.steps
            .iter()
            .map(|s| (s.stage, s.subject.clone(), s.action.clone()))
            .collect()
    };

    // The first run plans both halves for all four.
    let first = plan_now(&api, &pool, &files).await;
    let down = |s: &str, hours| (Stage::Takedowns, s.to_owned(), Action::Takedown { hours });
    assert_eq!(
        got(&first),
        vec![
            down(ZF, Some(1)),
            down(ZP, Some(1)),
            down(RF, None),
            down(RP, None),
            reversal(ZF),
            reversal(ZP),
            reversal(RF),
            reversal(RP),
        ]
    );
    // It stops before ZP's and RP's reversals.
    let partial = Plan {
        steps: first
            .steps
            .iter()
            .filter(|s| !(s.stage == Stage::Reversals && (s.subject == ZP || s.subject == RP)))
            .cloned()
            .collect(),
        ..first.clone()
    };
    assert_eq!(run_plan(&api, &pool, &files, &partial).await.unwrap(), 6);

    // The re-run finishes the reversals and takes nothing down again.
    let second = plan_now(&api, &pool, &files).await;
    assert_eq!(got(&second), vec![reversal(ZP), reversal(RP)]);
    assert_eq!(run_plan(&api, &pool, &files, &second).await.unwrap(), 2);

    // A third run sends nothing.
    let third = plan_now(&api, &pool, &files).await;
    assert_eq!(third.steps, Vec::new(), "{}", render(&third));

    for s in [ZF, ZP, RF, RP] {
        let n: Vec<(String, i64)> = sqlx::query_as(
            "SELECT action, count(*) FROM moderation_event WHERE subject_did = $1
               AND action IN ('modEventTakedown', 'modEventReverseTakedown')
             GROUP BY action ORDER BY action",
        )
        .bind(did_of(s))
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            n,
            vec![
                ("modEventReverseTakedown".to_owned(), 1),
                ("modEventTakedown".to_owned(), 1)
            ],
            "{s}"
        );
    }
}

/// A link-safety item the guard's re-check leaves (a newer decision
/// landed between the plan and its writes) is not sent and not counted.
#[crate::testing::cairn_test]
async fn an_item_the_guard_leaves_is_not_counted_as_sent(pool: PgPool) {
    let (e, base, api, moderator) = with_moderator(&pool).await;
    let other = e.member(OTHER, Role::Moderator).await;
    call(
        &base,
        crate::xrpc::safelink::ADD_RULE,
        &moderator,
        &json!({"url": "https://keep.example/a", "pattern": "url", "action": "block",
                "reason": "spam", "createdBy": MOD}),
    )
    .await;
    let backup = link_safety::extract(&pool).await.unwrap();
    let m = backup.head;
    restore(&pool).await;
    let now = Utc::now();
    let row = |id: i64, url: &str, created_at| ServiceRow {
        id,
        event_type: Some("addRule".into()),
        url: url.into(),
        pattern: "url".into(),
        action: "block".into(),
        created_at,
    };
    let ledger = crate::testing::temp_path("ledger.json");
    let files = Files {
        records: serde_json::from_value(json!({"subjects": []})).unwrap(),
        export: PrismExport::default(),
        link: Some(LinkInput {
            backup_name: None,
            backup: backup.clone(),
            replaced: Some(backup.clone()),
            restore_log: None,
            unfinished: None,
            services: vec![ServiceCopy {
                name: "horizon".into(),
                cursor: Some((m + 1).to_string()),
                rows: vec![
                    row(
                        backup.events[0].id,
                        "keep.example/a",
                        backup.events[0].created_at,
                    ),
                    row(m + 1, "late.example/x", now),
                ],
            }],
            feeds: Vec::new(),
            log_lines: Vec::new(),
            decisions: Vec::new(),
            ledger: ledger.clone(),
            reset_done: false,
        }),
    };
    let plan = plan_now(&api, &pool, &files).await;
    let text = render(&plan);
    assert!(
        text.contains("[link-safety] url late.example/x: addRule https://late.example/x block"),
        "{text}"
    );
    assert_eq!(plan.steps.len(), 1, "{text}");
    // Another moderator decides on the key after the plan.
    let (status, _) = e
        .post(
            crate::xrpc::safelink::ADD_RULE,
            &json!({"url": "https://late.example/x", "pattern": "url", "action": "warn",
                    "reason": "spam", "createdBy": OTHER}),
            Some(&other),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(run_plan(&api, &pool, &files, &plan).await.unwrap(), 0);
    let action: String =
        sqlx::query_scalar("SELECT action FROM safelink_rule WHERE url = 'https://late.example/x'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(action, "warn", "the newer decision stands");
    assert!(link_safety::read_ledger(&ledger).unwrap().is_empty());
}
