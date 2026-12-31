//! `scheduleAction`, `listScheduledActions` and `cancelScheduledActions`
//! end to end.

use std::sync::Arc;

use axum::http::HeaderValue;
use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::auth::privacy::Privacy;
use crate::auth::roles::Role;
use crate::auth::service::tests::Issuer;
use crate::config::Mode;
use crate::intake::tests::{AUTHOR, Appview, E1, Index, Records, Resolver, intake, scoped};
use crate::model::label_values::LabelValues;
use crate::model::labels::sequencer::HOLD_KEY;
use crate::model::reasons::ReasonList;
use crate::model::scope::ModeView;
use crate::outbox::pusher::PusherHandle;
use crate::xrpc::tests::env;

pub(crate) const MODERATOR: &str = "did:plc:moderatorzaaaaaaaaaaaaaa";
pub(crate) const TRIAGE: &str = "did:plc:triagezaaaaaaaaaaaaaaaaa";
pub(crate) const OTHER: &str = "did:plc:otherzaaaaaaaaaaaaaaaaaa";

pub(crate) type Route = EmitRoute<E1, Index, Records, Appview, Resolver>;

/// A route over the intake fakes in `mode`.
pub(crate) fn route(app: AppState, pool: &PgPool, mode: ModeView) -> Route {
    EmitRoute {
        app,
        intake: Arc::new(intake(pool, mode)),
        background: Arc::new(Index::default()),
        reasons: ReasonList::default_list().into(),
        label_values: LabelValues::default_set().into(),
        pusher: Some(PusherHandle::new()),
        mailer: None,
    }
}

pub(crate) fn bearer(who: &Issuer, nsid: &str) -> HeaderMap {
    let mut h = HeaderMap::new();
    let token = who.token(|_, c| c.lxm = nsid.into());
    h.insert(
        axum::http::header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
    );
    h
}

pub(crate) fn body(dids: &[&str], action: Value, scheduling: Value) -> Value {
    let mut a = action;
    if a.get("$type").is_none() {
        a["$type"] = TAKEDOWN_TYPE.into();
    }
    json!({"action": a, "subjects": dids, "createdBy": "did:plc:ignoredzaaaaaaaaaaaaaaaa", "scheduling": scheduling})
}

pub(crate) async fn schedule(
    r: &Route,
    who: &Issuer,
    b: &Value,
) -> Result<scheduled::Outcome, XrpcError> {
    handle_schedule(
        r,
        &bearer(who, SCHEDULE_ACTION),
        &serde_json::to_vec(b).unwrap(),
    )
    .await
}

pub(crate) async fn count(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

fn code(e: &XrpcError) -> (u16, String, String) {
    (
        e.status().as_u16(),
        e.body().error.to_string(),
        e.body().message.clone().unwrap_or_default().into_owned(),
    )
}

async fn nothing_written(pool: &PgPool) {
    for t in [
        "scheduled_action",
        "moderation_event",
        "moderation_subject_status",
        "tracked_account",
    ] {
        assert_eq!(
            count(pool, &format!("SELECT count(*) FROM {t}")).await,
            0,
            "{t}"
        );
    }
}

async fn views(pool: &PgPool, rows: &[crate::xrpc::moderation::EventRow]) -> Vec<Value> {
    use crate::model::opened::Reader;
    crate::xrpc::moderation::event_views(pool, Reader::Worker, rows, Privacy::Shown)
        .await
        .unwrap()
}

/// The request-level refusals write nothing; the role comes
/// before the shape.
#[crate::testing::cairn_test]
async fn request_refusals_write_nothing(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, scoped(Mode::Full));
    let m = e.member(MODERATOR, Role::Moderator).await;
    let t = e.member(TRIAGE, Role::Triage).await;
    let at = json!({"executeAt": "2030-01-01T00:00:00Z"});
    let cases = [
        (
            body(&[AUTHOR], json!({}), json!({})),
            "Must specify an execution schedule",
        ),
        (
            body(&[AUTHOR], json!({"$type": "#foo"}), at.clone()),
            "Invalid scheduled action type",
        ),
        (
            body(
                &[AUTHOR],
                json!({"$type": "com.example#takedown"}),
                at.clone(),
            ),
            "Invalid scheduled action type",
        ),
        (
            body(&["not-a-did"], json!({}), at.clone()),
            "subjects must be DIDs",
        ),
        (
            body(
                &[AUTHOR],
                json!({"comment": "x".repeat(64 * 1024)}),
                at.clone(),
            ),
            "the scheduled action must be at most 64 KiB",
        ),
    ];
    for (b, want) in cases {
        let err = schedule(&r, &m, &b).await.unwrap_err();
        assert_eq!(code(&err).0, 400, "{want}");
        assert_eq!(code(&err).2, want);
    }
    let many: Vec<String> = (0..101)
        .map(|i| crate::testing::plc(&format!("a{i}")))
        .collect();
    let refs: Vec<&str> = many.iter().map(String::as_str).collect();
    let err = schedule(&r, &m, &body(&refs, json!({}), at.clone()))
        .await
        .unwrap_err();
    assert_eq!(code(&err).0, 400);
    let mut no_creator = body(&[AUTHOR], json!({}), at.clone());
    no_creator["createdBy"] = "x".into();
    assert_eq!(
        schedule(&r, &m, &no_creator).await.unwrap_err().status(),
        400
    );
    // Triage: 401, with a good body and with a bad one.
    for b in [
        body(&[AUTHOR], json!({}), at.clone()),
        body(&[AUTHOR], json!({"$type": "#foo"}), json!({})),
    ] {
        let err = schedule(&r, &t, &b).await.unwrap_err();
        assert_eq!(code(&err).1, "AuthenticationRequired");
    }
    nothing_written(&pool).await;
    // An empty `subjects` answers empty lists.
    let out = schedule(&r, &m, &body(&[], json!({}), at)).await.unwrap();
    assert_eq!(
        out.to_json(),
        json!({"succeeded": [], "failed": []}),
        "empty"
    );
}

/// In `kryphocron_only`, a
/// member is scheduled with its row, `scheduleTakedownEvent` (the times as
/// given) and tag event, nothing else; a non-member is
/// scheduled the same way, an account being a public subject, with no E1
/// call; a duplicate fails the pending check; an unknown action key is
/// absent from `eventData`.
#[crate::testing::cairn_test]
async fn schedule_in_kryphocron_only(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, scoped(Mode::KryphocronOnly));
    r.intake
        .membership
        .outsiders
        .lock()
        .unwrap()
        .push(OTHER.into());
    let m = e.member(MODERATOR, Role::Moderator).await;
    let tool = json!({"name": "ozone-ui/workspace", "meta": {"batchId": "1-b", "batchSize": 2}});
    let mut b = body(
        &[AUTHOR, OTHER, AUTHOR],
        json!({"comment": "why", "durationInHours": 0, "policies": ["spam"], "zzz": 1}),
        json!({"executeAfter": "2030-01-01T00:00:00.123456Z",
               "executeUntil": "2030-01-01T08:00:00Z"}),
    );
    b["modTool"] = tool.clone();
    let out = schedule(&r, &m, &b).await.unwrap();
    assert_eq!(out.succeeded, [AUTHOR, OTHER]);
    let failed: Vec<(String, String, Option<String>)> = out
        .failed
        .iter()
        .map(|f| (f.subject.clone(), f.error.clone(), f.error_code.clone()))
        .collect();
    assert_eq!(
        failed,
        [(
            AUTHOR.to_owned(),
            scheduled::ALREADY_PENDING.to_owned(),
            Some("InvalidRequest".to_owned())
        )]
    );
    // No E1 call.
    let calls = r.intake.membership.calls.lock().unwrap().clone();
    assert!(calls.is_empty(), "{calls:?}");
    // The rows.
    let (q, _) = scheduled::list(
        &pool,
        1,
        &ListQuery {
            statuses: vec!["pending".into()],
            limit: 50,
            ..ListQuery::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(q.len(), 2);
    let v = q
        .iter()
        .map(|r| scheduled::view(r, Privacy::Shown))
        .find(|v| v["did"] == AUTHOR)
        .unwrap();
    assert_eq!(v["createdBy"], MODERATOR);
    assert_eq!(v["randomizeExecution"], true);
    assert_eq!(v["executeAfter"], "2030-01-01T00:00:00.123Z");
    assert_eq!(v["executeUntil"], "2030-01-01T08:00:00.000Z");
    assert_eq!(
        v["eventData"],
        json!({"$type": TAKEDOWN_TYPE, "comment": "why", "policies": ["spam"], "modTool": tool})
    );
    // Two events per DID, by the caller, nothing else.
    let events: Vec<(String, String, Option<String>, Vec<String>)> = sqlx::query_as(
        "SELECT action, created_by, comment, added_tags FROM moderation_event ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(events.len(), 4, "{events:?}");
    assert_eq!(events[..2], events[2..]);
    assert_eq!(
        events[..2],
        [
            (
                "scheduleTakedownEvent".to_owned(),
                MODERATOR.to_owned(),
                Some("why".to_owned()),
                Vec::new()
            ),
            (
                "modEventTag".to_owned(),
                MODERATOR.to_owned(),
                None,
                vec![scheduled::SCHEDULED_TAG.to_owned()]
            ),
        ]
    );
    for t in ["label", "enforcement_outbox", "inbox_notification"] {
        assert_eq!(
            count(&pool, &format!("SELECT count(*) FROM {t}")).await,
            0,
            "{t}"
        );
    }
    assert_eq!(
        count(
            &pool,
            &format!("SELECT count(*) FROM moderation_subject_status WHERE did = '{OTHER}'")
        )
        .await,
        1,
        "the non-member's status row"
    );
    // The view of the logged event (Ozone's).
    let rows = crate::xrpc::moderation::event_rows_by_ids(&pool, &[1, 2])
        .await
        .unwrap();
    let ev = &views(&pool, &rows).await[0];
    assert_eq!(
        ev["event"],
        json!({"$type": "tools.ozone.moderation.defs#scheduleTakedownEvent", "comment": "why",
               "executeAfter": "2030-01-01T00:00:00.123Z",
               "executeUntil": "2030-01-01T08:00:00.000Z"})
    );
    assert_eq!(ev["modTool"], tool);
    assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());
}

/// Ozone's per-DID window check; unscoped answers; a past time, a
/// taken-down account and the labels hold do not block.
#[crate::testing::cairn_test]
async fn windows_unscoped_and_what_is_not_checked(pool: PgPool) {
    let e = env(&pool).await;
    let m = e.member(MODERATOR, Role::Moderator).await;
    let full = route(e.state.clone(), &pool, scoped(Mode::Full));
    let bad = body(
        &[AUTHOR, OTHER],
        json!({}),
        json!({"executeAfter": "2030-01-02T00:00:00Z", "executeUntil": "2030-01-01T00:00:00Z"}),
    );
    let out = schedule(&full, &m, &bad).await.unwrap();
    assert!(out.succeeded.is_empty());
    assert!(
        out.failed.iter().all(|f| f.error == scheduled::BAD_WINDOW
            && f.error_code.as_deref() == Some("InvalidRequest"))
    );
    assert_eq!(out.failed.len(), 2);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM scheduled_action").await,
        0
    );

    // A taken-down account, a past time, with the labels hold set.
    let ev = crate::model::events::Event::new(
        crate::model::events::EventType::Takedown,
        crate::model::subject::Subject::account(AUTHOR).unwrap(),
        MODERATOR,
    );
    let mut tx = crate::db::OrderedTx::begin(&pool).await.unwrap();
    crate::model::events::write_event(&mut tx, &ev)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    sqlx::query(
        "INSERT INTO service_state (key, value, updated_at) VALUES ($1, 'true', clock_timestamp())",
    )
    .bind(HOLD_KEY)
    .execute(&pool)
    .await
    .unwrap();
    let past = body(
        &[AUTHOR],
        json!({}),
        json!({"executeAt": "2020-01-01T00:00:00Z"}),
    );
    let out = schedule(&full, &m, &past).await.unwrap();
    assert_eq!(out.succeeded, [AUTHOR]);

    // Unscoped: no scope refusal; the tracked account
    // already pending fails only the pending check, the new one is
    // scheduled.
    let unscoped = route(e.state.clone(), &pool, ModeView::Unscoped);
    let out = schedule(
        &unscoped,
        &m,
        &body(
            &[AUTHOR, "did:plc:newzaaaaaaaaaaaaaaaaaaaa"],
            json!({}),
            json!({"executeAt": "2030-01-01T00:00:00Z"}),
        ),
    )
    .await
    .unwrap();
    assert_eq!(out.succeeded, ["did:plc:newzaaaaaaaaaaaaaaaaaaaa"]);
    let codes: Vec<Option<String>> = out.failed.iter().map(|f| f.error_code.clone()).collect();
    assert_eq!(codes, [Some("InvalidRequest".to_owned())]);
}

/// An untracked DID's snapshot is stored, in its own transaction,
/// before its event transaction; the DID is tracked after.
#[crate::testing::cairn_test]
async fn an_untracked_account_is_snapshotted_first(pool: PgPool) {
    let e = env(&pool).await;
    let m = e.member(MODERATOR, Role::Moderator).await;
    let r = route(e.state.clone(), &pool, scoped(Mode::Full));
    let out = schedule(
        &r,
        &m,
        &body(
            &[AUTHOR],
            json!({}),
            json!({"executeAt": "2030-01-01T00:00:00Z"}),
        ),
    )
    .await
    .unwrap();
    assert_eq!(out.succeeded, [AUTHOR]);
    assert_eq!(
        count(
            &pool,
            &format!("SELECT count(*) FROM stored_did_document WHERE did = '{AUTHOR}'")
        )
        .await,
        1,
        "the account's DID document, kept with its snapshot"
    );
    // Its read went through the account's sources (the fakes' PDS).
    assert!(*r.intake.pds.get_calls.lock().unwrap() + *r.intake.index.calls.lock().unwrap() > 0);
    assert_eq!(
        count(
            &pool,
            &format!("SELECT count(*) FROM tracked_account WHERE did = '{AUTHOR}'")
        )
        .await,
        1
    );
}

/// The list's role and shape, the cancel's
/// role, a cancel past a protected `scheduled-takedown` tag and both restore
/// holds, and one DID's failure leaving the others committed.
#[crate::testing::cairn_test]
async fn list_and_cancel(pool: PgPool) {
    let e = env(&pool).await;
    let m = e.member(MODERATOR, Role::Moderator).await;
    let t = e.member(TRIAGE, Role::Triage).await;
    let outsider = e.issuer("did:plc:outsiderzaaaaaaaaaaaaaaa");
    let r = route(e.state.clone(), &pool, scoped(Mode::Full));
    let out = schedule(
        &r,
        &m,
        &body(
            &[AUTHOR, OTHER],
            json!({}),
            json!({"executeAt": "2030-01-01T00:00:00Z"}),
        ),
    )
    .await
    .unwrap();
    assert_eq!(out.succeeded.len(), 2);
    let (s, v) = e
        .post(
            LIST_SCHEDULED_ACTIONS,
            &json!({"statuses": ["pending"]}),
            Some(&t),
        )
        .await;
    assert_eq!(s, 200, "triage may list: {v}");
    assert_eq!(v["actions"].as_array().unwrap().len(), 2);
    assert!(v["cursor"].is_string(), "Q7");
    let (s, _) = e
        .post(
            LIST_SCHEDULED_ACTIONS,
            &json!({"statuses": ["pending"]}),
            Some(&outsider),
        )
        .await;
    assert_eq!(s, 401);
    let (s, v) = e
        .post(
            LIST_SCHEDULED_ACTIONS,
            &json!({"statuses": ["pending"], "cursor": "12abc"}),
            Some(&t),
        )
        .await;
    assert_eq!((s, v["error"].as_str()), (400, Some("InvalidRequest")));
    let (s, v) = e
        .post(
            LIST_SCHEDULED_ACTIONS,
            &json!({"statuses": ["soon"]}),
            Some(&t),
        )
        .await;
    assert_eq!(
        (s, v["message"].as_str()),
        (400, Some("Invalid scheduled action status"))
    );
    // Cancel: triage is 401 and changes nothing.
    let (s, _) = e
        .post(
            CANCEL_SCHEDULED_ACTIONS,
            &json!({"subjects": [AUTHOR]}),
            Some(&t),
        )
        .await;
    assert_eq!(s, 401);
    // A protected scheduled-takedown tag and both holds set.
    sqlx::query(
        "INSERT INTO setting (key, did, value, scope, created_by, last_updated_by, created_at,
                              updated_at)
         VALUES ('tools.ozone.setting.protectedTags', 'did:web:mod.example',
                 '{\"scheduled-takedown\": {\"moderators\": [\"did:plc:nobodyzaaaaaaaaaaaaaaaaa\"]}}', 'instance',
                 $1, $1, clock_timestamp(), clock_timestamp())",
    )
    .bind(MODERATOR)
    .execute(&pool)
    .await
    .unwrap();
    for k in [HOLD_KEY, crate::workers::reverser::TIMED_HOLD_KEY] {
        sqlx::query(
            "INSERT INTO service_state (key, value, updated_at) VALUES ($1, 'true', clock_timestamp())
             ON CONFLICT (key) DO UPDATE SET value = 'true'",
        )
        .bind(k)
        .execute(&pool)
        .await
        .unwrap();
    }
    let (s, v) = e
        .post(
            CANCEL_SCHEDULED_ACTIONS,
            &json!({"subjects": [AUTHOR, "did:plc:neverzaaaaaaaaaaaaaaaaaa", OTHER], "comment": "c"}),
            Some(&m),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["succeeded"], json!([AUTHOR, OTHER]));
    assert_eq!(
        v["failed"],
        json!([{"subject": "did:plc:neverzaaaaaaaaaaaaaaaaaa", "error": scheduled::NOTHING_PENDING,
                "errorCode": "NoPendingActions"}])
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM scheduled_action WHERE status = 'cancelled'"
        )
        .await,
        2
    );
    let tags: Vec<String> = sqlx::query_scalar(
        "SELECT tags FROM moderation_subject_status WHERE did = $1 AND record_path = ''",
    )
    .bind(AUTHOR)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(tags.is_empty(), "{tags:?}");
    assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());
}

/// `scheduleAction` on labeler 2's origin writes a
/// row, its events and its status in labeler 2's case space; each origin
/// lists only its own rows; a cancel on the primary's origin finds nothing
/// of labeler 2's to cancel.
#[crate::testing::cairn_test]
async fn each_labeler_schedules_lists_and_cancels_its_own(pool: PgPool) {
    let e = env(&pool).await;
    let m = e.member(MODERATOR, Role::Moderator).await;
    let l2 = e.second_labeler().await;
    let r = route(l2.state.clone(), &pool, scoped(Mode::Full));
    let mut h = HeaderMap::new();
    let token = m.token(|_, c| {
        c.aud = crate::testing::labelers::L2_DID.into();
        c.lxm = SCHEDULE_ACTION.into();
    });
    h.insert(
        axum::http::header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
    );
    let b = body(
        &[AUTHOR],
        json!({}),
        json!({"executeAt": "2030-01-01T00:00:00Z"}),
    );
    let out = handle_schedule(&r, &h, &serde_json::to_vec(&b).unwrap())
        .await
        .unwrap();
    assert_eq!(out.succeeded, [AUTHOR], "{:?}", out.failed);
    let labelers: Vec<i64> = sqlx::query_scalar(
        "SELECT labeler_id FROM scheduled_action
         UNION ALL SELECT labeler_id FROM moderation_event
         UNION ALL SELECT labeler_id FROM moderation_subject_status",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(
        !labelers.is_empty() && labelers.iter().all(|l| *l == 2),
        "{labelers:?}"
    );
    let list = json!({"statuses": ["pending"]});
    let (s, v) = l2.post(LIST_SCHEDULED_ACTIONS, &list, Some(&m)).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["actions"].as_array().unwrap().len(), 1);
    let (s, v) = e.post(LIST_SCHEDULED_ACTIONS, &list, Some(&m)).await;
    assert_eq!(s, 200, "{v}");
    assert!(v["actions"].as_array().unwrap().is_empty(), "{v}");
    // The primary's origin has nothing pending for the DID.
    let (s, v) = e
        .post(
            CANCEL_SCHEDULED_ACTIONS,
            &json!({"subjects": [AUTHOR]}),
            Some(&m),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["failed"][0]["errorCode"], "NoPendingActions");
    let (s, v) = l2
        .post(
            CANCEL_SCHEDULED_ACTIONS,
            &json!({"subjects": [AUTHOR]}),
            Some(&m),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["succeeded"], json!([AUTHOR]));
}

/// The three methods are on the public origin only: the kryphocron
/// twin's host answers 404, the public one serves them.
#[crate::testing::cairn_test]
async fn absent_from_the_kryphocron_origin(pool: PgPool) {
    let e = env(&pool).await;
    let t = e.member(TRIAGE, Role::Triage).await;
    for nsid in [
        SCHEDULE_ACTION,
        LIST_SCHEDULED_ACTIONS,
        CANCEL_SCHEDULED_ACTIONS,
    ] {
        let status = reqwest::Client::new()
            .post(e.url(&format!("/xrpc/{nsid}")))
            .header("host", "labels-kryphocron.mod.example")
            .bearer_auth(t.token(|_, c| c.lxm = nsid.into()))
            .json(&json!({"statuses": ["pending"], "subjects": []}))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16();
        assert_eq!(status, 404, "{nsid}");
    }
    let (s, _) = e
        .post(
            LIST_SCHEDULED_ACTIONS,
            &json!({"statuses": ["pending"]}),
            Some(&t),
        )
        .await;
    assert_eq!(s, 200);
}

/// Through `emitEvent` a triage member logs either type; it
/// schedules and cancels nothing.
#[crate::testing::cairn_test]
async fn emit_event_logs_the_two_types_only(pool: PgPool) {
    use crate::xrpc::emit_event::{EMIT_EVENT, admit_event, run_emit};
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, scoped(Mode::Community));
    let t = e.member(TRIAGE, Role::Triage).await;
    for (name, extra) in [
        (
            "scheduleTakedownEvent",
            json!({"executeAt": "2030-01-01T00:00:00.999999Z"}),
        ),
        ("cancelScheduledTakedownEvent", json!({})),
    ] {
        let mut ev = extra;
        ev["$type"] = format!("tools.ozone.moderation.defs#{name}").into();
        ev["comment"] = "c".into();
        let b = json!({"event": ev,
                       "subject": {"$type": "com.atproto.admin.defs#repoRef", "did": AUTHOR},
                       "createdBy": TRIAGE});
        let (ev, role) = admit_event(
            &r,
            &bearer(&t, EMIT_EVENT),
            &serde_json::to_vec(&b).unwrap(),
        )
        .await
        .unwrap_or_else(|e| panic!("{name}: {e} {:?}", e.body()));
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        run_emit(r.clone(), ev, role, deadline).await.unwrap();
    }
    assert_eq!(
        count(&pool, "SELECT count(*) FROM scheduled_action").await,
        0
    );
    let rows = crate::xrpc::moderation::event_rows_by_ids(&pool, &[1, 2])
        .await
        .unwrap();
    let views = views(&pool, &rows).await;
    assert_eq!(views[0]["event"]["executeAt"], "2030-01-01T00:00:00.999Z");
    assert_eq!(
        views[1]["event"],
        json!({"$type": "tools.ozone.moderation.defs#cancelScheduledTakedownEvent",
               "comment": "c"})
    );
}

/// Altering a stored `execute_at` on a `scheduleTakedownEvent`
/// row is detected; `emitEvent`'s two event types are logged only.
#[crate::testing::cairn_test]
async fn audit_and_the_logged_event_types(pool: PgPool) {
    let e = env(&pool).await;
    let m = e.member(MODERATOR, Role::Moderator).await;
    let r = route(e.state.clone(), &pool, scoped(Mode::Full));
    schedule(
        &r,
        &m,
        &body(
            &[AUTHOR],
            json!({}),
            json!({"executeAt": "2030-01-01T00:00:00Z"}),
        ),
    )
    .await
    .unwrap();
    assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());
    sqlx::query(
        "UPDATE moderation_event SET execute_at = execute_at + interval '1 day'
         WHERE action = 'scheduleTakedownEvent'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let report = crate::db::audit::verify(&pool).await.unwrap();
    assert_eq!(report.broken.len(), 1, "{report:?}");
}
