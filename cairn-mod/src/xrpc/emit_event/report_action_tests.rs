//! `reportAction` on `emitEvent` end to end.

use axum::http::HeaderValue;
use chrono::{DateTime, Utc};
use serde_json::json;
use sqlx::PgPool;

use super::*;
use crate::auth::service::tests::Issuer;
use crate::config::Mode;
use crate::intake::tests::{
    AUTHOR, Appview, E1, Index, Records, Resolver, cid_of, e5_version, intake, pub_uri, scoped,
};
use crate::testing::fixtures::{ReportFixture, TestSubject};
use crate::xrpc::tests::env;

type Route = EmitRoute<E1, Index, Records, Appview, Resolver>;

mod cascade;
mod scope;

const MODERATOR: &str = "did:plc:moderatorzaaaaaaaaaaaaaa";
const TRIAGE: &str = "did:plc:triagezaaaaaaaaaaaaaaaaa";

fn route(app: AppState, pool: &PgPool) -> Route {
    EmitRoute {
        app,
        intake: Arc::new(intake(pool, scoped(Mode::Community))),
        background: Arc::new(Index::default()),
        reasons: ReasonList::default_list().into(),
        label_values: LabelValues::default_set().into(),
        pusher: Some(PusherHandle::new()),
        mailer: None,
    }
}

fn bearer(who: &Issuer) -> HeaderMap {
    let mut h = HeaderMap::new();
    let token = who.token(|_, c| c.lxm = EMIT_EVENT.into());
    h.insert(
        axum::http::header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
    );
    h
}

fn ev(name: &str, fields: Value) -> Value {
    let mut e = fields;
    e["$type"] = format!("tools.ozone.moderation.defs#{name}").into();
    e
}

fn account(did: &str) -> Value {
    json!({"$type": "com.atproto.admin.defs#repoRef", "did": did})
}

async fn emit(r: &Route, who: &Issuer, b: &Value) -> Result<Value, XrpcError> {
    handle(r.clone(), &bearer(who), &serde_json::to_vec(b).unwrap()).await
}

async fn count(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

#[derive(Debug, sqlx::FromRow)]
struct Rep {
    status: String,
    action_event_ids: Option<Vec<i64>>,
    action_note: Option<String>,
    updated_at: DateTime<Utc>,
    closed_at: Option<DateTime<Utc>>,
}

async fn rep(pool: &PgPool, id: i64) -> Rep {
    sqlx::query_as(
        "SELECT status, action_event_ids, action_note, updated_at, closed_at
         FROM report WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn last_activity(pool: &PgPool, id: i64) -> Option<(String, Option<String>, Option<Value>)> {
    sqlx::query_as(
        "SELECT activity_type, public_note, meta FROM report_activity
         WHERE report_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
    .unwrap()
}

async fn chain_tip(pool: &PgPool) -> (i64, i64) {
    sqlx::query_as("SELECT count(*), coalesce(max(chain_seq), 0) FROM moderation_event")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// An acknowledge with `{ids: [r1]}` closes r1 `linked` with the
/// event's id, appends it and sets the note; report times are never earlier
/// than the event's; `{all}` skips assigned, escalated and permanently
/// claimed reports; an account event never reaches the account's records.
#[crate::testing::cairn_test]
async fn an_acknowledge_closes_linked_reports(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool);
    let t = e.member(TRIAGE, Role::Triage).await;
    let subject = TestSubject::account(AUTHOR);
    let (r1, _) = ReportFixture::new(&subject).insert(&pool).await;
    let (r2, _) = ReportFixture::new(&subject).insert(&pool).await;
    let (assigned, _) = ReportFixture::new(&subject)
        .status("assigned")
        .insert(&pool)
        .await;
    let (escalated, _) = ReportFixture::new(&subject)
        .status("escalated")
        .insert(&pool)
        .await;
    let (claimed, _) = ReportFixture::new(&subject).insert(&pool).await;
    sqlx::query(
        "INSERT INTO moderator_assignment (did, report_id, start_at)
         VALUES ('did:plc:mzaaaaaaaaaaaaaaaaaaaaaa', $1, clock_timestamp())",
    )
    .bind(claimed)
    .execute(&pool)
    .await
    .unwrap();
    let (on_record, _) = ReportFixture::new(&TestSubject::kryphocron_post(AUTHOR, "1"))
        .insert(&pool)
        .await;
    let out = emit(
        &r,
        &t,
        &json!({"event": ev("modEventAcknowledge", json!({})), "subject": account(AUTHOR),
                "modTool": {"name": "panel", "meta": {"k": 1}},
                "reportAction": {"ids": [r1], "note": "thanks"}}),
    )
    .await
    .unwrap();
    let event_id = out["id"].as_i64().unwrap();
    let event_at: DateTime<Utc> =
        sqlx::query_scalar("SELECT created_at FROM moderation_event WHERE id = $1")
            .bind(event_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    let a = rep(&pool, r1).await;
    assert_eq!(a.status, "closed");
    assert_eq!(a.action_event_ids, Some(vec![event_id]));
    assert_eq!(a.action_note.as_deref(), Some("thanks"));
    assert!(a.updated_at >= event_at, "report time after the event's");
    assert_eq!(a.closed_at, Some(a.updated_at));
    assert_eq!(
        last_activity(&pool, r1).await,
        Some((
            "closeActivity".to_owned(),
            Some("thanks".to_owned()),
            Some(json!({"k": 1, "source": "panel", "resolution": "linked",
                        "actionEventId": event_id}))
        ))
    );
    assert_eq!(rep(&pool, r2).await.status, "open", "only r1");

    let out = emit(
        &r,
        &t,
        &json!({"event": ev("modEventAcknowledge", json!({})), "subject": account(AUTHOR),
                "reportAction": {"all": true}}),
    )
    .await
    .unwrap();
    let second = out["id"].as_i64().unwrap();
    assert_eq!(rep(&pool, r2).await.status, "closed");
    assert_eq!(rep(&pool, r2).await.action_note, None);
    assert_eq!(
        last_activity(&pool, r2).await.unwrap().2,
        Some(json!({"resolution": "linked", "actionEventId": second})),
        "no modTool: just the two keys"
    );
    for (id, want) in [
        (assigned, "assigned"),
        (escalated, "escalated"),
        (claimed, "open"),
        (on_record, "open"),
    ] {
        assert_eq!(rep(&pool, id).await.status, want, "{id}");
    }
    // An escalate with `all` reaches the assigned report.
    emit(
        &r,
        &t,
        &json!({"event": ev("modEventEscalate", json!({})), "subject": account(AUTHOR),
                "reportAction": {"all": true}}),
    )
    .await
    .unwrap();
    assert_eq!(rep(&pool, assigned).await.status, "escalated");
    assert_eq!(rep(&pool, claimed).await.status, "escalated");
    let (kind, _, meta) = last_activity(&pool, assigned).await.unwrap();
    assert_eq!((kind.as_str(), meta), ("escalationActivity", None));
}

/// `{ids: [a closed report]}` is `400` and writes no event, status,
/// label, outbox, audit or report row; the takedown's capture read never
/// runs (the lock-free check).
#[crate::testing::cairn_test]
async fn a_bad_ids_rolls_the_whole_event_back(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool);
    let m = e.member(MODERATOR, Role::Moderator).await;
    let post = TestSubject::public_post(AUTHOR, "1");
    let (closed, _) = ReportFixture::new(&post)
        .status("closed")
        .insert(&pool)
        .await;
    let (other, _) = ReportFixture::new(&TestSubject::account("did:plc:elsezaaaaaaaaaaaaaaaaaaa"))
        .insert(&pool)
        .await;
    let before = chain_tip(&pool).await;
    let statuses = count(&pool, "SELECT count(*) FROM moderation_subject_status").await;
    let cid = cid_of(&json!({"$type": "app.bsky.feed.post", "text": "x"}));
    for (ids, msg) in [
        (vec![closed], "No matching reports"),
        (vec![other], "No matching reports"),
        (vec![closed + 1000], "No matching reports"),
    ] {
        let err = emit(
            &r,
            &m,
            &json!({"event": ev("modEventTakedown", json!({})),
                    "subject": {"$type": "com.atproto.repo.strongRef", "uri": pub_uri(), "cid": cid},
                    "reportAction": {"ids": ids}}),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status().as_u16(), 400);
        assert_eq!(&*err.body().error, "InvalidRequest");
        assert!(
            err.body().message.as_deref().unwrap_or("").contains(msg),
            "{:?}",
            err.body()
        );
    }
    assert_eq!(*r.intake.index.calls.lock().unwrap(), 0, "no capture read");
    assert_eq!(chain_tip(&pool).await, before, "no event, no audit row");
    assert_eq!(
        count(&pool, "SELECT count(*) FROM moderation_subject_status").await,
        statuses
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM label").await
            + count(&pool, "SELECT count(*) FROM enforcement_outbox").await
            + count(&pool, "SELECT count(*) FROM report_activity").await,
        0
    );
    // A partial match names the missing ids.
    let (open, _) = ReportFixture::new(&TestSubject::account(AUTHOR))
        .insert(&pool)
        .await;
    let before = chain_tip(&pool).await;
    let t = e.member(TRIAGE, Role::Triage).await;
    let err = emit(
        &r,
        &t,
        &json!({"event": ev("modEventComment", json!({})), "subject": account(AUTHOR),
                "reportAction": {"ids": [open, closed]}}),
    )
    .await
    .unwrap_err();
    assert!(
        err.body()
            .message
            .as_deref()
            .unwrap_or("")
            .contains(&format!("Report IDs {closed} do not exist")),
        "{:?}",
        err.body()
    );
    assert_eq!(rep(&pool, open).await.status, "open");
    assert_eq!(chain_tip(&pool).await, before);
}

/// The shape check runs with the stateless checks; an event type that
/// changes no report (resolveAppeal) validates `ids` and changes nothing;
/// a takedown with `durationInHours: 0` and `reportAction` is permanent.
#[crate::testing::cairn_test]
async fn shape_resolve_appeal_and_permanent_takedown(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool);
    let m = e.member(MODERATOR, Role::Moderator).await;
    for bad in [
        json!({}),
        json!({"ids": []}),
        json!({"all": false}),
        json!({"ids": [1], "note": "a\u{0}"}),
        json!({"ids": "1"}),
    ] {
        let err = emit(
            &r,
            &m,
            &json!({"event": ev("modEventComment", json!({})), "subject": account(AUTHOR),
                    "reportAction": bad}),
        )
        .await
        .unwrap_err();
        assert_eq!(&*err.body().error, "InvalidRequest", "{bad}");
    }
    let subject = TestSubject::account(AUTHOR);
    let (open, _) = ReportFixture::new(&subject).insert(&pool).await;
    let out = emit(
        &r,
        &m,
        &json!({"event": ev("modEventResolveAppeal", json!({})), "subject": account(AUTHOR),
                "reportAction": {"ids": [open]}}),
    )
    .await
    .unwrap();
    assert!(out["id"].is_i64());
    let a = rep(&pool, open).await;
    assert_eq!((a.status.as_str(), a.action_event_ids), ("open", None));
    assert!(last_activity(&pool, open).await.is_none());

    *r.intake.index.answer.lock().unwrap() = Some(e5_version(&json!({
        "$type": "app.bsky.actor.profile", "displayName": "a"
    })));
    let out = emit(
        &r,
        &m,
        &json!({"event": ev("modEventTakedown", json!({"durationInHours": 0})),
                "subject": account(AUTHOR), "reportAction": {"ids": [open]}}),
    )
    .await
    .unwrap();
    assert_eq!(rep(&pool, open).await.status, "closed");
    let (suspend, takendown): (Option<DateTime<Utc>>, bool) = sqlx::query_as(
        "SELECT suspend_until, takendown FROM moderation_subject_status
         WHERE did = $1 AND record_path = ''",
    )
    .bind(AUTHOR)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((suspend, takendown), (None, true), "permanent");
    assert!(out["id"].is_i64());
}

/// Where cairn's check order differs from Ozone's: a
/// request failing both `DuplicateExternalId` and the `ids` check gets the
/// `reportAction` error.
#[crate::testing::cairn_test]
async fn the_ids_check_comes_before_duplicate_external_id(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool);
    let t = e.member(TRIAGE, Role::Triage).await;
    emit(
        &r,
        &t,
        &json!({"event": ev("modEventComment", json!({})), "subject": account(AUTHOR),
                "externalId": "x-1"}),
    )
    .await
    .unwrap();
    let err = emit(
        &r,
        &t,
        &json!({"event": ev("modEventComment", json!({})), "subject": account(AUTHOR),
                "externalId": "x-1", "reportAction": {"ids": [999]}}),
    )
    .await
    .unwrap_err();
    assert_eq!(&*err.body().error, "InvalidRequest");
    let err = emit(
        &r,
        &t,
        &json!({"event": ev("modEventComment", json!({})), "subject": account(AUTHOR),
                "externalId": "x-1"}),
    )
    .await
    .unwrap_err();
    assert_eq!(&*err.body().error, "DuplicateExternalId");
}
