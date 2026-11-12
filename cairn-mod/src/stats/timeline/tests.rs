//! The account timeline.

use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde_json::json;
use sqlx::PgPool;
use url::Url;

use super::*;
use crate::clients::http::{FetchPolicy, HttpClient};
use crate::clock::ManualClock;
use crate::testing::fixtures::{EventFixture, TestSubject};
use crate::testing::{Reply, StubServer};

const DID: &str = "did:plc:timeline";

async fn resolver() -> (StubServer, DidResolver) {
    let stub = StubServer::start().await;
    let r = DidResolver::with(
        HttpClient::with_policy(FetchPolicy {
            allow_http: true,
            allow_private: true,
        }),
        Url::parse(&stub.url()).unwrap(),
        Arc::new(ManualClock::at(Utc::now())),
    );
    (stub, r)
}

fn t(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
}

async fn event_at(pool: &PgPool, action: &str, s: &TestSubject, at: &str) {
    let id = EventFixture::new(action, s)
        .comment("SECRET COMMENT")
        .insert(pool)
        .await;
    sqlx::query("UPDATE moderation_event SET created_at = $2 WHERE id = $1")
        .bind(id)
        .bind(t(at))
        .execute(pool)
        .await
        .unwrap();
}

async fn hosting(pool: &PgPool, kind: &str, uri: Option<&str>, relay: &str, seq: i64, at: &str) {
    let record = kind == "record";
    sqlx::query(
        "INSERT INTO hosting_event (did, uri, kind, op, status, active, cid, rev, handle, relay,
                                    seq, event_time, received_at)
         VALUES ($1, $2, $3, CASE WHEN $4 THEN 'create' END, NULL,
                 CASE WHEN $3 = 'account' THEN true END,
                 CASE WHEN $4 THEN 'bafycid' END, CASE WHEN $4 THEN 'rev1' END, NULL,
                 $5, $6, '2026-01-01T00:00:00Z', $7)",
    )
    .bind(DID)
    .bind(uri)
    .bind(kind)
    .bind(record)
    .bind(relay)
    .bind(seq)
    .bind(t(at))
    .execute(pool)
    .await
    .unwrap();
}

fn audit(kind: &str, at: &str) -> serde_json::Value {
    json!({"did": DID, "cid": "bafy", "nullified": false, "createdAt": at,
           "operation": {"type": kind, "sig": "x", "prev": null}})
}

///: record and account events on two days, an account frame from
/// two relays counted once, full NSIDs, PLC days after the event days.
#[crate::testing::cairn_test]
async fn events_relay_rows_and_plc_history(pool: PgPool) {
    let post = TestSubject::record(DID, "app.bsky.feed.post", "1");
    let post2 = TestSubject::record(DID, "app.bsky.feed.post", "2");
    let acct = TestSubject::account(DID);
    event_at(&pool, "modEventTakedown", &post, "2026-01-02T10:00:00Z").await;
    event_at(&pool, "modEventTakedown", &post2, "2026-01-02T11:00:00Z").await;
    event_at(&pool, "modEventLabel", &acct, "2026-01-02T12:00:00Z").await;
    event_at(&pool, "modEventLabel", &acct, "2026-01-02T23:30:00Z").await;
    event_at(&pool, "modEventComment", &acct, "2026-01-01T09:00:00Z").await;
    // Another DID's event is not counted.
    event_at(
        &pool,
        "modEventLabel",
        &TestSubject::account("did:plc:else"),
        "2026-01-02T12:00:00Z",
    )
    .await;
    hosting(&pool, "account", None, "wss://a", 1, "2026-01-01T08:00:00Z").await;
    hosting(&pool, "account", None, "wss://b", 7, "2026-01-01T08:00:01Z").await;
    hosting(
        &pool,
        "record",
        Some("at://did:plc:timeline/app.bsky.feed.post/1"),
        "wss://a",
        2,
        "2026-01-01T08:30:00Z",
    )
    .await;
    hosting(&pool, "sync", None, "wss://a", 3, "2026-01-01T08:40:00Z").await;
    let (stub, r) = resolver().await;
    stub.script(
        "GET",
        &format!("/{DID}/log/audit"),
        [Reply::json(
            200,
            &json!([
                audit("create", "2025-12-01T00:00:00Z"),
                audit("plc_operation", "2026-01-02T05:00:00Z"),
                audit("plc_operation", "2025-12-01T03:00:00Z"),
                audit("something_new", "2025-12-05T00:00:00Z"),
            ]),
        )],
    );
    let tl = account_timeline(&pool, 1, &r, DID).await.unwrap();
    assert!(!tl.plc_failed);
    let v = tl.view();
    let d = "tools.ozone.moderation.defs#";
    assert_eq!(
        v,
        json!({"timeline": [
            {"day": "2026-01-02", "summary": [
                {"eventSubjectType": "account", "eventType": format!("{d}modEventLabel"), "count": 2},
                {"eventSubjectType": "record", "eventType": format!("{d}modEventTakedown"), "count": 1},
                {"eventSubjectType": "record", "eventType": format!("{d}modEventTakedown"), "count": 1},
                {"eventSubjectType": "account", "eventType": format!("{d}timelineEventPlcOperation"), "count": 1},
            ]},
            {"day": "2026-01-01", "summary": [
                {"eventSubjectType": "account", "eventType": format!("{d}accountEvent"), "count": 1},
                {"eventSubjectType": "account", "eventType": format!("{d}modEventComment"), "count": 1},
                {"eventSubjectType": "record", "eventType": format!("{d}recordEvent"), "count": 1},
            ]},
            {"day": "2025-12-01", "summary": [
                {"eventSubjectType": "account", "eventType": format!("{d}timelineEventPlcCreate"), "count": 1},
                {"eventSubjectType": "account", "eventType": format!("{d}timelineEventPlcOperation"), "count": 1},
            ]},
        ]})
    );
    assert!(!v.to_string().contains("SECRET"), "no comment");
    assert!(!v.to_string().contains("at://"), "no subject URI");
    assert_eq!(stub.requests().len(), 1, "one PLC read, nothing else");
}

/// A PLC timeout answers within 6 s without PLC entries; a did:web has
/// none and makes no request; an unknown DID answers an empty timeline.
#[crate::testing::cairn_test]
async fn plc_failures_contribute_nothing(pool: PgPool) {
    let (stub, r) = resolver().await;
    stub.script(
        "GET",
        &format!("/{DID}/log/audit"),
        [Reply::status(200).delay(Duration::from_secs(8))],
    );
    let started = Instant::now();
    let tl = account_timeline(&pool, 1, &r, DID).await.unwrap();
    assert!(started.elapsed() < Duration::from_secs(6));
    assert!(tl.plc_failed);
    assert_eq!(tl.view(), json!({"timeline": []}));
    let tl = account_timeline(&pool, 1, &r, "did:web:example.com")
        .await
        .unwrap();
    assert!(!tl.plc_failed);
    assert_eq!(tl.view(), json!({"timeline": []}));
    assert_eq!(stub.requests().len(), 1);
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM tracked_account")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 0, "writes nothing");
}
