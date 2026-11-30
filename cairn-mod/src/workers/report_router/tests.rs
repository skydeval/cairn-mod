//! The router worker and the drain.

use std::time::Duration;

use sqlx::PgPool;

use super::*;
use crate::db::OrderedTx;
use crate::db::audit::{self, NewEvent};
use crate::testing::fixtures::{EventFixture, TestSubject};

const SERVICE: &str = "did:web:mod.example";
const SPAM: &str = "tools.ozone.report.defs#reasonMisleadingSpam";

fn router(pool: &PgPool) -> ReportRouter {
    ReportRouter {
        pool: pool.clone(),
        service_did: SERVICE.to_owned(),
    }
}

async fn count(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

async fn cursor(pool: &PgPool) -> i64 {
    sqlx::query_scalar(
        "SELECT (value->>'event_id')::bigint FROM service_state WHERE key = 'report_router_cursor'",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Every report event has exactly one ticket, with its event's time.
async fn one_ticket_per_event(pool: &PgPool) {
    let bad: i64 = count(
        pool,
        "SELECT count(*) FROM moderation_event e
         WHERE e.action = 'modEventReport'
           AND (SELECT count(*) FROM report r
                WHERE r.event_id = e.id AND r.created_at = e.created_at) <> 1",
    )
    .await;
    assert_eq!(bad, 0, "an event without exactly one ticket");
    assert_eq!(
        count(pool, "SELECT count(*) FROM report").await,
        count(
            pool,
            "SELECT count(*) FROM moderation_event WHERE action = 'modEventReport'"
        )
        .await
    );
}

/// A report is materialized by the next tick, `open` with
/// `queue_id = -1` when no queue exists.
#[crate::testing::cairn_test]
async fn a_report_is_materialized_by_one_tick(pool: PgPool) {
    let ev = EventFixture::new(
        "modEventReport",
        &TestSubject::account("did:plc:azaaaaaaaaaaaaaaaaaaaaaa"),
    )
    .report_type(SPAM)
    .insert(&pool)
    .await;
    let out = router(&pool).tick().await.unwrap();
    assert_eq!((out.inserted, out.cursor), (1, ev));
    let (status, queue): (String, i32) =
        sqlx::query_as("SELECT status, queue_id FROM report WHERE event_id = $1")
            .bind(ev)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((status.as_str(), queue), ("open", -1));
    // A second tick (a restart) adds nothing.
    assert_eq!(router(&pool).tick().await.unwrap().inserted, 0);
    one_ticket_per_event(&pool).await;
}

/// The drain materializes a backlog of old reports in batches of
/// 100 with their original `created_at` (not in id order), leaves the
/// cursor at the highest report event id, and is idempotent.
#[crate::testing::cairn_test]
async fn drain_materializes_a_backlog(pool: PgPool) {
    let mut last = 0;
    for i in 0..250 {
        let subject =
            TestSubject::kryphocron_post("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", &i.to_string());
        last = EventFixture::new("modEventReport", &subject)
            .report_type(SPAM)
            .insert(&pool)
            .await;
        // Old times, not monotone in id.
        sqlx::query(
            "UPDATE moderation_event
             SET created_at = created_at - make_interval(days => 30 - ($2 % 7))
             WHERE id = $1",
        )
        .bind(last)
        .bind(i)
        .execute(&pool)
        .await
        .unwrap();
    }
    // A later non-report event is not a report.
    EventFixture::new(
        "modEventComment",
        &TestSubject::account("did:plc:azaaaaaaaaaaaaaaaaaaaaaa"),
    )
    .insert(&pool)
    .await;
    let d = drain(&pool, SERVICE).await.unwrap();
    assert_eq!(
        d,
        Drained {
            batches: 3,
            inserted: 250,
            skipped: 0,
            cursor: last,
        }
    );
    assert_eq!(cursor(&pool).await, last);
    one_ticket_per_event(&pool).await;
    let again = drain(&pool, SERVICE).await.unwrap();
    assert_eq!((again.batches, again.inserted, again.cursor), (0, 0, last));
}

/// The id-after-lock invariant the router relies on: writers that append
/// report events through the chain-tip lock, some holding their transaction
/// open, while the router runs; afterwards every event has one ticket and
/// nothing was skipped (scaled down).
#[crate::testing::cairn_test]
async fn concurrent_writers_and_the_router_miss_nothing(pool: PgPool) {
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let r = router(&pool);
    let flag = done.clone();
    let routing = tokio::spawn(async move {
        let mut skipped = 0;
        while !flag.load(std::sync::atomic::Ordering::SeqCst) {
            skipped += r.tick().await.unwrap().skipped;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        skipped
    });
    let mut writers = Vec::new();
    for w in 0..6 {
        let pool = pool.clone();
        writers.push(tokio::spawn(async move {
            for n in 0..25 {
                let mut tx = OrderedTx::begin(&pool).await.unwrap();
                tx.lock_chain_tip().await.unwrap();
                audit::append_event(
                    &mut tx,
                    &NewEvent {
                        action: "modEventReport".into(),
                        subject_type: "account".into(),
                        subject_did: crate::testing::plc(&format!("w{w}")),
                        report_type: Some(SPAM.into()),
                        created_by: "did:plc:reporterzaaaaaaaaaaaaaaa".into(),
                        meta: serde_json::json!({}),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
                if n % 5 == 0 {
                    // Hold the drawn id uncommitted while the router runs.
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                tx.commit().await.unwrap();
            }
        }));
    }
    for w in writers {
        w.await.unwrap();
    }
    done.store(true, std::sync::atomic::Ordering::SeqCst);
    let skipped = routing.await.unwrap();
    let rest = drain(&pool, SERVICE).await.unwrap();
    assert_eq!(skipped + rest.skipped, 0);
    assert_eq!(count(&pool, "SELECT count(*) FROM report").await, 150);
    one_ticket_per_event(&pool).await;
    let max: i64 = count(
        &pool,
        "SELECT max(id) FROM moderation_event WHERE action = 'modEventReport'",
    )
    .await;
    assert_eq!(cursor(&pool).await, max);
}

/// The drain and a running router serialize on the cursor row: while one
/// transaction holds it, a batch waits.
#[crate::testing::cairn_test]
async fn batches_serialize_on_the_cursor_row(pool: PgPool) {
    EventFixture::new(
        "modEventReport",
        &TestSubject::account("did:plc:azaaaaaaaaaaaaaaaaaaaaaa"),
    )
    .report_type(SPAM)
    .insert(&pool)
    .await;
    let mut held = OrderedTx::begin(&pool).await.unwrap();
    held.lock_router_cursor().await.unwrap();
    let p = pool.clone();
    let waiting = tokio::spawn(async move { drain(&p, SERVICE).await.unwrap() });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!waiting.is_finished(), "the drain waits for the cursor row");
    assert_eq!(count(&pool, "SELECT count(*) FROM report").await, 0);
    held.commit().await.unwrap();
    let d = waiting.await.unwrap();
    assert_eq!(d.inserted, 1);
}

/// `/metrics` carries the skipped counter at 0 before any skip.
#[test]
fn the_skipped_counter_is_rendered_at_zero() {
    let (recorder, m) = crate::telemetry::metrics::Metrics::unregistered();
    assert!(!m.render().contains(SKIPPED_METRIC));
    metrics::with_local_recorder(&recorder, register_metrics);
    let body = m.render();
    assert!(
        body.lines().any(|l| l == format!("{SKIPPED_METRIC} 0")),
        "{body}"
    );
}

/// With levels and a mapping, a mapped
/// report's ticket gets the level, score and target; an unmapped reason
/// stays null; `routeReports` re-stamps after the mapping changes.
#[crate::testing::cairn_test]
async fn report_priority_is_stamped_and_restamped(pool: PgPool) {
    use crate::auth::roles::Role;
    use crate::model::settings::{self, Scope, Upsert};
    let put = |key: &'static str, value: serde_json::Value| {
        let pool = pool.clone();
        async move {
            settings::upsert(
                &pool,
                crate::model::labeler::PRIMARY,
                SERVICE,
                "did:plc:adminzaaaaaaaaaaaaaaaaaa",
                Role::Admin,
                &Upsert {
                    key: key.into(),
                    scope: Scope::Instance,
                    value,
                    description: None,
                    manager_role: Some(settings::ROLE_ADMIN.into()),
                },
            )
            .await
            .unwrap();
        }
    };
    put(
        settings::PRIORITY_LEVELS,
        serde_json::json!({
            "high": {"name": "High", "targetResolutionMinutes": 60, "score": 90},
            "low": {"name": "Low", "targetResolutionMinutes": 600, "score": 10}}),
    )
    .await;
    put(
        settings::REPORT_PRIORITY_LEVELS,
        serde_json::json!({SPAM: "high"}),
    )
    .await;
    let spam = EventFixture::new(
        "modEventReport",
        &TestSubject::account("did:plc:azaaaaaaaaaaaaaaaaaaaaaa"),
    )
    .report_type(SPAM)
    .insert(&pool)
    .await;
    let other = EventFixture::new(
        "modEventReport",
        &TestSubject::account("did:plc:bzaaaaaaaaaaaaaaaaaaaaaa"),
    )
    .report_type("tools.ozone.report.defs#reasonRude")
    .insert(&pool)
    .await;
    router(&pool).tick().await.unwrap();
    type P = (Option<String>, Option<i32>, Option<i32>);
    let stamp = |ev: i64| {
        let pool = pool.clone();
        async move {
            sqlx::query_as::<_, P>(
                "SELECT priority_level, priority_score, priority_target_minutes
                 FROM report WHERE event_id = $1",
            )
            .bind(ev)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    assert_eq!(stamp(spam).await, (Some("high".into()), Some(90), Some(60)));
    assert_eq!(stamp(other).await, (None, None, None));
    // The mapping changes; routeReports re-stamps the unmatched reports.
    put(
        settings::REPORT_PRIORITY_LEVELS,
        serde_json::json!({SPAM: "low"}),
    )
    .await;
    let (lo, hi): (i64, i64) = sqlx::query_as("SELECT min(id), max(id) FROM report")
        .fetch_one(&pool)
        .await
        .unwrap();
    crate::xrpc::report::moves::route_reports_as(&pool, 1, lo, hi, Role::Moderator, SERVICE)
        .await
        .unwrap();
    assert_eq!(stamp(spam).await, (Some("low".into()), Some(10), Some(600)));
    assert_eq!(stamp(other).await, (None, None, None));
}
