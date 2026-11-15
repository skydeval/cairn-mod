//! The stats computer's cycle and yesterday's gated finalization.

use chrono::TimeDelta;
use sqlx::PgPool;

use super::*;
use crate::config::StatsConfig;
use crate::stats::compute::day_bounds;
use crate::stats::testkit::{db_now, db_today};
use crate::testing::fixtures::{EventFixture, TestSubject};

fn computer(pool: &PgPool) -> StatsComputer {
    StatsComputer::new(pool.clone(), &StatsConfig::default())
}

async fn set_cursor(pool: &PgPool, id: i64) {
    sqlx::query(
        "UPDATE service_state SET value = jsonb_build_object('event_id', $1::bigint)
         WHERE key = 'report_router_cursor'",
    )
    .bind(id)
    .execute(pool)
    .await
    .unwrap();
}

/// A report event created yesterday that the router has not materialized.
async fn unrouted_report_event(pool: &PgPool) -> i64 {
    let id = EventFixture::new(
        "modEventReport",
        &TestSubject::account("did:plc:latezaaaaaaaaaaaaaaaaaaa"),
    )
    .report_type("tools.ozone.report.defs#reasonMisleadingSpam")
    .insert(pool)
    .await;
    sqlx::query(
        "UPDATE moderation_event
         SET created_at = date_trunc('day', clock_timestamp() AT TIME ZONE 'UTC')
                          AT TIME ZONE 'UTC' - interval '10 seconds'
         WHERE id = $1",
    )
    .bind(id)
    .execute(pool)
    .await
    .unwrap();
    id
}

async fn yesterday_final(pool: &PgPool) -> Option<bool> {
    let y = db_today(pool).await - TimeDelta::days(1);
    aggregate_final(pool, 1, y).await.unwrap()
}

/// The gates: not before `finalize_after_minutes`; not while the router is
/// behind (warned after 60 minutes); then finalized once.
#[crate::testing::cairn_test]
async fn finalization_waits_for_both_gates(pool: PgPool) {
    let c = computer(&pool);
    let today = db_today(&pool).await;
    let (start, _) = day_bounds(today);
    let ev = unrouted_report_event(&pool).await;

    assert_eq!(
        c.finalize_yesterday(start + TimeDelta::minutes(4))
            .await
            .unwrap(),
        Finalization::TooEarly
    );
    assert_eq!(
        c.finalize_yesterday(start + TimeDelta::minutes(10))
            .await
            .unwrap(),
        Finalization::RouterBehind { warned: false }
    );
    assert_eq!(
        c.finalize_yesterday(start + TimeDelta::minutes(66))
            .await
            .unwrap(),
        Finalization::RouterBehind { warned: true }
    );
    assert_eq!(yesterday_final(&pool).await, None, "nothing written");
    set_cursor(&pool, ev).await;
    assert_eq!(
        c.finalize_yesterday(start + TimeDelta::minutes(10))
            .await
            .unwrap(),
        Finalization::Finalized
    );
    assert_eq!(yesterday_final(&pool).await, Some(true));
    assert_eq!(
        c.finalize_yesterday(start + TimeDelta::minutes(20))
            .await
            .unwrap(),
        Finalization::AlreadyFinal
    );
}

/// A refresh of yesterday before the gate opens does not make it final;
/// the next finalization still runs.
#[crate::testing::cairn_test]
async fn a_refreshed_yesterday_is_still_finalized_later(pool: PgPool) {
    let c = computer(&pool);
    let today = db_today(&pool).await;
    let (start, _) = day_bounds(today);
    let y = today - TimeDelta::days(1);
    crate::stats::refresh::refresh(&pool, 1, y, y, &[])
        .await
        .unwrap();
    assert_eq!(yesterday_final(&pool).await, Some(false));
    assert_eq!(
        c.finalize_yesterday(start + TimeDelta::minutes(30))
            .await
            .unwrap(),
        Finalization::Finalized
    );
    assert_eq!(yesterday_final(&pool).await, Some(true));
}

/// A cycle computes today and is not stopped by the restore holds; with
/// the router behind it leaves yesterday unwritten.
#[crate::testing::cairn_test]
async fn a_cycle_runs_while_the_restore_holds_are_set(pool: PgPool) {
    for key in [
        crate::model::labels::sequencer::HOLD_KEY,
        crate::workers::reverser::TIMED_HOLD_KEY,
    ] {
        sqlx::query(
            "INSERT INTO service_state (key, value, updated_at)
             VALUES ($1, 'true'::jsonb, clock_timestamp())
             ON CONFLICT (key) DO UPDATE SET value = 'true'::jsonb",
        )
        .bind(key)
        .execute(&pool)
        .await
        .unwrap();
    }
    unrouted_report_event(&pool).await;
    let cy = computer(&pool).cycle().await.unwrap();
    assert!(cy.today.as_ref().is_ok_and(|n| *n > 10), "{cy:?}");
    assert!(cy.yesterday.is_ok());
    let t0_date = cy.t0.date_naive();
    let live: i64 = sqlx::query_scalar("SELECT count(*) FROM report_stat WHERE date = $1")
        .bind(t0_date)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(live > 10);
    // T0 within a few minutes of midnight may be TooEarly; either way the
    // router gate keeps yesterday unwritten.
    assert_eq!(yesterday_final(&pool).await, None);
    assert!(cy.t0 <= db_now(&pool).await);
}

/// An interval below 1 never runs.
#[crate::testing::cairn_test]
async fn an_interval_below_one_never_runs(pool: PgPool) {
    for n in [0, -5] {
        let c = StatsComputer::new(
            pool.clone(),
            &StatsConfig {
                computer_interval_minutes: n,
                ..StatsConfig::default()
            },
        );
        tokio::time::timeout(std::time::Duration::from_secs(2), c.run())
            .await
            .expect("returns at once");
    }
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM report_stat")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 0);
}

/// The gate counts only report events created before today's start.
#[crate::testing::cairn_test]
async fn the_router_gate_reads_only_yesterdays_events(pool: PgPool) {
    let today = db_today(&pool).await;
    let (start, _) = day_bounds(today);
    assert!(router_caught_up(&pool, start).await.unwrap());
    // Today's unrouted report event does not hold yesterday.
    EventFixture::new(
        "modEventReport",
        &TestSubject::account("did:plc:tzaaaaaaaaaaaaaaaaaaaaaa"),
    )
    .insert(&pool)
    .await;
    assert!(router_caught_up(&pool, start).await.unwrap());
    let ev = unrouted_report_event(&pool).await;
    assert!(!router_caught_up(&pool, start).await.unwrap());
    set_cursor(&pool, ev).await;
    assert!(router_caught_up(&pool, start).await.unwrap());
}
