//! The strike-expiry worker.

use sqlx::PgPool;

use super::*;
use crate::model::events::{Event, EventType, write_event};
use crate::model::strikes::{Thresholds, store_thresholds};
use crate::model::subject::Subject;

const DID: &str = "did:plc:authorzaaaaaaaaaaaaaaaaa";

async fn takedown(pool: &PgPool, rkey: &str, strikes: i32, expires_in: Option<i64>) -> i64 {
    takedown_by(pool, 1, rkey, strikes, expires_in).await
}

async fn takedown_by(
    pool: &PgPool,
    labeler_id: i64,
    rkey: &str,
    strikes: i32,
    expires_in: Option<i64>,
) -> i64 {
    let uri = format!("at://{DID}/app.bsky.feed.post/{rkey}");
    let mut tx = OrderedTx::begin(pool).await.unwrap();
    tx.lock_uri(&uri).await.unwrap();
    let mut ev = Event::new(
        EventType::Takedown,
        Subject::record(&uri).unwrap(),
        "did:plc:modzaaaaaaaaaaaaaaaaaaaa",
    );
    ev.labeler_id = labeler_id;
    ev.strike_count = Some(strikes);
    if let Some(h) = expires_in {
        let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(pool)
            .await
            .unwrap();
        ev.strike_expires_at = Some(now + chrono::TimeDelta::hours(h));
    }
    let w = write_event(&mut tx, &ev).await.unwrap();
    tx.commit().await.unwrap();
    w.event_id
}

async fn counts(pool: &PgPool) -> (i64, i64) {
    sqlx::query_as(
        "SELECT active_strike_count, total_strike_count FROM account_strike WHERE did = $1",
    )
    .bind(DID)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn standing_changes(pool: &PgPool) -> Vec<(serde_json::Value, String)> {
    sqlx::query_as(
        "SELECT target, source_key FROM inbox_notification
         WHERE reason = 'standingChanged' AND recipient_did = $1 ORDER BY id",
    )
    .bind(DID)
    .fetch_all(pool)
    .await
    .unwrap()
}

/// 3 then 2 strikes (the 2 expiring): active and total 5 and one
/// `standingChanged (good → atRisk)`; once due, the stored count waits for
/// the worker; its run gives active 3, total 5 and one `standingChanged
/// (atRisk → good)` keyed `strike-expiry:…`; a second run writes nothing.
#[crate::testing::cairn_test]
async fn expiry_recomputes_and_notifies_once(pool: PgPool) {
    store_thresholds(&pool, &Thresholds::parse("1:24,4:72,5:Infinity").unwrap())
        .await
        .unwrap();
    takedown(&pool, "a", 3, None).await;
    let b = takedown(&pool, "b", 2, Some(1)).await;
    assert_eq!(counts(&pool).await, (5, 5));
    let changes = standing_changes(&pool).await;
    assert_eq!(changes.len(), 1, "{changes:?}");
    assert_eq!(changes[0].0["standing"], "atRisk");
    // Back-date B's strikes: due now, but the stored count lags.
    sqlx::query(
        "UPDATE moderation_event SET strike_expires_at = clock_timestamp() - interval '1 minute'
         WHERE id = $1",
    )
    .bind(b)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(counts(&pool).await, (5, 5));
    let w = StrikeExpiry { pool: pool.clone() };
    let r = w.pass().await.unwrap();
    assert_eq!((r.dids, r.notified), (1, 1));
    assert_eq!(counts(&pool).await, (3, 5));
    let changes = standing_changes(&pool).await;
    assert_eq!(changes.len(), 2);
    assert_eq!(changes[1].0["standing"], "good");
    assert_eq!(changes[1].0["previousStanding"], "atRisk");
    assert!(changes[1].1.starts_with(&format!("strike-expiry:{DID}:")));
    let r = w.pass().await.unwrap();
    assert_eq!((r.dids, r.notified), (0, 0), "the cursor moved past it");
    assert_eq!(standing_changes(&pool).await.len(), 2);
}

/// Held during a restore, then it catches up from its cursor.
#[crate::testing::cairn_test]
async fn held_during_a_restore(pool: PgPool) {
    takedown(&pool, "a", 2, Some(1)).await;
    sqlx::query(
        "UPDATE moderation_event SET strike_expires_at = clock_timestamp() - interval '1 minute'",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO service_state (key, value, updated_at)
         VALUES ('timed_reversals_held_after_restore', 'true', clock_timestamp())",
    )
    .execute(&pool)
    .await
    .unwrap();
    let w = StrikeExpiry { pool: pool.clone() };
    assert!(w.pass().await.unwrap().held);
    assert_eq!(counts(&pool).await, (2, 2));
    sqlx::query("DELETE FROM service_state WHERE key = 'timed_reversals_held_after_restore'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(w.pass().await.unwrap().dids, 1);
    assert_eq!(counts(&pool).await, (0, 2));
}

/// Strikes are per labeler. Labeler 2's strikes on the same
/// DID count in its own `account_strike` row only, and its expiry
/// recomputes only that row.
#[crate::testing::cairn_test]
async fn each_labeler_keeps_its_own_strikes(pool: PgPool) {
    let l2 = crate::testing::labelers::second_moderation_labeler(&pool).await;
    takedown_by(&pool, 1, "a", 3, None).await;
    let b = takedown_by(&pool, l2, "b", 2, Some(1)).await;
    let by = |l: i64| {
        let pool = pool.clone();
        async move {
            let mut c = pool.acquire().await.unwrap();
            let r = crate::model::strikes::account_strike(&mut c, l, DID)
                .await
                .unwrap()
                .unwrap();
            (r.active_strike_count, r.total_strike_count)
        }
    };
    assert_eq!(by(1).await, (3, 3));
    assert_eq!(by(l2).await, (2, 2));
    sqlx::query(
        "UPDATE moderation_event SET strike_expires_at = clock_timestamp() - interval '1 minute'
         WHERE id = $1",
    )
    .bind(b)
    .execute(&pool)
    .await
    .unwrap();
    let w = StrikeExpiry { pool: pool.clone() };
    assert_eq!(w.pass().await.unwrap().dids, 1, "one (labeler, DID) pair");
    assert_eq!(by(1).await, (3, 3));
    assert_eq!(by(l2).await, (0, 2));
}

/// A DID whose recompute fails keeps no other from its own; the cursor moves
/// past it, and the next run takes it again.
#[crate::testing::cairn_test]
async fn a_failing_did_is_retried_and_holds_up_no_other(pool: PgPool) {
    let l2 = crate::testing::labelers::second_moderation_labeler(&pool).await;
    takedown_by(&pool, 1, "a", 2, Some(1)).await;
    takedown_by(&pool, l2, "b", 2, Some(1)).await;
    sqlx::query(
        "UPDATE moderation_event SET strike_expires_at = clock_timestamp() - interval '1 minute'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let active = |labeler: i64| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT active_strike_count::bigint FROM account_strike
                 WHERE did = $1 AND labeler_id = $2",
            )
            .bind(DID)
            .bind(labeler)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    // The first labeler's recompute is refused.
    sqlx::query(
        "ALTER TABLE account_strike ADD CONSTRAINT refused_by_the_test
             CHECK (labeler_id <> 1 OR active_strike_count > 0) NOT VALID",
    )
    .execute(&pool)
    .await
    .unwrap();
    let w = StrikeExpiry { pool: pool.clone() };
    let r = w.pass().await.unwrap();
    assert_eq!((r.dids, r.failed), (1, 1));
    assert_eq!((active(1).await, active(l2).await), (2, 0));
    sqlx::query("ALTER TABLE account_strike DROP CONSTRAINT refused_by_the_test")
        .execute(&pool)
        .await
        .unwrap();
    let r = w.pass().await.unwrap();
    assert_eq!((r.dids, r.failed), (1, 0));
    assert_eq!(active(1).await, 0);
    assert_eq!(w.pass().await.unwrap().dids, 0);
}
