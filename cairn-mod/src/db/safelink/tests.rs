use std::time::Duration;

use chrono::{DateTime, Timelike, Utc};
use sqlx::PgPool;

use super::*;
use crate::testing::skew;

/// The id sequence's state: `(last_value, is_called)`.
async fn seq(pool: &PgPool) -> (i64, bool) {
    sqlx::query_as("SELECT last_value, is_called FROM safelink_event_id_seq")
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn insert_event(tx: &mut SafelinkTx, url: &str) -> i64 {
    let now = tx.db_now().await.unwrap();
    sqlx::query_scalar(
        "INSERT INTO safelink_event (event_type, url, pattern, action, reason, created_by,
                                     created_at)
         VALUES ('addRule', $1, 'url', 'block', 'spam', 'did:plc:modzaaaaaaaaaaaaaaaaaaaa', $2)
         RETURNING id",
    )
    .bind(url)
    .bind(now)
    .fetch_one(tx.conn())
    .await
    .unwrap()
}

/// Whether another session can take the safelink lock now.
async fn lock_free(pool: &PgPool) -> bool {
    let mut tx = pool.begin().await.unwrap();
    let got: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1, $2)")
        .bind(locks::SAFELINK_CLASS)
        .bind(locks::SAFELINK_KEY)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    got
}

#[crate::testing::cairn_test]
async fn a_second_write_waits_and_draws_no_id_until_the_first_commits(pool: PgPool) {
    assert!(lock_free(&pool).await);
    let mut first = SafelinkTx::begin(&pool).await.unwrap();
    assert!(!lock_free(&pool).await, "the lock is held from begin");
    let first_id = insert_event(&mut first, "https://a.example").await;
    let after_first = seq(&pool).await;

    let pool2 = pool.clone();
    let second = tokio::spawn(async move {
        let mut tx = SafelinkTx::begin(&pool2).await.unwrap();
        let t = tx.db_now().await.unwrap();
        let id = insert_event(&mut tx, "https://b.example").await;
        tx.commit().await.unwrap();
        (id, t)
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!second.is_finished(), "the second write waits on the lock");
    assert_eq!(
        seq(&pool).await,
        after_first,
        "the waiting write drew no sequence value"
    );
    let first_end: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(first.conn())
        .await
        .unwrap();
    first.commit().await.unwrap();
    let (second_id, second_time) = second.await.unwrap();
    assert!(second_id > first_id);
    assert!(
        second_time >= first_end - chrono::TimeDelta::milliseconds(1),
        "the second write's clock is read after the lock: {second_time} vs {first_end}"
    );
    assert!(lock_free(&pool).await, "released at commit");
}

#[crate::testing::cairn_test]
async fn one_clock_read_truncated_to_milliseconds(pool: PgPool) {
    let mut tx = SafelinkTx::begin(&pool).await.unwrap();
    let t = tx.db_now().await.unwrap();
    assert_eq!(t.nanosecond() % 1_000_000, 0, "{t}");
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(tx.db_now().await.unwrap(), t, "read once");
    tx.rollback().await.unwrap();
    assert!(lock_free(&pool).await, "released at rollback");
}

/// The write's clock is the database's, read after the lock, on a host
/// whose clock is 5 minutes ahead and then behind.
#[crate::testing::cairn_test]
async fn the_clock_on_a_skewed_host(pool: PgPool) {
    let url = crate::testing::db_url(&pool).await;
    for offset in skew::SKEWS {
        skew::run_skewed("db::safelink::tests::skewed_child", offset, &url);
    }
}

#[tokio::test]
#[ignore = "run by the_clock_on_a_skewed_host in a child process"]
async fn skewed_child() {
    let Some((url, offset)) = skew::child_env() else {
        return;
    };
    let pool = crate::db::connect(&url).await.unwrap();
    skew::assert_skewed(&pool, offset).await;
    let before = skew::db_clock(&pool).await;
    let mut tx = SafelinkTx::begin(&pool).await.unwrap();
    let t = tx.db_now().await.unwrap();
    tx.rollback().await.unwrap();
    let after = skew::db_clock(&pool).await;
    // Truncation can put t up to 1 ms before the first read.
    skew::assert_db_time(t, before - chrono::TimeDelta::milliseconds(1), after);
    skew::ok();
}
