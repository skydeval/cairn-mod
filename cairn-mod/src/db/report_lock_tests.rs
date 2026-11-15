//! Report-layer lock order and the report clock.

use std::time::Duration;

use chrono::{DateTime, Utc};
use sqlx::PgPool;

use super::audit::{self, NewEvent};
use super::locks;
use super::txn::{LockOrderError, OrderedTx, OutboxKey, RowLock, Step, TxError, TxKind};
use crate::testing::fixtures::{EventFixture, TestSubject};
use crate::testing::skew;

const URI: &str = "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1";

fn order_err(r: Result<impl std::fmt::Debug, TxError>) -> LockOrderError {
    match r {
        Err(TxError::Order(e)) => e,
        other => panic!("expected a lock-order refusal, got {other:?}"),
    }
}

/// Whether another session can take the advisory lock `(class, key)` now.
async fn free(pool: &PgPool, class: i32, key: i32) -> bool {
    let mut tx = pool.begin().await.unwrap();
    let got: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1, $2)")
        .bind(class)
        .bind(key)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    got
}

/// Whether another session can lock the row now (`FOR UPDATE NOWAIT`). The
/// key is bound as text and cast in `sql`.
async fn row_free(pool: &PgPool, sql: &str, bind: &str) -> bool {
    let mut tx = pool.begin().await.unwrap();
    let res = sqlx::query(sql).bind(bind).fetch_optional(&mut *tx).await;
    tx.rollback().await.unwrap();
    match res {
        Ok(row) => {
            assert!(row.is_some(), "the row exists: {sql} {bind}");
            true
        }
        Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("55P03") => false,
        Err(e) => panic!("{e}"),
    }
}

async fn report_free(pool: &PgPool, id: i64) -> bool {
    row_free(
        pool,
        "SELECT 1 FROM report WHERE id = $1::text::bigint FOR UPDATE NOWAIT",
        &id.to_string(),
    )
    .await
}

async fn queue_free(pool: &PgPool, id: i32) -> bool {
    row_free(
        pool,
        "SELECT 1 FROM report_queue WHERE id = $1::text::int FOR UPDATE NOWAIT",
        &id.to_string(),
    )
    .await
}

async fn assignment_free(pool: &PgPool, id: i64) -> bool {
    row_free(
        pool,
        "SELECT 1 FROM moderator_assignment WHERE id = $1::text::bigint FOR UPDATE NOWAIT",
        &id.to_string(),
    )
    .await
}

async fn cursor_free(pool: &PgPool) -> bool {
    row_free(
        pool,
        "SELECT 1 FROM service_state WHERE key = $1 FOR UPDATE NOWAIT",
        "report_router_cursor",
    )
    .await
}

async fn tracked_free(pool: &PgPool, did: &str) -> bool {
    row_free(
        pool,
        "SELECT 1 FROM tracked_account WHERE did = $1 FOR UPDATE NOWAIT",
        did,
    )
    .await
}

async fn report(pool: &PgPool) -> i64 {
    let event = EventFixture::new(
        "modEventReport",
        &TestSubject::account("did:plc:azaaaaaaaaaaaaaaaaaaaaaa"),
    )
    .report_type("com.atproto.moderation.defs#reasonSpam")
    .insert(pool)
    .await;
    sqlx::query_scalar(
        "INSERT INTO report (event_id, queue_id, is_muted, status, report_type, did,
                             record_path, reporter_did, created_at, updated_at)
         VALUES ($1, -1, false, 'open', 'com.atproto.moderation.defs#reasonSpam',
                 'did:plc:azaaaaaaaaaaaaaaaaaaaaaa', '', 'did:plc:reporterzaaaaaaaaaaaaaaa', clock_timestamp(), clock_timestamp())
         RETURNING id",
    )
    .bind(event)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn queue(pool: &PgPool, name: &str) -> i32 {
    sqlx::query_scalar(
        "INSERT INTO report_queue (name, subject_types, report_types, recommended_policies,
                                   recommended_labels, created_by, created_at, updated_at,
                                   enabled)
         VALUES ($1, '{account}', '{com.atproto.moderation.defs#reasonSpam}', '{}', '{}',
                 'did:plc:modzaaaaaaaaaaaaaaaaaaaa', clock_timestamp(), clock_timestamp(), true)
         RETURNING id",
    )
    .bind(name)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn assignment(pool: &PgPool, report_id: i64) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO moderator_assignment (did, report_id, start_at)
         VALUES ('did:plc:modzaaaaaaaaaaaaaaaaaaaa', $1, clock_timestamp()) RETURNING id",
    )
    .bind(report_id)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn purging(pool: &PgPool, did: &str, purging: bool, purged: bool) {
    sqlx::query(
        "INSERT INTO tracked_account (did, purging_at, purged_at)
         VALUES ($1,
                 CASE WHEN $2 THEN clock_timestamp() END,
                 CASE WHEN $3 THEN clock_timestamp() END)",
    )
    .bind(did)
    .bind(purging)
    .bind(purged)
    .execute(pool)
    .await
    .unwrap();
}

async fn purge_state(pool: &PgPool, did: &str) -> Option<(bool, bool)> {
    sqlx::query_as(
        "SELECT purging_at IS NOT NULL, purged_at IS NOT NULL FROM tracked_account WHERE did = $1",
    )
    .bind(did)
    .fetch_optional(pool)
    .await
    .unwrap()
}

fn event() -> NewEvent {
    NewEvent {
        action: "modEventAcknowledge".into(),
        subject_type: "account".into(),
        subject_did: "did:plc:azaaaaaaaaaaaaaaaaaaaaaa".into(),
        meta: serde_json::json!({}),
        created_by: "did:plc:modzaaaaaaaaaaaaaaaaaaaa".into(),
        ..NewEvent::default()
    }
}

#[crate::testing::cairn_test]
async fn report_layer_steps_out_of_order_are_refused_and_take_nothing(pool: PgPool) {
    let r1 = report(&pool).await;
    let q1 = queue(&pool, "q1").await;
    let a1 = assignment(&pool, r1).await;
    purging(&pool, "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", true, false).await;

    // A queue row after a report row.
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_report_rows(&[r1]).await.unwrap();
    assert!(!report_free(&pool, r1).await);
    assert_eq!(tx.kind(), Some(TxKind::ReportLayer));
    assert_eq!(
        order_err(tx.lock_queue_rows(&[q1]).await),
        LockOrderError::OutOfOrder {
            attempted: Step::QueueRows,
            held: Step::ReportRows
        }
    );
    assert!(
        queue_free(&pool, q1).await,
        "the refused queue row was not taken"
    );
    // The purge step after a report row.
    assert!(matches!(
        order_err(tx.clear_purging("did:plc:azaaaaaaaaaaaaaaaaaaaaaa").await),
        LockOrderError::OutOfOrder { .. }
    ));
    assert!(tracked_free(&pool, "did:plc:azaaaaaaaaaaaaaaaaaaaaaa").await);
    assert_eq!(
        purge_state(&pool, "did:plc:azaaaaaaaaaaaaaaaaaaaaaa").await,
        Some((true, false))
    );
    // The queue-config lock after a report row.
    assert!(matches!(
        order_err(tx.lock_queue_config().await),
        LockOrderError::OutOfOrder { .. }
    ));
    assert!(free(&pool, locks::QUEUE_CONFIG_CLASS, locks::QUEUE_CONFIG_KEY).await);
    tx.rollback().await.unwrap();

    // The queue-config lock after a queue row; the cursor after the config.
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_queue_rows(&[q1]).await.unwrap();
    assert!(!queue_free(&pool, q1).await);
    assert!(matches!(
        order_err(tx.lock_queue_config().await),
        LockOrderError::OutOfOrder { .. }
    ));
    assert!(free(&pool, locks::QUEUE_CONFIG_CLASS, locks::QUEUE_CONFIG_KEY).await);
    tx.rollback().await.unwrap();

    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_queue_config().await.unwrap();
    assert!(!free(&pool, locks::QUEUE_CONFIG_CLASS, locks::QUEUE_CONFIG_KEY).await);
    assert!(matches!(
        order_err(tx.lock_router_cursor().await),
        LockOrderError::OutOfOrder { .. }
    ));
    assert!(cursor_free(&pool).await);
    // The purge step after the queue-config lock.
    assert!(matches!(
        order_err(tx.clear_purging("did:plc:azaaaaaaaaaaaaaaaaaaaaaa").await),
        LockOrderError::OutOfOrder { .. }
    ));
    assert_eq!(
        purge_state(&pool, "did:plc:azaaaaaaaaaaaaaaaaaaaaaa").await,
        Some((true, false))
    );
    tx.rollback().await.unwrap();

    // A report row after an assignment row.
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_assignment_rows(&[a1]).await.unwrap();
    assert!(!assignment_free(&pool, a1).await);
    assert!(matches!(
        order_err(tx.lock_report_rows(&[r1]).await),
        LockOrderError::OutOfOrder { .. }
    ));
    assert!(report_free(&pool, r1).await);
    tx.rollback().await.unwrap();

    // Event steps in a report-layer transaction.
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_router_cursor().await.unwrap();
    assert!(!cursor_free(&pool).await);
    assert_eq!(
        order_err(tx.lock_uri(URI).await),
        LockOrderError::WrongKind {
            attempted: Step::UriLock,
            kind: TxKind::ReportLayer
        }
    );
    assert!(free(&pool, locks::URI_CLASS, locks::uri_key(URI)).await);
    assert!(matches!(
        order_err(tx.lock_chain_tip().await),
        LockOrderError::WrongKind { .. }
    ));
    assert!(free(&pool, locks::CHAIN_TIP_CLASS, locks::CHAIN_TIP_KEY).await);
    assert!(matches!(
        tx.outbox_row(&OutboxKey::Account).unwrap_err(),
        LockOrderError::WrongKind { .. }
    ));
    assert!(matches!(
        order_err(
            tx.lock_tracked_account("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", RowLock::Update, false)
                .await
        ),
        LockOrderError::WrongKind { .. }
    ));
    assert!(tracked_free(&pool, "did:plc:azaaaaaaaaaaaaaaaaaaaaaa").await);
    tx.rollback().await.unwrap();

    // The full report-layer order is accepted; queue, report and assignment
    // rows repeat in ascending id.
    let q2 = queue(&pool, "q2").await;
    let r2 = report(&pool).await;
    let a2 = assignment(&pool, r2).await;
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    assert_eq!(tx.lock_router_cursor().await.unwrap(), 0);
    assert!(
        tx.clear_purging("did:plc:azaaaaaaaaaaaaaaaaaaaaaa")
            .await
            .unwrap()
    );
    tx.lock_queue_config().await.unwrap();
    assert_eq!(tx.lock_queue_rows(&[q1]).await.unwrap(), vec![q1]);
    assert_eq!(tx.lock_queue_rows(&[q2]).await.unwrap(), vec![q2]);
    assert_eq!(tx.lock_report_rows(&[r1]).await.unwrap(), vec![r1]);
    assert_eq!(tx.lock_report_rows(&[r2]).await.unwrap(), vec![r2]);
    assert_eq!(
        tx.lock_assignment_rows(&[a2, a1]).await.unwrap(),
        vec![a1, a2]
    );
    assert!(!report_free(&pool, r2).await);
    assert!(!assignment_free(&pool, a2).await);
    tx.rollback().await.unwrap();
}

#[crate::testing::cairn_test]
async fn event_transactions_take_report_rows_after_the_chain_tip_only(pool: PgPool) {
    let r1 = report(&pool).await;
    let q1 = queue(&pool, "q1").await;

    // Before the chain tip.
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_uri(URI).await.unwrap();
    tx.lock_tracked_account("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", RowLock::Update, true)
        .await
        .unwrap();
    assert_eq!(
        order_err(tx.lock_report_rows(&[r1]).await),
        LockOrderError::NeedsChainTip
    );
    assert!(
        report_free(&pool, r1).await,
        "the refused report row was not taken"
    );
    // Report-layer steps in an event transaction.
    assert!(matches!(
        order_err(tx.lock_queue_config().await),
        LockOrderError::WrongKind {
            kind: TxKind::Event,
            ..
        }
    ));
    assert!(free(&pool, locks::QUEUE_CONFIG_CLASS, locks::QUEUE_CONFIG_KEY).await);
    assert!(matches!(
        order_err(tx.lock_queue_rows(&[q1]).await),
        LockOrderError::WrongKind { .. }
    ));
    assert!(queue_free(&pool, q1).await);
    assert!(matches!(
        order_err(tx.clear_purging("did:plc:azaaaaaaaaaaaaaaaaaaaaaa").await),
        LockOrderError::WrongKind { .. }
    ));
    tx.rollback().await.unwrap();

    // After an outbox row.
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_chain_tip().await.unwrap();
    tx.outbox_row(&OutboxKey::Account).unwrap();
    assert!(matches!(
        order_err(tx.lock_report_rows(&[r1]).await),
        LockOrderError::OutOfOrder {
            attempted: Step::ReportRows,
            held: Step::Outbox
        }
    ));
    assert!(report_free(&pool, r1).await);
    tx.rollback().await.unwrap();

    // A transaction that starts with report rows cannot then take the chain
    // tip.
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_report_rows(&[r1]).await.unwrap();
    assert!(matches!(
        order_err(tx.lock_chain_tip().await),
        LockOrderError::WrongKind { .. }
    ));
    assert!(free(&pool, locks::CHAIN_TIP_CLASS, locks::CHAIN_TIP_KEY).await);
    tx.rollback().await.unwrap();

    // The full event order: uri, tracked_account, chain tip, the event's
    // clock, report rows, the report clock, outbox rows.
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_uri(URI).await.unwrap();
    tx.lock_tracked_account("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", RowLock::Update, true)
        .await
        .unwrap();
    tx.lock_chain_tip().await.unwrap();
    let appended = audit::append_event(&mut tx, &event()).await.unwrap();
    assert_eq!(tx.lock_report_rows(&[r1]).await.unwrap(), vec![r1]);
    assert!(!report_free(&pool, r1).await);
    let report_time = tx.report_now().await.unwrap();
    assert!(report_time >= appended.created_at);
    tx.outbox_row(&OutboxKey::Account).unwrap();
    tx.commit().await.unwrap();
    let stored: DateTime<Utc> =
        sqlx::query_scalar("SELECT created_at FROM moderation_event WHERE id = $1")
            .bind(appended.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored, appended.created_at);
}

#[crate::testing::cairn_test]
async fn report_rows_lock_only_in_ascending_id(pool: PgPool) {
    let r1 = report(&pool).await;
    let r2 = report(&pool).await;
    let r3 = report(&pool).await;

    // One call sorts its ids, whatever order they come in.
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    assert_eq!(
        tx.lock_report_rows(&[r2, r1, r2]).await.unwrap(),
        vec![r1, r2]
    );
    // A descending second call is refused and takes nothing.
    let mut other = OrderedTx::begin(&pool).await.unwrap();
    other.lock_report_rows(&[r3]).await.unwrap();
    assert_eq!(
        order_err(other.lock_report_rows(&[r1]).await),
        LockOrderError::RowOrder(Step::ReportRows)
    );
    other.rollback().await.unwrap();
    // The same id again is refused too.
    assert_eq!(
        order_err(tx.lock_report_rows(&[r2]).await),
        LockOrderError::RowOrder(Step::ReportRows)
    );
    assert_eq!(
        order_err(tx.lock_report_rows(&[r3, r1]).await),
        LockOrderError::RowOrder(Step::ReportRows)
    );
    assert!(
        report_free(&pool, r3).await,
        "the refused call took nothing"
    );
    assert_eq!(tx.lock_report_rows(&[r3]).await.unwrap(), vec![r3]);
    tx.rollback().await.unwrap();

    // A refused descending call leaves the earlier row free.
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_report_rows(&[r2]).await.unwrap();
    assert_eq!(
        order_err(tx.lock_report_rows(&[r1]).await),
        LockOrderError::RowOrder(Step::ReportRows)
    );
    assert!(report_free(&pool, r1).await);
    tx.rollback().await.unwrap();

    // Queue and assignment rows are checked the same way.
    let q1 = queue(&pool, "q1").await;
    let q2 = queue(&pool, "q2").await;
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_queue_rows(&[q2]).await.unwrap();
    assert_eq!(
        order_err(tx.lock_queue_rows(&[q1]).await),
        LockOrderError::RowOrder(Step::QueueRows)
    );
    assert!(queue_free(&pool, q1).await);
    tx.rollback().await.unwrap();
    let a1 = assignment(&pool, r1).await;
    let a2 = assignment(&pool, r1).await;
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_assignment_rows(&[a2]).await.unwrap();
    assert_eq!(
        order_err(tx.lock_assignment_rows(&[a1]).await),
        LockOrderError::RowOrder(Step::AssignmentRows)
    );
    assert!(assignment_free(&pool, a1).await);
    tx.rollback().await.unwrap();
}

#[crate::testing::cairn_test]
async fn the_report_clock(pool: PgPool) {
    let r1 = report(&pool).await;
    let r2 = report(&pool).await;

    // Report layer: the report clock is the transaction's one read, and no
    // report row is locked after it.
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_report_rows(&[r1]).await.unwrap();
    let t = tx.report_now().await.unwrap();
    assert_eq!(tx.db_now().await.unwrap(), t);
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(tx.report_now().await.unwrap(), t, "read once");
    assert_eq!(
        order_err(tx.lock_report_rows(&[r2]).await),
        LockOrderError::AfterClock(Step::ReportRows)
    );
    assert!(report_free(&pool, r2).await);
    tx.rollback().await.unwrap();

    // Report layer: after db_now, no report row either.
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.db_now().await.unwrap();
    assert_eq!(
        order_err(tx.lock_report_rows(&[r1]).await),
        LockOrderError::AfterClock(Step::ReportRows)
    );
    assert!(report_free(&pool, r1).await);
    tx.rollback().await.unwrap();

    // Event: report rows may follow the event's read; the report clock is a
    // second, later read; nothing is locked after it.
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_chain_tip().await.unwrap();
    let event_time = tx.db_now().await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    tx.lock_report_rows(&[r1]).await.unwrap();
    let report_time = tx.report_now().await.unwrap();
    assert!(
        report_time - event_time >= chrono::TimeDelta::milliseconds(15),
        "a second read: {event_time} then {report_time}"
    );
    assert_eq!(
        tx.db_now().await.unwrap(),
        event_time,
        "the event's read is kept"
    );
    assert_eq!(
        order_err(tx.lock_report_rows(&[r2]).await),
        LockOrderError::AfterClock(Step::ReportRows)
    );
    assert!(report_free(&pool, r2).await);
    tx.outbox_row(&OutboxKey::Account).unwrap();
    tx.rollback().await.unwrap();

    // Event: the report clock read first still comes after the event's.
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_chain_tip().await.unwrap();
    let report_time = tx.report_now().await.unwrap();
    let event_time = tx.db_now().await.unwrap();
    assert!(report_time >= event_time);
    tx.rollback().await.unwrap();
}

#[crate::testing::cairn_test]
async fn an_event_waiting_on_a_report_row_is_stamped_after_the_commit_it_waited_behind(
    pool: PgPool,
) {
    let r1 = report(&pool).await;
    let mut holder = OrderedTx::begin(&pool).await.unwrap();
    holder.lock_report_rows(&[r1]).await.unwrap();

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
    let pool2 = pool.clone();
    let waiter = tokio::spawn(async move {
        let mut tx = OrderedTx::begin(&pool2).await.unwrap();
        tx.lock_chain_tip().await.unwrap();
        let appended = audit::append_event(&mut tx, &event()).await.unwrap();
        ready_tx.send(()).unwrap();
        tx.lock_report_rows(&[r1]).await.unwrap();
        let report_time = tx.report_now().await.unwrap();
        tx.commit().await.unwrap();
        (appended.created_at, report_time)
    });
    ready_rx.await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let holder_time = holder.report_now().await.unwrap();
    let holder_end: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(holder.conn())
        .await
        .unwrap();
    holder.commit().await.unwrap();
    let (created_at, report_time) = waiter.await.unwrap();

    assert!(
        created_at < holder_end,
        "the event was stamped before the wait"
    );
    assert!(report_time >= created_at);
    assert!(
        report_time > holder_end,
        "the report time {report_time} is after the commit it waited behind ({holder_end})"
    );
    assert!(report_time > holder_time);
    assert!(report_time - created_at >= chrono::TimeDelta::milliseconds(250));
}

#[crate::testing::cairn_test]
async fn clear_purging_stops_a_purge_and_nothing_else(pool: PgPool) {
    // No purge running: no row changed, no row lock taken.
    purging(&pool, "did:plc:idlezaaaaaaaaaaaaaaaaaaa", false, true).await;
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    assert!(
        !tx.clear_purging("did:plc:idlezaaaaaaaaaaaaaaaaaaa")
            .await
            .unwrap()
    );
    assert!(
        tracked_free(&pool, "did:plc:idlezaaaaaaaaaaaaaaaaaaa").await,
        "no lock on a row it did not change"
    );
    tx.commit().await.unwrap();
    assert_eq!(
        purge_state(&pool, "did:plc:idlezaaaaaaaaaaaaaaaaaaa").await,
        Some((false, true)),
        "purged_at kept"
    );

    // A running purge on an already purged account: purging_at cleared,
    // purged_at kept; the row stays locked until commit.
    purging(&pool, "did:plc:busyzaaaaaaaaaaaaaaaaaaa", true, true).await;
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    assert!(
        tx.clear_purging("did:plc:busyzaaaaaaaaaaaaaaaaaaa")
            .await
            .unwrap()
    );
    assert!(!tracked_free(&pool, "did:plc:busyzaaaaaaaaaaaaaaaaaaa").await);
    tx.commit().await.unwrap();
    assert_eq!(
        purge_state(&pool, "did:plc:busyzaaaaaaaaaaaaaaaaaaa").await,
        Some((false, true))
    );

    // No row: none created.
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    assert!(
        !tx.clear_purging("did:plc:nonezaaaaaaaaaaaaaaaaaaa")
            .await
            .unwrap()
    );
    tx.commit().await.unwrap();
    assert_eq!(
        purge_state(&pool, "did:plc:nonezaaaaaaaaaaaaaaaaaaa").await,
        None
    );
}

/// The report clock on a host whose clock is 5 minutes ahead, then behind,
/// the database server's.
#[crate::testing::cairn_test]
async fn report_clock_on_a_skewed_host(pool: PgPool) {
    let url = crate::testing::db_url(&pool).await;
    for offset in skew::SKEWS {
        skew::run_skewed("db::report_lock_tests::skewed_child", offset, &url);
    }
}

#[tokio::test]
#[ignore = "run by report_clock_on_a_skewed_host in a child process"]
async fn skewed_child() {
    let Some((url, offset)) = skew::child_env() else {
        return;
    };
    let pool = crate::db::connect(&url).await.unwrap();
    skew::assert_skewed(&pool, offset).await;
    let r1 = report(&pool).await;

    // Report layer.
    let before = skew::db_clock(&pool).await;
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_report_rows(&[r1]).await.unwrap();
    let t = tx.report_now().await.unwrap();
    tx.rollback().await.unwrap();
    let after = skew::db_clock(&pool).await;
    skew::assert_db_time(t, before, after);

    // Event transaction: both reads.
    let before = skew::db_clock(&pool).await;
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_chain_tip().await.unwrap();
    let event_time = tx.db_now().await.unwrap();
    tx.lock_report_rows(&[r1]).await.unwrap();
    let report_time = tx.report_now().await.unwrap();
    tx.rollback().await.unwrap();
    let after = skew::db_clock(&pool).await;
    skew::assert_db_time(event_time, before, after);
    skew::assert_db_time(report_time, before, after);
    assert!(report_time >= event_time);
    skew::ok();
}
