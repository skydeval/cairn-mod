use std::path::Path;
use std::time::Duration;

use chrono::{DateTime, Utc};
use sqlx::PgPool;

use super::audit::{self, ChainTable, LinkFault, NewEvent, NewKryphocronView};
use super::locks;
use super::txn::{LockOrderError, OrderedTx, OutboxKey, RowLock, Step, TxError};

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

fn blob(target: &str, did: &str, cid: &str) -> OutboxKey {
    OutboxKey::Blob {
        target_did: target.into(),
        did: did.into(),
        blob_cid: cid.into(),
    }
}

#[crate::testing::cairn_test]
async fn out_of_order_steps_are_refused_and_take_nothing(pool: PgPool) {
    // A per-URI lock after the chain-tip lock.
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_chain_tip().await.unwrap();
    assert!(!free(&pool, locks::CHAIN_TIP_CLASS, locks::CHAIN_TIP_KEY).await);
    assert_eq!(
        order_err(tx.lock_uri(URI).await),
        LockOrderError::OutOfOrder {
            attempted: Step::UriLock,
            held: Step::ChainTip
        }
    );
    assert!(
        free(&pool, locks::URI_CLASS, locks::uri_key(URI)).await,
        "the refused per-URI lock was not taken"
    );
    // Any earlier step after the chain tip.
    assert!(matches!(
        order_err(
            tx.lock_tracked_account("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", RowLock::Update, false)
                .await
        ),
        LockOrderError::OutOfOrder { .. }
    ));
    assert!(matches!(
        order_err(tx.lock_relay_gap("did:plc:azaaaaaaaaaaaaaaaaaaaaaa").await),
        LockOrderError::OutOfOrder { .. }
    ));
    assert!(matches!(
        order_err(tx.lock_chain_tip().await),
        LockOrderError::OutOfOrder { .. }
    ));
    tx.rollback().await.unwrap();

    // A second per-URI lock.
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_uri(URI).await.unwrap();
    assert!(!free(&pool, locks::URI_CLASS, locks::uri_key(URI)).await);
    let other = "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/2";
    assert_eq!(
        order_err(tx.lock_uri(other).await),
        LockOrderError::SecondUriLock
    );
    assert!(free(&pool, locks::URI_CLASS, locks::uri_key(other)).await);
    tx.rollback().await.unwrap();
    assert!(free(&pool, locks::URI_CLASS, locks::uri_key(URI)).await);

    // relay_gap before relay_chain / tracked_account.
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_relay_gap("did:plc:azaaaaaaaaaaaaaaaaaaaaaa")
        .await
        .unwrap();
    assert!(matches!(
        order_err(
            tx.lock_relay_chain("wss://r", "did:plc:azaaaaaaaaaaaaaaaaaaaaaa")
                .await
        ),
        LockOrderError::OutOfOrder { .. }
    ));
    tx.rollback().await.unwrap();

    // The full order in one transaction is accepted; relay rows repeat.
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_uri(URI).await.unwrap();
    assert!(
        tx.lock_tracked_account("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", RowLock::Update, true)
            .await
            .unwrap()
    );
    tx.lock_relay_chain("wss://r1", "did:plc:azaaaaaaaaaaaaaaaaaaaaaa")
        .await
        .unwrap();
    tx.lock_relay_chain("wss://r2", "did:plc:azaaaaaaaaaaaaaaaaaaaaaa")
        .await
        .unwrap();
    tx.lock_relay_gap("did:plc:azaaaaaaaaaaaaaaaaaaaaaa")
        .await
        .unwrap();
    tx.lock_chain_tip().await.unwrap();
    tx.outbox_row(&OutboxKey::Account).unwrap();
    tx.outbox_row(&OutboxKey::Record).unwrap();
    tx.outbox_row(&blob(
        "did:web:t",
        "did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
        "bafka",
    ))
    .unwrap();
    tx.outbox_row(&blob(
        "did:web:t",
        "did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
        "bafkb",
    ))
    .unwrap();
    tx.outbox_row(&blob(
        "did:web:t",
        "did:plc:bzaaaaaaaaaaaaaaaaaaaaaa",
        "bafka",
    ))
    .unwrap();
    // Out of the row order.
    assert_eq!(
        tx.outbox_row(&OutboxKey::Account).unwrap_err(),
        LockOrderError::OutboxOrder
    );
    assert_eq!(
        tx.outbox_row(&blob(
            "did:web:t",
            "did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
            "bafkz"
        ))
        .unwrap_err(),
        LockOrderError::OutboxOrder
    );
    assert_eq!(
        tx.outbox_row(&blob(
            "did:web:t",
            "did:plc:bzaaaaaaaaaaaaaaaaaaaaaa",
            "bafka"
        ))
        .unwrap_err(),
        LockOrderError::OutboxOrder,
        "the same blob row twice"
    );
    tx.rollback().await.unwrap();

    // No chain-tip lock after an outbox row.
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.outbox_row(&OutboxKey::Record).unwrap();
    assert!(matches!(
        order_err(tx.lock_chain_tip().await),
        LockOrderError::OutOfOrder { .. }
    ));
    tx.rollback().await.unwrap();
}

#[crate::testing::cairn_test]
async fn no_lock_after_the_clock_is_read(pool: PgPool) {
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_uri(URI).await.unwrap();
    let t1 = tx.db_now().await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(tx.db_now().await.unwrap(), t1, "one read per transaction");
    assert_eq!(
        order_err(tx.lock_chain_tip().await),
        LockOrderError::AfterClock(Step::ChainTip)
    );
    assert!(free(&pool, locks::CHAIN_TIP_CLASS, locks::CHAIN_TIP_KEY).await);
    // Outbox rows may still be written after the clock.
    tx.outbox_row(&OutboxKey::Record).unwrap();
    tx.rollback().await.unwrap();
}

#[crate::testing::cairn_test]
async fn chain_appends_need_the_chain_tip_lock(pool: PgPool) {
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_uri(URI).await.unwrap();
    assert_eq!(
        order_err(audit::append_event(&mut tx, &event(1)).await),
        LockOrderError::NeedsChainTip
    );
    assert_eq!(
        order_err(audit::append_kryphocron_view(&mut tx, &view(1)).await),
        LockOrderError::NeedsChainTip
    );
    assert_eq!(
        tx.after_chain_tip().unwrap_err(),
        LockOrderError::NeedsChainTip
    );
    tx.commit().await.unwrap();
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM moderation_event")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 0);
}

fn event(i: i64) -> NewEvent {
    NewEvent {
        action: "modEventComment".into(),
        subject_type: "record".into(),
        subject_did: "did:plc:azaaaaaaaaaaaaaaaaaaaaaa".into(),
        subject_record_path: format!("app.bsky.feed.post/{i}"),
        subject_uri: Some(format!(
            "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/{i}"
        )),
        comment: Some(format!("comment {i}")),
        meta: serde_json::json!({"sticky": i % 2 == 0, "n": i}),
        created_by: "did:plc:modzaaaaaaaaaaaaaaaaaaaa".into(),
        ..NewEvent::default()
    }
}

fn view(i: i64) -> NewKryphocronView {
    NewKryphocronView {
        moderator_did: "did:plc:modzaaaaaaaaaaaaaaaaaaaa".into(),
        subject_uri: format!(
            "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/tools.kryphocron.feed.postPrivate/{i}"
        ),
        cid: "bafyreigyyom43xdqbfiynts3lbxstm6tfujv5hjwtwlsu55scocys7iwae".into(),
        basis: "record".into(),
        rationale: format!("reason {i}"),
        ..NewKryphocronView::default()
    }
}

async fn append_one(pool: &PgPool, i: i64) -> audit::Appended {
    let mut tx = OrderedTx::begin(pool).await.unwrap();
    tx.lock_chain_tip().await.unwrap();
    let a = if i % 2 == 0 {
        audit::append_event(&mut tx, &event(i)).await.unwrap()
    } else {
        audit::append_kryphocron_view(&mut tx, &view(i))
            .await
            .unwrap()
    };
    tx.commit().await.unwrap();
    a
}

#[crate::testing::cairn_test]
async fn concurrent_appends_from_both_tables_form_one_valid_chain(pool: PgPool) {
    let tasks: Vec<_> = (0..24)
        .map(|i| {
            let pool = pool.clone();
            tokio::spawn(async move { append_one(&pool, i).await })
        })
        .collect();
    for t in tasks {
        t.await.unwrap();
    }
    let report = audit::verify(&pool).await.unwrap();
    assert_eq!(report.rows, 24);
    assert!(report.is_clean(), "{:?}", report.broken);

    let seqs: Vec<i64> = sqlx::query_scalar(
        "SELECT chain_seq FROM moderation_event UNION ALL SELECT chain_seq FROM kryphocron_view
         ORDER BY 1",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(seqs, (1..=24).collect::<Vec<_>>(), "one gapless chain");
    let (events, views): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM moderation_event), (SELECT count(*) FROM kryphocron_view)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((events, views), (12, 12));
    // The genesis row links to zeros.
    let first_prev: Vec<u8> = sqlx::query_scalar(
        "SELECT prev_hash FROM moderation_event WHERE chain_seq = 1
         UNION ALL SELECT prev_hash FROM kryphocron_view WHERE chain_seq = 1",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(first_prev, audit::GENESIS);
}

#[crate::testing::cairn_test]
async fn verify_reports_a_tampered_row(pool: PgPool) {
    let mut appended = Vec::new();
    for i in 0..6 {
        appended.push(append_one(&pool, i).await);
    }
    assert!(audit::verify(&pool).await.unwrap().is_clean());

    // Edit one event's comment: that row alone fails its hash.
    let target = appended[2];
    sqlx::query("UPDATE moderation_event SET comment = 'edited' WHERE id = $1")
        .bind(target.id)
        .execute(&pool)
        .await
        .unwrap();
    let report = audit::verify(&pool).await.unwrap();
    assert_eq!(report.rows, 6);
    assert_eq!(report.broken.len(), 1, "{:?}", report.broken);
    assert_eq!(report.broken[0].table, ChainTable::Event);
    assert_eq!(report.broken[0].id, target.id);
    assert_eq!(report.broken[0].fault, LinkFault::HashMismatch);

    // Edit a reveal row's rationale too.
    let view_row = appended[3];
    sqlx::query("UPDATE kryphocron_view SET rationale = 'other' WHERE id = $1")
        .bind(view_row.id)
        .execute(&pool)
        .await
        .unwrap();
    let report = audit::verify(&pool).await.unwrap();
    assert_eq!(report.broken.len(), 2);
    assert_eq!(report.broken[1].table, ChainTable::KryphocronView);
    assert_eq!(report.broken[1].id, view_row.id);

    // Deleting a row breaks the next row's prev link.
    sqlx::query("DELETE FROM moderation_event WHERE id = $1")
        .bind(appended[0].id)
        .execute(&pool)
        .await
        .unwrap();
    let report = audit::verify(&pool).await.unwrap();
    assert!(
        report.broken.iter().any(|b| b.id == appended[1].id
            && b.table == ChainTable::KryphocronView
            && b.fault == LinkFault::PrevMismatch),
        "{:?}",
        report.broken
    );
}

#[crate::testing::cairn_test]
async fn an_event_waiting_on_the_chain_tip_is_stamped_after_the_commit_it_waited_behind(
    pool: PgPool,
) {
    let mut t1 = OrderedTx::begin(&pool).await.unwrap();
    t1.lock_chain_tip().await.unwrap();
    let a1 = audit::append_event(&mut t1, &event(0)).await.unwrap();

    let (started_tx, started_rx) = tokio::sync::oneshot::channel::<DateTime<Utc>>();
    let pool2 = pool.clone();
    let t2 = tokio::spawn(async move {
        let mut t2 = OrderedTx::begin(&pool2).await.unwrap();
        // The clock before the wait: what an early stamp would have been.
        let before: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(t2.conn())
            .await
            .unwrap();
        started_tx.send(before).unwrap();
        t2.lock_chain_tip().await.unwrap();
        let a2 = audit::append_event(&mut t2, &event(2)).await.unwrap();
        t2.commit().await.unwrap();
        a2
    });
    let before = started_rx.await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let t1_end: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(t1.conn())
        .await
        .unwrap();
    t1.commit().await.unwrap();
    let a2 = t2.await.unwrap();

    assert!(before < t1_end, "T2 started before T1 committed");
    assert!(a1.created_at < t1_end);
    assert!(
        a2.created_at > t1_end,
        "T2's created_at {} is after T1's commit {}",
        a2.created_at,
        t1_end
    );
    assert!(a2.created_at - before >= chrono::TimeDelta::milliseconds(250));
    assert!(audit::verify(&pool).await.unwrap().is_clean());
}

/// One clock: no migration or query uses Postgres `now()` or
/// another transaction-start clock. Comment lines are skipped; Rust clock
/// calls (`Utc::now()`, `Instant::now()`) are not SQL and are not matched.
#[test]
fn no_query_or_migration_uses_now() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    collect(&root.join("migrations"), "sql", &mut files);
    collect(&root.join("src"), "rs", &mut files);
    assert!(files.len() > 10, "found the sources: {}", files.len());

    let this_file = Path::new(file!())
        .file_name()
        .expect("file name")
        .to_owned();
    let mut found = Vec::new();
    for path in &files {
        if path.file_name() == Some(&this_file) {
            continue;
        }
        let text = std::fs::read_to_string(path).unwrap();
        let comment = if path.extension().is_some_and(|e| e == "sql") {
            "--"
        } else {
            "//"
        };
        for (n, line) in text.lines().enumerate() {
            if line.trim_start().starts_with(comment) {
                continue;
            }
            if let Some(what) = forbidden_clock(line) {
                found.push(format!("{}:{}: {what}", path.display(), n + 1));
            }
        }
    }
    assert!(found.is_empty(), "transaction-start clocks: {found:#?}");

    // The matcher itself works.
    assert!(forbidden_clock("SELECT now()").is_some());
    assert!(forbidden_clock("created_at = NOW() - interval '1 day'").is_some());
    assert!(forbidden_clock("DEFAULT CURRENT_TIMESTAMP").is_some());
    assert!(forbidden_clock("transaction_timestamp()").is_some());
    assert!(forbidden_clock("let t = Utc::now();").is_none());
    assert!(forbidden_clock("std::time::Instant::now()").is_none());
    assert!(forbidden_clock("SELECT clock_timestamp()").is_none());
}

fn forbidden_clock(line: &str) -> Option<&'static str> {
    let lower = line.to_ascii_lowercase();
    for word in [
        "current_timestamp",
        "transaction_timestamp",
        "statement_timestamp",
        "localtimestamp",
    ] {
        if lower.contains(word) {
            return Some(word);
        }
    }
    let bytes = lower.as_bytes();
    let mut from = 0;
    while let Some(i) = lower[from..].find("now()") {
        let at = from + i;
        let prev = at.checked_sub(1).map(|p| bytes[p]);
        let is_rust_call = matches!(prev, Some(b':' | b'.'))
            || prev.is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_');
        if !is_rust_call {
            return Some("now()");
        }
        from = at + 5;
    }
    None
}

fn collect(dir: &Path, ext: &str, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect(&path, ext, out);
        } else if path.extension().is_some_and(|e| e == ext) {
            out.push(path);
        }
    }
}
