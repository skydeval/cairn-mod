//! The hosting-event worker over a real database: the switch's start step,
//! the three shapes and their change rules, held record ops, the purge
//! guard, a stored subject, and every way a row is moved past (a refusal on
//! one labeler, three counted failures) or not (an unavailable database).

use std::sync::atomic::{AtomicI64, Ordering};

use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::model::events::{Event, EventType, write_event};
use crate::model::subject::{Subject, SubjectType};
use crate::testing::log_capture::Capture;

const SERVICE: &str = "did:plc:hostingservicezaaaaaaaaa";
const MOD: &str = "did:plc:hostingmodzaaaaaaaaaaaaa";
const A: &str = "did:plc:hostingazaaaaaaaaaaaaaaa";
const B: &str = "did:plc:hostingbzaaaaaaaaaaaaaaa";

static REV: AtomicI64 = AtomicI64::new(0);

/// A comment on `subject` in `labeler`: the status row the worker writes
/// for.
async fn status(pool: &PgPool, labeler: i64, subject: Subject) {
    let mut ev = Event::new(EventType::Comment, subject, MOD);
    ev.comment = Some("seen".into());
    ev.labeler_id = labeler;
    let mut tx = crate::db::OrderedTx::begin(pool).await.unwrap();
    write_event(&mut tx, &ev).await.unwrap();
    tx.commit().await.unwrap();
}

/// A relay row, two minutes old unless `fresh`.
#[allow(clippy::too_many_arguments)]
async fn row(
    pool: &PgPool,
    kind: &str,
    did: &str,
    uri: Option<&str>,
    op: Option<&str>,
    status: Option<&str>,
    active: Option<bool>,
    handle: Option<&str>,
    verification: Option<&str>,
    age_secs: f64,
) -> i64 {
    let record = kind == "record";
    let rev = format!("rev{:06}", REV.fetch_add(1, Ordering::SeqCst));
    let cid = match op {
        Some("delete") => Some(String::new()),
        Some(_) => Some(format!("bafycid{rev}")),
        None => None,
    };
    sqlx::query_scalar(
        "INSERT INTO hosting_event (did, uri, kind, op, status, active, cid, rev, handle, relay,
                                    seq, event_time, received_at, verification)
         VALUES ($1, $2, $3, $4, $5, $6, $7, CASE WHEN $8 THEN $9 END, $10,
                 'wss://relay.example', 1, clock_timestamp() - make_interval(secs => $11),
                 clock_timestamp() - make_interval(secs => $11), $12)
         RETURNING id",
    )
    .bind(did)
    .bind(uri)
    .bind(kind)
    .bind(op)
    .bind(status)
    .bind(active)
    .bind(cid)
    .bind(record)
    .bind(rev)
    .bind(handle)
    .bind(age_secs)
    .bind(verification)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn account(pool: &PgPool, did: &str, active: Option<bool>, status: Option<&str>) -> i64 {
    row(
        pool, "account", did, None, None, status, active, None, None, 120.0,
    )
    .await
}

async fn identity(pool: &PgPool, did: &str, handle: &str) -> i64 {
    row(
        pool,
        "identity",
        did,
        None,
        None,
        None,
        None,
        Some(handle),
        None,
        120.0,
    )
    .await
}

async fn record(pool: &PgPool, uri: &str, op: &str, verification: &str) -> i64 {
    let did = uri
        .strip_prefix("at://")
        .and_then(|r| r.split('/').next())
        .unwrap();
    row(
        pool,
        "record",
        did,
        Some(uri),
        Some(op),
        None,
        None,
        None,
        Some(verification),
        120.0,
    )
    .await
}

/// The hosting events written: `(labeler, action, did, meta)`.
async fn events(pool: &PgPool) -> Vec<(i64, String, String, Value)> {
    sqlx::query_as(
        "SELECT labeler_id, action, subject_did, meta FROM moderation_event
         WHERE action IN ('accountEvent', 'identityEvent', 'recordEvent') ORDER BY id",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn cursor(pool: &PgPool) -> Cursor {
    let mut c = pool.acquire().await.unwrap();
    read_cursor(&mut c).await.unwrap().unwrap()
}

async fn hosting_status(pool: &PgPool, labeler: i64, did: &str) -> String {
    sqlx::query_scalar(
        "SELECT hosting_status FROM moderation_subject_status
         WHERE labeler_id = $1 AND did = $2 AND record_path = '' AND convo_id = ''",
    )
    .bind(labeler)
    .bind(did)
    .fetch_one(pool)
    .await
    .unwrap()
}

fn worker(pool: &PgPool) -> HostingWorker {
    HostingWorker::new(pool.clone(), SERVICE)
}

/// The switch: the first start with it on writes the cursor at the relay
/// log's head (no back-fill); a restart resumes; a start with it off marks
/// the row, and turning it on again starts from the head once more.
#[crate::testing::cairn_test]
async fn the_switch_starts_from_the_head_and_never_back_fills(pool: PgPool) {
    let old = account(&pool, A, Some(false), Some("deactivated")).await;
    assert!(prepare(&pool, true).await.unwrap());
    assert_eq!(
        cursor(&pool).await,
        Cursor {
            id: old,
            held: vec![],
            off: false
        }
    );
    // A restart resumes from the stored row.
    let mut conn = pool.acquire().await.unwrap();
    write_cursor(
        &mut conn,
        &Cursor {
            id: 3,
            held: vec![2],
            off: false,
        },
    )
    .await
    .unwrap();
    drop(conn);
    assert!(prepare(&pool, true).await.unwrap());
    assert_eq!(cursor(&pool).await.id, 3);
    // Off: marked, the worker not run.
    assert!(!prepare(&pool, false).await.unwrap());
    let off = cursor(&pool).await;
    assert!(off.off && off.id == 3, "{off:?}");
    let stored: Value = sqlx::query_scalar("SELECT value FROM service_state WHERE key = $1")
        .bind(CURSOR_KEY)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored, json!({"id": 3, "held": [2], "off": true}));
    // Turned on since: from the head again.
    let newer = account(&pool, A, Some(true), None).await;
    assert!(prepare(&pool, true).await.unwrap());
    assert_eq!(
        cursor(&pool).await,
        Cursor {
            id: newer,
            held: vec![],
            off: false
        }
    );
    // With it off and no row, the row is inserted marked.
    sqlx::query("DELETE FROM service_state WHERE key = $1")
        .bind(CURSOR_KEY)
        .execute(&pool)
        .await
        .unwrap();
    assert!(!prepare(&pool, false).await.unwrap());
    assert_eq!(
        cursor(&pool).await,
        Cursor {
            id: 0,
            held: vec![],
            off: true
        }
    );
}

/// An `#account` frame writes one `accountEvent` per labeler holding the
/// account's status, as the service, with Ozone's keys, and folds it; the
/// same frame from a second relay, and a re-announcement with a later time,
/// write nothing; a DID with no status gets nothing; the cursor passes
/// every row.
#[crate::testing::cairn_test]
async fn account_frames_write_one_event_per_labeler_on_a_change_only(pool: PgPool) {
    let l2 = crate::testing::labelers::second_moderation_labeler(&pool).await;
    status(&pool, 1, Subject::account(A).unwrap()).await;
    status(&pool, l2, Subject::account(A).unwrap()).await;
    assert!(prepare(&pool, true).await.unwrap());
    let first = account(&pool, A, Some(false), Some("deactivated")).await;
    account(&pool, A, Some(false), Some("deactivated")).await;
    let none = account(&pool, B, Some(false), Some("deleted")).await;
    let w = worker(&pool);
    assert_eq!(w.pass(&Stop::default()).await, Outcome::Idle);
    let ev = events(&pool).await;
    assert_eq!(ev.len(), 2, "{ev:?}");
    assert_eq!((ev[0].0, ev[1].0), (1, l2));
    assert!(ev.iter().all(|e| e.1 == "accountEvent" && e.2 == A));
    let meta = &ev[0].3;
    assert_eq!(meta["active"], false);
    assert_eq!(meta["status"], "deactivated");
    assert!(meta["timestamp"].as_str().unwrap().ends_with('Z'));
    let by: Vec<String> =
        sqlx::query_scalar("SELECT created_by FROM moderation_event WHERE action = 'accountEvent'")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert!(by.iter().all(|b| b == SERVICE));
    assert_eq!(hosting_status(&pool, 1, A).await, "deactivated");
    assert_eq!(hosting_status(&pool, l2, A).await, "deactivated");
    assert_eq!(cursor(&pool).await.id, none);
    assert!(none > first);
    // A reactivation is a change; a frame that would move only the time is
    // not.
    account(&pool, A, Some(true), None).await;
    account(&pool, A, Some(true), Some("active")).await;
    w.pass(&Stop::default()).await;
    assert_eq!(events(&pool).await.len(), 4);
    assert_eq!(hosting_status(&pool, 1, A).await, "active");
}

/// `#identity` frames write an `identityEvent` when the handle changes
/// (against the latest event, or the previous frame when there is none);
/// record ops write a `recordEvent` for a verified `update` or `delete`
/// once per `(op, cid)`, never for a `create`; a `#sync` row and a `create`
/// only move the cursor.
#[crate::testing::cairn_test]
async fn identity_and_record_rows_follow_their_change_rules(pool: PgPool) {
    let uri = format!("at://{A}/app.bsky.feed.post/3kpost");
    status(&pool, 1, Subject::account(A).unwrap()).await;
    status(&pool, 1, Subject::record(&uri).unwrap()).await;
    // A frame from before the start: the previous handle.
    identity(&pool, A, "a.example").await;
    assert!(prepare(&pool, true).await.unwrap());
    identity(&pool, A, "a.example").await;
    identity(&pool, A, "b.example").await;
    identity(&pool, A, "b.example").await;
    record(&pool, &uri, "create", "verified").await;
    let upd = record(&pool, &uri, "update", "verified").await;
    let cid: String = sqlx::query_scalar("SELECT cid FROM hosting_event WHERE id = $1")
        .bind(upd)
        .fetch_one(&pool)
        .await
        .unwrap();
    // The same op from a second relay.
    sqlx::query(
        "INSERT INTO hosting_event (did, uri, kind, op, cid, rev, relay, seq, event_time,
                                    received_at, verification)
         SELECT did, uri, kind, op, cid, rev || 'b', 'wss://relay2.example', seq, event_time,
                received_at, verification FROM hosting_event WHERE id = $1",
    )
    .bind(upd)
    .execute(&pool)
    .await
    .unwrap();
    let sync = row(
        &pool,
        "sync",
        A,
        None,
        None,
        None,
        None,
        None,
        Some("unchecked"),
        120.0,
    )
    .await;
    record(&pool, &uri, "delete", "verified").await;
    let last = row(&pool, "sync", A, None, None, None, None, None, None, 120.0).await;
    worker(&pool).pass(&Stop::default()).await;
    let ev = events(&pool).await;
    let kinds: Vec<&str> = ev.iter().map(|e| e.1.as_str()).collect();
    assert_eq!(
        kinds,
        ["identityEvent", "recordEvent", "recordEvent"],
        "{ev:?}"
    );
    assert_eq!(ev[0].3["handle"], "b.example");
    assert_eq!(ev[1].3["op"], "update");
    assert_eq!(ev[1].3["cid"], cid.as_str());
    assert_eq!(ev[2].3["op"], "delete");
    assert!(ev[2].3.get("cid").is_none(), "a delete carries no cid");
    let rec: String = sqlx::query_scalar(
        "SELECT hosting_status FROM moderation_subject_status WHERE record_path <> ''",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(rec, "deleted");
    assert!(sync < last);
    assert_eq!(cursor(&pool).await.id, last);
}

/// A record op not yet verified holds no later row back: its id is held,
/// and it is written once it reads `verified`; one held past 24 hours is
/// dropped and logged. A row not yet a minute old stops the read, and so
/// does every row after it.
#[crate::testing::cairn_test]
async fn held_ops_and_the_commit_lag(pool: PgPool) {
    let uri = format!("at://{A}/app.bsky.feed.post/3kheld");
    status(&pool, 1, Subject::account(A).unwrap()).await;
    status(&pool, 1, Subject::record(&uri).unwrap()).await;
    assert!(prepare(&pool, true).await.unwrap());
    let held = record(&pool, &uri, "update", "pending").await;
    let old = row(
        &pool,
        "record",
        A,
        Some(&uri),
        Some("delete"),
        None,
        None,
        None,
        Some("no_key"),
        25.0 * 3600.0,
    )
    .await;
    let after = account(&pool, A, Some(false), Some("deactivated")).await;
    let w = worker(&pool);
    w.pass(&Stop::default()).await;
    let c = cursor(&pool).await;
    assert_eq!((c.id, c.held.clone()), (after, vec![held, old]));
    assert_eq!(
        events(&pool).await.len(),
        1,
        "the account frame is not held back"
    );

    // The class raised in place; the old one expires.
    sqlx::query("UPDATE hosting_event SET verification = 'verified' WHERE id = $1")
        .bind(held)
        .execute(&pool)
        .await
        .unwrap();
    let cap = Capture::default();
    let guard = cap.install();
    w.pass(&Stop::default()).await;
    drop(guard);
    assert!(
        cap.text().contains("hosting_event_unverified_skipped"),
        "{}",
        cap.text()
    );
    let c = cursor(&pool).await;
    assert!(c.held.is_empty(), "{c:?}");
    let ev = events(&pool).await;
    assert_eq!(ev.last().unwrap().3["op"], "update");

    // The commit lag: a fresh row stops the read before an older-looking
    // one after it.
    let fresh = row(
        &pool,
        "account",
        A,
        None,
        None,
        None,
        Some(true),
        None,
        None,
        0.0,
    )
    .await;
    account(&pool, A, Some(true), None).await;
    assert_eq!(w.pass(&Stop::default()).await, Outcome::Idle);
    assert_eq!(cursor(&pool).await.id, after);
    assert!(fresh > after);
}

/// A purging DID is never written for, nor its purge stopped; a stored
/// subject outside the live DID bound gets its events from its status row.
#[crate::testing::cairn_test]
async fn a_purging_did_writes_nothing_and_a_stored_subject_is_written(pool: PgPool) {
    status(&pool, 1, Subject::account(A).unwrap()).await;
    sqlx::query("UPDATE tracked_account SET purging_at = clock_timestamp() WHERE did = $1")
        .bind(A)
        .execute(&pool)
        .await
        .unwrap();
    let stored = "did:example:hostingstored";
    status(
        &pool,
        1,
        Subject::from_stored(SubjectType::Account, stored, "", None, None, None),
    )
    .await;
    assert!(prepare(&pool, true).await.unwrap());
    account(&pool, A, Some(false), Some("deleted")).await;
    let last = account(&pool, stored, Some(false), Some("takendown")).await;
    worker(&pool).pass(&Stop::default()).await;
    let ev = events(&pool).await;
    assert_eq!(ev.len(), 1, "{ev:?}");
    assert_eq!(ev[0].2, stored);
    assert_eq!(hosting_status(&pool, 1, stored).await, "takendown");
    let purging: bool =
        sqlx::query_scalar("SELECT purging_at IS NOT NULL FROM tracked_account WHERE did = $1")
            .bind(A)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(purging, "the purge is not stopped");
    assert_eq!(cursor(&pool).await.id, last);
}

/// No row stalls the worker: a row whose event is refused, and one whose
/// transaction fails three times, are each moved past with their log line,
/// and the next DID's row is written in the same pass. A refusal on one
/// labeler keeps the other labeler's event and the cursor in one commit.
#[crate::testing::cairn_test]
async fn refused_and_failing_rows_are_moved_past(pool: PgPool) {
    let l2 = crate::testing::labelers::second_moderation_labeler(&pool).await;
    for did in [A, B] {
        status(&pool, 1, Subject::account(did).unwrap()).await;
    }
    status(&pool, l2, Subject::account(A).unwrap()).await;
    assert!(prepare(&pool, true).await.unwrap());
    // No `active`: the lexicon's check refuses it.
    let refused = account(&pool, A, None, Some("deleted")).await;
    let b1 = account(&pool, B, Some(false), Some("deactivated")).await;
    let w = worker(&pool);
    let cap = Capture::default();
    let guard = cap.install();
    w.pass(&Stop::default()).await;
    drop(guard);
    let text = cap.text();
    assert!(text.contains("hosting_event_row_refused"), "{text}");
    assert!(text.contains(&format!("row={refused}")), "{text}");
    let ev = events(&pool).await;
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].2, B);
    assert_eq!(cursor(&pool).await.id, b1);

    // One labeler refused: the other's event and the cursor commit.
    let split = account(&pool, A, Some(false), Some("deactivated")).await;
    w.faults.lock().unwrap().refuse.insert((split, l2));
    let cap = Capture::default();
    let guard = cap.install();
    w.pass(&Stop::default()).await;
    drop(guard);
    assert!(
        cap.text().contains(&format!("labeler={l2}")),
        "{}",
        cap.text()
    );
    let ev = events(&pool).await;
    assert_eq!(ev.len(), 2);
    assert_eq!((ev[1].0, ev[1].2.as_str()), (1, A));
    assert_eq!(hosting_status(&pool, l2, A).await, "unknown");
    assert_eq!(cursor(&pool).await.id, split);

    // Three counted failures, then moved past; the next row in that pass.
    let failing = account(&pool, A, Some(true), None).await;
    let b2 = account(&pool, B, Some(true), None).await;
    w.faults.lock().unwrap().fail.insert(failing, "XX000");
    for _ in 0..2 {
        assert_eq!(w.pass(&Stop::default()).await, Outcome::Retry);
        assert_eq!(
            cursor(&pool).await.id,
            split,
            "tried again before any later row"
        );
    }
    let cap = Capture::default();
    let guard = cap.install();
    assert_eq!(w.pass(&Stop::default()).await, Outcome::Idle);
    drop(guard);
    assert!(
        cap.text().contains("hosting_event_row_failed"),
        "{}",
        cap.text()
    );
    assert_eq!(cursor(&pool).await.id, b2);
    assert_eq!(hosting_status(&pool, 1, B).await, "active");
}

/// The database being unavailable is not an attempt: a `53100` (disk full)
/// and a `57P05` (an idle session closed) on the head row, over more passes
/// than the attempt limit, move nothing and log no failure; once the fault
/// clears the row is written. A cancelled statement (`57014`) counts.
#[crate::testing::cairn_test]
async fn an_unavailable_database_is_never_counted(pool: PgPool) {
    status(&pool, 1, Subject::account(A).unwrap()).await;
    assert!(prepare(&pool, true).await.unwrap());
    let head = account(&pool, A, Some(false), Some("deleted")).await;
    let w = worker(&pool);
    let cap = Capture::default();
    let guard = cap.install();
    for code in ["53100", "57P05"] {
        w.faults.lock().unwrap().fail.insert(head, code);
        for _ in 0..5 {
            assert_eq!(w.pass(&Stop::default()).await, Outcome::Unavailable);
        }
    }
    drop(guard);
    assert!(
        !cap.text().contains("hosting_event_row_failed"),
        "{}",
        cap.text()
    );
    assert!(w.attempts.lock().unwrap().is_empty());
    w.faults.lock().unwrap().fail.clear();
    assert_eq!(w.pass(&Stop::default()).await, Outcome::Idle);
    assert_eq!(cursor(&pool).await.id, head);
    assert_eq!(hosting_status(&pool, 1, A).await, "deleted");

    assert!(unavailable_state("08006") && unavailable_state("53300"));
    assert!(unavailable_state("57P01") && !unavailable_state("57014"));
    assert!(!unavailable_state("40001") && !unavailable_state("40P01"));
}

/// Once the stop has begun a pass starts no row.
#[crate::testing::cairn_test]
async fn a_pass_starts_no_row_once_stopping(pool: PgPool) {
    status(&pool, 1, Subject::account(A).unwrap()).await;
    assert!(prepare(&pool, true).await.unwrap());
    let start = cursor(&pool).await.id;
    account(&pool, A, Some(false), Some("deleted")).await;
    let stop = Stop::default();
    stop.begin();
    assert_eq!(worker(&pool).pass(&stop).await, Outcome::Stopped);
    assert_eq!(cursor(&pool).await.id, start);
    assert!(events(&pool).await.is_empty());
}

/// An `update` verified only after a newer `delete` was written does not make
/// the record live again.
#[crate::testing::cairn_test]
async fn a_late_update_never_undoes_a_newer_delete(pool: PgPool) {
    let uri = format!("at://{A}/app.bsky.feed.post/3klate");
    status(&pool, 1, Subject::record(&uri).unwrap()).await;
    assert!(prepare(&pool, true).await.unwrap());
    let late = record(&pool, &uri, "update", "pending").await;
    record(&pool, &uri, "delete", "verified").await;
    let w = worker(&pool);
    w.pass(&Stop::default()).await;
    sqlx::query("UPDATE hosting_event SET verification = 'verified' WHERE id = $1")
        .bind(late)
        .execute(&pool)
        .await
        .unwrap();
    w.pass(&Stop::default()).await;
    assert!(cursor(&pool).await.held.is_empty());
    let ops: Vec<String> = events(&pool)
        .await
        .into_iter()
        .map(|(_, _, _, m)| m["op"].as_str().unwrap_or_default().to_owned())
        .collect();
    assert_eq!(ops, ["delete"]);
    let now: String = sqlx::query_scalar(
        "SELECT hosting_status FROM moderation_subject_status WHERE did = $1 AND record_path <> ''",
    )
    .bind(A)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(now, "deleted");
}
