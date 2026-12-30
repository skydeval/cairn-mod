//! The deleted-account purge. Every invariant is
//! read back from the rows: what a frame, a check or a purge transaction
//! wrote, and what it left alone.

mod ticket;

use std::sync::Mutex;

use serde_json::json;
use sqlx::PgPool;
use url::Url;

use super::*;
use crate::clients::http::{FetchPolicy, HttpClient};
use crate::clock::SystemClock;
use crate::model::events::lock_for_event;
use crate::relay::apply::apply_account;
use crate::relay::chain::{GapKind, gap_alone};
use crate::testing::log_capture::Capture;
use crate::testing::{Reply, StubServer};

const DID: &str = "did:plc:purgeauthorzaaaaaaaaaaaa";
const RELAY: &str = "wss://relay-one.example";

fn uri(rkey: &str) -> String {
    format!("at://{DID}/app.bsky.feed.post/{rkey}")
}

/// A fake check answering whatever it is set to, counting its calls.
struct Fake(Mutex<(Answer, usize)>);

impl Fake {
    fn new(a: Answer) -> Self {
        Self(Mutex::new((a, 0)))
    }
    fn set(&self, a: Answer) {
        self.0.lock().unwrap().0 = a;
    }
    fn calls(&self) -> usize {
        self.0.lock().unwrap().1
    }
}

impl DeletionCheck for Fake {
    async fn check(&self, _did: &str) -> Answer {
        let mut g = self.0.lock().unwrap();
        g.1 += 1;
        g.0
    }
}

async fn count(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql)
        .bind(DID)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// The DID's tracked row's (seen, confirmed, purging, purged) as set/unset.
async fn marks(pool: &PgPool) -> (bool, bool, bool, bool) {
    sqlx::query_as(
        "SELECT deleted_seen_at IS NOT NULL, deleted_confirmed_at IS NOT NULL,
                purging_at IS NOT NULL, purged_at IS NOT NULL
         FROM tracked_account WHERE did = $1",
    )
    .bind(DID)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// A tracked account with stored data on two records and its profile: a
/// version, a live state, a report row, a hosting row, a blob, a re-index
/// check and note, the stored document, an event, a label and a reveal.
async fn seed(pool: &PgPool) {
    sqlx::query("INSERT INTO tracked_account (did) VALUES ($1)")
        .bind(DID)
        .execute(pool)
        .await
        .unwrap();
    let profile = format!("at://{DID}/app.bsky.actor.profile/self");
    for (i, u) in [uri("a"), uri("b"), profile].iter().enumerate() {
        sqlx::query(
            "INSERT INTO subject_snapshot (uri, did, cid, value_cbor, source, cid_source,
                 provenance, fetched_at, observed_at)
             VALUES ($1, $2, 'bafyreione', '\\xa0', 'pds', 'given', 'author_pds',
                     clock_timestamp(), clock_timestamp())",
        )
        .bind(u)
        .bind(DID)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO subject_record_state (uri, did, current_cid) VALUES ($1, $2, 'bafyreione')")
            .bind(u)
            .bind(DID)
            .execute(pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO report_snapshot (event_id, uri, reported_cid, status)
             VALUES ($1, $2, 'bafyreione', 'matched')",
        )
        .bind(1000 + i as i64)
        .bind(u)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO hosting_event (did, uri, kind, op, cid, rev, relay, seq, received_at)
             VALUES ($1, $2, 'record', 'create', 'bafyreione', '3l', $3, 1, clock_timestamp())",
        )
        .bind(DID)
        .bind(u)
        .bind(RELAY)
        .execute(pool)
        .await
        .unwrap();
    }
    for sql in [
        "INSERT INTO hosting_event (did, kind, status, active, relay, seq, received_at)
         VALUES ($1, 'account', 'deleted', false, 'wss://relay-one.example', 2, clock_timestamp())",
        "INSERT INTO subject_blob (did, cid) VALUES ($1, 'bafkreiblob')",
        "INSERT INTO relay_chain (relay, did) VALUES ('wss://relay-one.example', $1)",
        "INSERT INTO relay_gap (did, kind, version) VALUES ($1, 'did', nextval('relay_gap_version'))",
        "INSERT INTO stored_did_document (did, document, resolved_at)
         VALUES ($1, '{}', clock_timestamp())",
        "INSERT INTO prism_reindex_check (subject_did, subject_uri, negation_label_id, negated_at, due_at)
         VALUES ($1, 'at://did:plc:purgeauthorzaaaaaaaaaaaa/app.bsky.feed.post/a', 1, clock_timestamp(), clock_timestamp())",
        "INSERT INTO prism_reindex_check (subject_did, negation_label_id, negated_at, due_at)
         VALUES ($1, 2, clock_timestamp(), clock_timestamp())",
        "INSERT INTO prism_reindex_note (subject_did, cause, verified, event_id_at_write,
             created_at)
         VALUES ($1, 'prism_not_reindexed', true, 0, clock_timestamp())",
    ] {
        sqlx::query(sql).bind(DID).execute(pool).await.unwrap();
    }
    crate::testing::fixtures::LabelFixture::new("did:web:mod.example", DID, "!hide", Utc::now())
        .insert(pool)
        .await;
    crate::testing::fixtures::EventFixture::new(
        "modEventReport",
        &crate::testing::fixtures::TestSubject::public_post(DID, "a"),
    )
    .insert(pool)
    .await;
}

/// A status row of record `a` in `review_state`.
async fn status(pool: &PgPool, review_state: &str) {
    sqlx::query(
        "INSERT INTO moderation_subject_status (did, record_path, review_state, created_at, updated_at)
         VALUES ($1, 'app.bsky.feed.post/a', $2, clock_timestamp(), clock_timestamp())
         ON CONFLICT (did, record_path) DO UPDATE SET review_state = EXCLUDED.review_state",
    )
    .bind(DID)
    .bind(review_state)
    .execute(pool)
    .await
    .unwrap();
}

/// Confirmed `days` ago.
async fn confirmed_ago(pool: &PgPool, days: i32) {
    sqlx::query(
        "UPDATE tracked_account SET
             deleted_seen_at = clock_timestamp() - make_interval(days => $2),
             deleted_confirmed_at = clock_timestamp() - make_interval(days => $2)
         WHERE did = $1",
    )
    .bind(DID)
    .bind(days)
    .execute(pool)
    .await
    .unwrap();
}

fn frame<'a>(kind: &'static str, status: Option<&'a str>, active: Option<bool>) -> AccountRow<'a> {
    AccountRow {
        kind,
        did: DID,
        active,
        status,
        handle: None,
        seq: 9,
        time: None,
    }
}

const KEPT: &str = "SELECT (SELECT count(*) FROM moderation_event WHERE subject_did = $1)
                         + (SELECT count(*) FROM label WHERE uri = $1)";

#[crate::testing::cairn_test]
async fn a_deleted_frame_starts_a_check_and_only_a_fresh_answer_counts(pool: PgPool) {
    seed(&pool).await;
    let fake = Fake::new(Answer::Active);
    // The relay says deleted: seen, a check owed, nothing confirmed.
    assert!(
        apply_account(
            &pool,
            RELAY,
            &frame("account", Some("deleted"), Some(false))
        )
        .await
        .unwrap()
    );
    assert_eq!(marks(&pool).await, (true, false, false, false));
    // The stubs still show the account active: both cleared, nothing purged.
    assert_eq!(run_checks(&pool, &fake).await.unwrap(), 1);
    assert_eq!(marks(&pool).await, (false, false, false, false));
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM subject_snapshot WHERE did = $1"
        )
        .await,
        3
    );
    // Seen again, with the PDS confirming: confirmed.
    apply_account(
        &pool,
        RELAY,
        &frame("account", Some("deleted"), Some(false)),
    )
    .await
    .unwrap();
    fake.set(Answer::RepoGone);
    run_checks(&pool, &fake).await.unwrap();
    assert_eq!(marks(&pool).await, (true, true, false, false));
    // No check is owed any more.
    assert_eq!(run_checks(&pool, &fake).await.unwrap(), 0);
}

#[crate::testing::cairn_test]
async fn a_failed_check_confirms_nothing_and_is_retried_a_day_later(pool: PgPool) {
    seed(&pool).await;
    apply_account(
        &pool,
        RELAY,
        &frame("account", Some("deleted"), Some(false)),
    )
    .await
    .unwrap();
    // A migrated account: resolution fails, so the old host's RepoNotFound
    // is never asked.
    let fake = Fake::new(Answer::Failed);
    run_checks(&pool, &fake).await.unwrap();
    assert_eq!(marks(&pool).await, (true, false, false, false));
    let tomorrow: bool = sqlx::query_scalar(
        "SELECT purge_check_due > clock_timestamp() + interval '23 hours' FROM tracked_account
         WHERE did = $1",
    )
    .bind(DID)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(tomorrow);
    assert_eq!(
        run_checks(&pool, &fake).await.unwrap(),
        0,
        "not due again yet"
    );
}

#[crate::testing::cairn_test]
async fn a_later_frame_re_runs_the_check_and_only_its_result_counts(pool: PgPool) {
    seed(&pool).await;
    confirmed_ago(&pool, 3).await;
    let before: chrono::DateTime<Utc> =
        sqlx::query_scalar("SELECT deleted_confirmed_at FROM tracked_account WHERE did = $1")
            .bind(DID)
            .fetch_one(&pool)
            .await
            .unwrap();
    // An #identity frame on a deletion confirmed by RepoNotFound: the
    // re-check confirms again and the time is kept.
    apply_account(&pool, RELAY, &frame("identity", None, None))
        .await
        .unwrap();
    let fake = Fake::new(Answer::RepoGone);
    assert_eq!(run_checks(&pool, &fake).await.unwrap(), 1);
    let after: chrono::DateTime<Utc> =
        sqlx::query_scalar("SELECT deleted_confirmed_at FROM tracked_account WHERE did = $1")
            .bind(DID)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(after, before);
    // An active=true frame with a failed check changes nothing.
    apply_account(&pool, RELAY, &frame("account", None, Some(true)))
        .await
        .unwrap();
    fake.set(Answer::Failed);
    run_checks(&pool, &fake).await.unwrap();
    assert_eq!(marks(&pool).await, (true, true, false, false));
    // With the repo active again, the same frame cancels the purge.
    apply_account(&pool, RELAY, &frame("account", None, Some(true)))
        .await
        .unwrap();
    fake.set(Answer::Active);
    run_checks(&pool, &fake).await.unwrap();
    assert_eq!(marks(&pool).await, (false, false, false, false));
}

#[crate::testing::cairn_test]
async fn only_a_tombstone_starts_the_clock_without_a_deleted_frame(pool: PgPool) {
    seed(&pool).await;
    // An #identity frame with the repo gone at a live document: no start.
    apply_account(&pool, RELAY, &frame("identity", None, None))
        .await
        .unwrap();
    run_checks(&pool, &Fake::new(Answer::RepoGone))
        .await
        .unwrap();
    assert_eq!(marks(&pool).await, (false, false, false, false));
    // A tombstoned document does.
    apply_account(&pool, RELAY, &frame("identity", None, None))
        .await
        .unwrap();
    run_checks(&pool, &Fake::new(Answer::Tombstoned))
        .await
        .unwrap();
    assert_eq!(marks(&pool).await, (true, true, false, false));
}

#[crate::testing::cairn_test]
async fn an_untracked_dids_deletion_writes_nothing(pool: PgPool) {
    assert!(
        !apply_account(
            &pool,
            RELAY,
            &frame("account", Some("deleted"), Some(false))
        )
        .await
        .unwrap()
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM tracked_account WHERE did = $1").await,
        0
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM hosting_event WHERE did = $1").await,
        0
    );
}

#[crate::testing::cairn_test]
async fn an_open_case_holds_the_purge_until_it_closes(pool: PgPool) {
    seed(&pool).await;
    confirmed_ago(&pool, 2).await;
    status(&pool, "open").await;
    let fake = Fake::new(Answer::RepoGone);
    let r = purge_pass(&pool, &fake, 1).await.unwrap();
    assert_eq!(r, [(DID.to_owned(), Purge::Held)]);
    assert_eq!(fake.calls(), 0, "a held DID is not re-confirmed");
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM subject_snapshot WHERE did = $1"
        )
        .await,
        3
    );
    // Held: the next attempt is a day later.
    assert!(purge_pass(&pool, &fake, 1).await.unwrap().is_empty());
    // Acknowledged; the next daily pass purges.
    status(&pool, "closed").await;
    sqlx::query("UPDATE tracked_account SET purge_next_at = clock_timestamp() WHERE did = $1")
        .bind(DID)
        .execute(&pool)
        .await
        .unwrap();
    let kept = count(&pool, KEPT).await;
    let log = Capture::default();
    let r = {
        let _g = log.install();
        purge_pass(&pool, &fake, 1).await.unwrap()
    };
    assert_eq!(r, [(DID.to_owned(), Purge::Purged)]);
    for (table, sql) in [
        (
            "subject_snapshot",
            "SELECT count(*) FROM subject_snapshot WHERE did = $1",
        ),
        (
            "subject_record_state",
            "SELECT count(*) FROM subject_record_state WHERE did = $1",
        ),
        (
            "report_snapshot",
            "SELECT count(*) FROM report_snapshot WHERE starts_with(uri, 'at://' || $1)",
        ),
        (
            "subject_blob",
            "SELECT count(*) FROM subject_blob WHERE did = $1",
        ),
        (
            "hosting_event",
            "SELECT count(*) FROM hosting_event WHERE did = $1",
        ),
        (
            "prism_reindex_check",
            "SELECT count(*) FROM prism_reindex_check WHERE subject_did = $1",
        ),
        (
            "relay_chain",
            "SELECT count(*) FROM relay_chain WHERE did = $1",
        ),
        ("relay_gap", "SELECT count(*) FROM relay_gap WHERE did = $1"),
        (
            "stored_did_document",
            "SELECT count(*) FROM stored_did_document WHERE did = $1",
        ),
    ] {
        assert_eq!(count(&pool, sql).await, 0, "{table} purged");
    }
    assert_eq!(count(&pool, KEPT).await, kept, "events and labels kept");
    let note: (String, String) = sqlx::query_as(
        "SELECT resolved_by, resolved_reason FROM prism_reindex_note WHERE subject_did = $1",
    )
    .bind(DID)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(note, ("purge".to_owned(), NOTE_REASON.to_owned()));
    assert!(log.text().contains("reindex_note_resolved"));
    assert_eq!(marks(&pool).await, (true, true, false, true));
    assert!(purged_at(&pool, DID).await.unwrap().is_some());
    assert!(marked(&pool, DID).await.unwrap());
}

#[crate::testing::cairn_test]
async fn the_re_confirmation_cancels_or_postpones(pool: PgPool) {
    seed(&pool).await;
    confirmed_ago(&pool, 2).await;
    let fake = Fake::new(Answer::Failed);
    assert_eq!(
        purge_pass(&pool, &fake, 1).await.unwrap()[0].1,
        Purge::Postponed
    );
    assert_eq!(marks(&pool).await, (true, true, false, false));
    sqlx::query("UPDATE tracked_account SET purge_next_at = NULL WHERE did = $1")
        .bind(DID)
        .execute(&pool)
        .await
        .unwrap();
    fake.set(Answer::Active);
    assert_eq!(
        purge_pass(&pool, &fake, 1).await.unwrap()[0].1,
        Purge::Cancelled
    );
    assert_eq!(marks(&pool).await, (false, false, false, false));
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM subject_snapshot WHERE did = $1"
        )
        .await,
        3
    );
}

/// Start a purge by hand: confirmed, `purging_at` set. Returns the mark.
async fn start(pool: &PgPool) -> DateTime<Utc> {
    confirmed_ago(pool, 2).await;
    sqlx::query_scalar(
        "UPDATE tracked_account SET purging_at = clock_timestamp() WHERE did = $1
         RETURNING purging_at",
    )
    .bind(DID)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[crate::testing::cairn_test]
async fn purge_race_an_event_between_two_uris_stops_the_rest(pool: PgPool) {
    seed(&pool).await;
    let mark = start(&pool).await;
    assert!(purge_uri(&pool, DID, &uri("a"), mark).await.unwrap());
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM subject_snapshot WHERE did = $1"
        )
        .await,
        2
    );
    // An event on a third record of the DID commits: its clear stops the
    // purge.
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_uri(&uri("c")).await.unwrap();
    lock_for_event(&mut tx, DID).await.unwrap();
    tx.commit().await.unwrap();
    assert!(!marks(&pool).await.2);
    assert!(!purge_uri(&pool, DID, &uri("b"), mark).await.unwrap());
    assert!(!purge_account(&pool, DID, mark).await.unwrap());
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM subject_snapshot WHERE did = $1"
        )
        .await,
        2
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM subject_blob WHERE did = $1").await,
        1
    );
    assert_eq!(marks(&pool).await, (true, true, false, false));
}

#[crate::testing::cairn_test]
async fn a_hold_seen_by_a_purge_transaction_stops_it_and_clears_the_mark(pool: PgPool) {
    seed(&pool).await;
    let mark = start(&pool).await;
    // A report whose event committed after the mark, its clear having run
    // before it: the status row is open, the mark still the worker's.
    status(&pool, "open").await;
    assert!(!purge_uri(&pool, DID, &uri("a"), mark).await.unwrap());
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM subject_snapshot WHERE did = $1"
        )
        .await,
        3
    );
    assert_eq!(marks(&pool).await, (true, true, false, false));
    // The relay log writes for the DID again.
    assert!(gap_alone(&pool, DID, GapKind::Did).await.unwrap());
}

#[crate::testing::cairn_test]
async fn a_capture_transaction_stops_a_running_purge(pool: PgPool) {
    seed(&pool).await;
    let mark = start(&pool).await;
    assert!(purge_uri(&pool, DID, &uri("a"), mark).await.unwrap());
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_uri(&uri("b")).await.unwrap();
    assert!(tx.clear_purge_marks(DID).await.unwrap());
    tx.commit().await.unwrap();
    assert!(!purge_uri(&pool, DID, &uri("b"), mark).await.unwrap());
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM subject_snapshot WHERE did = $1"
        )
        .await,
        2
    );
}

const SNAPS: &str = "SELECT count(*) FROM subject_snapshot WHERE did = $1";

/// A reactivation while the purge runs. The `#account`
/// `active = true` frame owes a check and writes nothing else; the check,
/// run beside the held purge, finds the repo active and clears
/// `purging_at`, so the rest of the purge writes nothing.
#[crate::testing::cairn_test]
async fn a_reactivation_during_the_purge_stops_it(pool: PgPool) {
    seed(&pool).await;
    confirmed_ago(&pool, 2).await;
    let hosting = count(&pool, "SELECT count(*) FROM hosting_event WHERE did = $1").await;
    // Hold the last URI's lock, as a slow writer would.
    let mut blocker = OrderedTx::begin(&pool).await.unwrap();
    blocker.lock_uri(&uri("b")).await.unwrap();
    let purge = {
        let pool = pool.clone();
        tokio::spawn(async move { purge_one(&pool, &Fake::new(Answer::RepoGone), DID).await })
    };
    // Wait until the purge has started and is held on `b`.
    for _ in 0..200 {
        if marks(&pool).await.2 && count(&pool, SNAPS).await == 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(
        count(&pool, SNAPS).await,
        1,
        "the profile and `a` purged, `b` held"
    );
    // The repo is active again and the relay says so.
    assert!(
        !apply_account(&pool, RELAY, &frame("account", None, Some(true)))
            .await
            .unwrap(),
        "a purging DID's frame writes no hosting row"
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM hosting_event WHERE did = $1").await,
        hosting - 2,
        "only the purge's own deletes changed hosting rows"
    );
    assert_eq!(
        run_checks(&pool, &Fake::new(Answer::Active)).await.unwrap(),
        1,
        "the owed check runs while the purge is held"
    );
    assert_eq!(marks(&pool).await, (false, false, false, false));
    blocker.commit().await.unwrap();
    assert_eq!(purge.await.unwrap().unwrap(), Purge::Stopped);
    assert_eq!(count(&pool, SNAPS).await, 1, "`b` kept");
    assert_eq!(
        count(&pool, "SELECT count(*) FROM subject_blob WHERE did = $1").await,
        1,
        "the account's rows kept"
    );
    assert_eq!(marks(&pool).await, (false, false, false, false));
    // A frame now writes again.
    assert!(
        apply_account(&pool, RELAY, &frame("account", None, Some(true)))
            .await
            .unwrap()
    );
}

/// With the stubs still confirming, the frame's check during the
/// purge changes nothing, and the purge completes.
#[crate::testing::cairn_test]
async fn a_confirming_check_during_the_purge_lets_it_finish(pool: PgPool) {
    seed(&pool).await;
    let mark = start(&pool).await;
    assert!(purge_uri(&pool, DID, &uri("a"), mark).await.unwrap());
    apply_account(&pool, RELAY, &frame("identity", None, None))
        .await
        .unwrap();
    assert_eq!(
        run_checks(&pool, &Fake::new(Answer::RepoGone))
            .await
            .unwrap(),
        1
    );
    assert_eq!(marks(&pool).await, (true, true, true, false));
    assert!(purge_uri(&pool, DID, &uri("b"), mark).await.unwrap());
    assert!(purge_account(&pool, DID, mark).await.unwrap());
    assert_eq!(marks(&pool).await, (true, true, false, true));
}

#[crate::testing::cairn_test]
async fn after_the_purge_non_event_writers_write_nothing(pool: PgPool) {
    seed(&pool).await;
    confirmed_ago(&pool, 2).await;
    purge_pass(&pool, &Fake::new(Answer::RepoGone), 1)
        .await
        .unwrap();
    assert!(marks(&pool).await.3);
    // Account and identity frames, gaps: nothing.
    assert!(
        !apply_account(
            &pool,
            RELAY,
            &frame("account", Some("deleted"), Some(false))
        )
        .await
        .unwrap()
    );
    assert!(
        !apply_account(&pool, RELAY, &frame("identity", None, None))
            .await
            .unwrap()
    );
    assert!(!gap_alone(&pool, DID, GapKind::Did).await.unwrap());
    assert_eq!(
        count(&pool, "SELECT count(*) FROM hosting_event WHERE did = $1").await,
        0
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM relay_gap WHERE did = $1").await,
        0
    );
    // No check is ever owed for a purged DID.
    assert_eq!(
        run_checks(&pool, &Fake::new(Answer::Active)).await.unwrap(),
        0
    );
    // A capture tracks it again (clearing purged_at); the next pass purges
    // what it wrote if its event failed.
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_uri(&uri("a")).await.unwrap();
    assert!(tx.clear_purge_marks(DID).await.unwrap());
    sqlx::query(
        "INSERT INTO subject_snapshot (uri, did, cid, value_cbor, source, cid_source,
             provenance, fetched_at, observed_at)
         VALUES ($1, $2, 'bafyreitwo', '\\xa0', 'pds', 'given', 'author_pds',
                 clock_timestamp(), clock_timestamp())",
    )
    .bind(uri("a"))
    .bind(DID)
    .execute(tx.conn())
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(marks(&pool).await, (true, true, false, false));
    let r = purge_pass(&pool, &Fake::new(Answer::RepoGone), 1)
        .await
        .unwrap();
    assert_eq!(r[0].1, Purge::Purged);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM subject_snapshot WHERE did = $1"
        )
        .await,
        0
    );
}

const OTHER: &str = "did:plc:purgeotherzaaaaaaaaaaaaa";

/// A proof row (a presence) and a parked bundle (with its pending hosting
/// row) of `did`'s record `rkey`. Returns the bundle's id.
async fn relay_data(pool: &PgPool, did: &str, rkey: &str) -> i64 {
    let u = format!("at://{did}/app.bsky.feed.post/{rkey}");
    sqlx::query(
        "INSERT INTO relay_proof (uri, cid, did, commit_cid, rev, key, proof_source, proof_host,
             blocks, created_at)
         VALUES ($1, 'bafyreiproof', $2, 'bafyreicommit', '3lproof', 'zkey', 'relay',
                 'wss://relay-one.example', '\\x00', clock_timestamp())",
    )
    .bind(&u)
    .bind(did)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query_scalar(
        "WITH h AS (
             INSERT INTO hosting_event
                 (did, uri, kind, op, cid, rev, relay, seq, received_at, verification, evidence_at)
             VALUES ($2, $1, 'record', 'update', 'bafyreipark', '3lpark', $3, 7,
                     clock_timestamp(), 'pending', clock_timestamp())
             RETURNING id)
         INSERT INTO relay_pending_verification
             (relay, did, uri, op, cid, rev, seq, commit_cid, hosting_event_id, bundle,
              bundle_bytes, lookup, created_at, next_at)
         SELECT $3, $2, $1, 'update', 'bafyreipark', '3lpark', 7, 'bafyreicommit', id,
                '\\x00', 1, 'absent', clock_timestamp(), '-infinity'
         FROM h
         RETURNING id",
    )
    .bind(&u)
    .bind(did)
    .bind(RELAY)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn relay_counts(pool: &PgPool, did: &str) -> (i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM relay_proof WHERE did = $1),
                (SELECT count(*) FROM relay_pending_verification WHERE did = $1)",
    )
    .bind(did)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// The purge removes the DID's
/// proof rows and parked bundles, on a record URI and on one only the relay
/// tables name, and leaves another DID's untouched.
#[crate::testing::cairn_test]
async fn the_purge_removes_proof_rows_and_bundles(pool: PgPool) {
    seed(&pool).await;
    relay_data(&pool, DID, "a").await;
    // A URI no other table holds: the purge still finds it.
    relay_data(&pool, DID, "relayonly").await;
    relay_data(&pool, OTHER, "a").await;
    assert_eq!(relay_counts(&pool, DID).await, (2, 2));
    confirmed_ago(&pool, 2).await;
    let r = purge_pass(&pool, &Fake::new(Answer::RepoGone), 1)
        .await
        .unwrap();
    assert_eq!(r, [(DID.to_owned(), Purge::Purged)]);
    assert_eq!(relay_counts(&pool, DID).await, (0, 0), "purged");
    assert_eq!(
        relay_counts(&pool, OTHER).await,
        (1, 1),
        "another DID's kept"
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM hosting_event WHERE did = $1").await,
        0
    );
}

/// The purge part of a settle race: a settle that
/// races a purge settles nothing. Once the DID is marked, the settle writes
/// no class, no proof and no gap, and the purge then deletes the bundle.
#[crate::testing::cairn_test]
async fn a_settle_racing_a_purge_settles_nothing(pool: PgPool) {
    use crate::relay::outcome::{SettleKey, settle_bundle};
    seed(&pool).await;
    let bundle = relay_data(&pool, DID, "a").await;
    let other = relay_data(&pool, OTHER, "a").await;
    let mark = start(&pool).await;
    let gaps = count(&pool, "SELECT count(*) FROM relay_gap WHERE did = $1").await;
    assert_eq!(
        settle_bundle(&pool, bundle, SettleKey::Unavailable)
            .await
            .unwrap(),
        None,
        "a purging DID settles nothing"
    );
    let class: Option<String> = sqlx::query_scalar(
        "SELECT h.verification FROM hosting_event h
         JOIN relay_pending_verification b ON b.hosting_event_id = h.id WHERE b.id = $1",
    )
    .bind(bundle)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(class.as_deref(), Some("pending"), "the row is unchanged");
    assert_eq!(relay_counts(&pool, DID).await, (1, 1));
    assert_eq!(
        count(&pool, "SELECT count(*) FROM relay_gap WHERE did = $1").await,
        gaps
    );
    // Another DID's bundle still settles.
    assert!(
        settle_bundle(&pool, other, SettleKey::Unavailable)
            .await
            .unwrap()
            .is_some()
    );
    // The purge's own transactions delete the bundle.
    for rkey in ["a", "b"] {
        assert!(purge_uri(&pool, DID, &uri(rkey), mark).await.unwrap());
    }
    assert_eq!(relay_counts(&pool, DID).await, (0, 0));
}

#[test]
fn a_purged_reveal_is_refused_as_snapshot_purged() {
    let e = snapshot_purged();
    assert_eq!(e.status(), axum::http::StatusCode::NOT_FOUND);
    assert_eq!(e.body().error, "SnapshotPurged");
}

/// The network check: a fresh resolution only, then getRepoStatus at the
/// PDS that document names.
#[tokio::test]
async fn the_fresh_check_reads_plc_then_the_named_pds() {
    let stub = StubServer::start().await;
    let http = HttpClient::with_policy(FetchPolicy {
        allow_http: true,
        allow_private: true,
    });
    let check = FreshCheck {
        resolver: DidResolver::with(
            http.clone(),
            Url::parse(&stub.url()).unwrap(),
            Arc::new(SystemClock),
        ),
        pds: Arc::new(PdsClient::new(
            http,
            crate::auth::outbound::ServiceSigner::new(
                "did:web:mod.example",
                Arc::new(crate::auth::key::SigningKey::from_bytes([0x42; 32])),
                Arc::new(SystemClock),
            ),
            Arc::new(SystemClock),
            Default::default(),
        )),
    };
    let doc = json!({"id": DID, "service": [{"id": "#atproto_pds",
        "type": "AtprotoPersonalDataServer", "serviceEndpoint": stub.url()}]});
    let rs = "/xrpc/com.atproto.sync.getRepoStatus";
    let plc = format!("/{DID}");
    stub.script("GET", &plc, [Reply::status(410)]);
    assert_eq!(check.check(DID).await, Answer::Tombstoned);
    assert!(
        stub.requests_to(rs).is_empty(),
        "a tombstone needs no PDS read"
    );
    stub.script("GET", &plc, [Reply::status(500)]);
    assert_eq!(check.check(DID).await, Answer::Failed);
    stub.script("GET", &plc, [Reply::json(200, &doc)]);
    stub.script("GET", rs, [Reply::xrpc_error(400, "RepoNotFound", "gone")]);
    assert_eq!(check.check(DID).await, Answer::RepoGone);
    stub.script("GET", &plc, [Reply::json(200, &doc)]);
    stub.script(
        "GET",
        rs,
        [Reply::json(200, &json!({"did": DID, "active": true}))],
    );
    assert_eq!(check.check(DID).await, Answer::Active);
    stub.script("GET", &plc, [Reply::json(200, &doc)]);
    stub.script(
        "GET",
        rs,
        [Reply::json(
            200,
            &json!({"did": DID, "active": false, "status": "takendown"}),
        )],
    );
    assert_eq!(check.check(DID).await, Answer::Failed);
    // Every check fetched the document afresh (none came from the cache).
    assert_eq!(stub.requests_to(&plc).len(), 5);
}

/// Refuse every write of a kind that `check` (a constraint on `table`) does
/// not allow, rows already there left alone.
async fn refuse(pool: &PgPool, table: &str, check: &str) {
    sqlx::query(&format!(
        "ALTER TABLE {table} ADD CONSTRAINT refused_by_the_test CHECK ({check}) NOT VALID"
    ))
    .execute(pool)
    .await
    .unwrap();
}

/// One DID's purge that ends in an error is put off, unmarked, and the DIDs
/// after it are purged.
#[crate::testing::cairn_test]
async fn a_purge_that_fails_holds_up_no_other(pool: PgPool) {
    const FIRST: &str = "did:plc:2222failspurgezaaaaaaaaa";
    seed(&pool).await;
    confirmed_ago(&pool, 2).await;
    sqlx::query(
        "INSERT INTO tracked_account (did, deleted_seen_at, deleted_confirmed_at)
         VALUES ($1, clock_timestamp() - interval '2 days', clock_timestamp() - interval '2 days')",
    )
    .bind(FIRST)
    .execute(&pool)
    .await
    .unwrap();
    refuse(
        &pool,
        "tracked_account",
        &format!("did <> '{FIRST}' OR purged_at IS NULL"),
    )
    .await;
    let fake = Fake::new(Answer::RepoGone);
    let r = purge_pass(&pool, &fake, 1).await.unwrap();
    assert_eq!(r, [(DID.to_owned(), Purge::Purged)]);
    let (marked, later): (bool, bool) = sqlx::query_as(
        "SELECT purging_at IS NOT NULL, purge_next_at > clock_timestamp()
         FROM tracked_account WHERE did = $1",
    )
    .bind(FIRST)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((marked, later), (false, true));
    assert!(purge_pass(&pool, &fake, 1).await.unwrap().is_empty());
}

/// A check whose answer cannot be written is put off, and the later ones run.
#[crate::testing::cairn_test]
async fn a_check_that_fails_holds_up_no_other(pool: PgPool) {
    const FIRST: &str = "did:plc:2222failscheckzaaaaaaaaa";
    for (did, ago) in [(FIRST, 2), (DID, 1)] {
        sqlx::query(
            "INSERT INTO tracked_account (did, deleted_seen_at, purge_check_due)
             VALUES ($1, clock_timestamp(), clock_timestamp() - make_interval(mins => $2))",
        )
        .bind(did)
        .bind(ago)
        .execute(&pool)
        .await
        .unwrap();
    }
    refuse(
        &pool,
        "tracked_account",
        &format!("did <> '{FIRST}' OR deleted_confirmed_at IS NULL"),
    )
    .await;
    let fake = Fake::new(Answer::RepoGone);
    assert_eq!(run_checks(&pool, &fake).await.unwrap(), 2);
    assert_eq!(marks(&pool).await, (true, true, false, false));
    assert_eq!(run_checks(&pool, &fake).await.unwrap(), 0, "put off");
}

/// An answer made for an older owed check settles nothing: the frame that
/// owed the newer one is still answered.
#[crate::testing::cairn_test]
async fn an_older_answer_leaves_a_newer_owed_check(pool: PgPool) {
    let owed: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO tracked_account (did, deleted_seen_at, purge_check_due)
         VALUES ($1, clock_timestamp(), clock_timestamp() - interval '1 minute')
         RETURNING purge_check_due",
    )
    .bind(DID)
    .fetch_one(&pool)
    .await
    .unwrap();
    // A frame during the check.
    sqlx::query("UPDATE tracked_account SET purge_check_due = clock_timestamp() WHERE did = $1")
        .bind(DID)
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        !apply_answer(&pool, DID, Answer::RepoGone, Some(owed))
            .await
            .unwrap()
    );
    assert_eq!(marks(&pool).await, (true, false, false, false));
    let fake = Fake::new(Answer::RepoGone);
    assert_eq!(run_checks(&pool, &fake).await.unwrap(), 1, "still owed");
    assert_eq!(marks(&pool).await, (true, true, false, false));
}
