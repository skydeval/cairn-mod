//! Takedown re-reads against the intake's fakes (edited before the
//! takedown, edits after the takedown, own takedown is not a deletion,
//! reversal not yet applied). The relay paths are in
//! `crate::relay::tests_vi`.

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use sqlx::PgPool;

use super::*;
use crate::clients::pds::RecordAnswer;
use crate::config::Mode;
use crate::intake::tests::{
    AUTHOR, FakeIntake, cid_of, intake, pds_version, priv_uri, pub_uri, report, scoped, value,
};
use crate::model::label_values::TAKEDOWN;
use crate::model::snapshot::takedown_reread::{self as tr, Note};
use crate::model::subject::POST_PRIVATE;
use crate::testing::{
    LabelFixture, OutboxFixture, TEST_KRYPHOCRON_LABELER, TEST_PUBLIC_LABELER, TestSubject,
};

const COLL: &str = "app.bsky.feed.post";

fn with_sources(pool: &PgPool, mode: Mode, sources: Vec<PublicSource>) -> FakeIntake {
    let mut h = intake(pool, scoped(mode));
    Arc::get_mut(&mut h.config)
        .expect("a fresh config")
        .snapshot
        .public_sources = sources;
    h
}

fn cache() -> PublicSource {
    PublicSource::parse("record_cache:https://cache.example").unwrap()
}

async fn flag(pool: &PgPool, uri: &str, version: bool) {
    let mut c = pool.acquire().await.unwrap();
    tr::flag(&mut c, uri, AUTHOR, version).await.unwrap();
}

/// The URI's flag and live state.
#[derive(Debug)]
struct St {
    /// `None`: not flagged.
    next_at: Option<DateTime<Utc>>,
    attempts: i32,
    failing: Option<DateTime<Utc>>,
    deleted: bool,
    capture: Option<String>,
    e5_due: bool,
}

async fn st(pool: &PgPool, uri: &str) -> St {
    type Row = (
        Option<DateTime<Utc>>,
        i32,
        Option<DateTime<Utc>>,
        bool,
        Option<String>,
        bool,
    );
    let r: Row = sqlx::query_as(
        "SELECT CASE WHEN isfinite(takedown_reread_next_at) THEN takedown_reread_next_at END,
                takedown_reread_attempts, takedown_reread_failing, deleted_at IS NOT NULL,
                takedown_capture, e5_reread_due
         FROM subject_record_state WHERE uri = $1",
    )
    .bind(uri)
    .fetch_one(pool)
    .await
    .unwrap();
    St {
        next_at: r.0,
        attempts: r.1,
        failing: r.2,
        deleted: r.3,
        capture: r.4,
        e5_due: r.5,
    }
}

/// Make the URI due; returns the `takedown_reread_next_at` set.
async fn make_due(pool: &PgPool, uri: &str) -> DateTime<Utc> {
    sqlx::query_scalar(
        "UPDATE subject_record_state
         SET takedown_reread_next_at = clock_timestamp() - interval '1 second'
         WHERE uri = $1 RETURNING takedown_reread_next_at",
    )
    .bind(uri)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn note(h: &FakeIntake, uri: &str, relay: bool) -> Option<Note> {
    let mut c = h.pool.acquire().await.unwrap();
    tr::note(
        &mut c,
        uri,
        AUTHOR,
        split(uri).0,
        &h.config.snapshot.public_sources,
        relay,
    )
    .await
    .unwrap()
}

fn calls(h: &FakeIntake) -> (usize, usize) {
    (
        *h.index.calls.lock().unwrap(),
        *h.pds.get_calls.lock().unwrap(),
    )
}

async fn exec(pool: &PgPool, sql: &str) {
    sqlx::query(sql).execute(pool).await.unwrap();
}

/// Edited before the takedown, with every source failing at the takedown, and
/// own takedown not a deletion for a kryphocron post: a record row of cairn's at
/// the author's PDS, the takedown's own read failed. The URI is flagged, the
/// could-not-re-read note names the time (and, with no relay, that the
/// re-reads may never succeed: the PDS is the only source of a taken-down
/// kryphocron post and holds cairn's takedown). Each re-read is due on the
/// 1/5/15/... slots; the PDS's `RecordNotFound` is a failed read under
/// cairn's own takedown: the mark keeps its first time, no `deleted_at`, no
/// E5 re-read, and prism is never read.
#[crate::testing::cairn_test]
async fn a_failed_capture_flags_the_uri_and_the_pds_under_cairns_takedown_never_clears_it(
    pool: PgPool,
) {
    let h = intake(&pool, scoped(Mode::Community));
    let uri = priv_uri();
    OutboxFixture::record(&TestSubject::kryphocron_post(AUTHOR, "3kp"), "bafyrecord")
        .insert(&pool)
        .await;
    flag(&pool, &uri, false).await;
    let s = st(&pool, &uri).await;
    let since = s.failing.expect("the takedown's own read set the mark");
    let first = (s.next_at.unwrap() - Utc::now()).num_seconds();
    assert!((50..=60).contains(&first), "a minute out: {first}");
    assert_eq!(s.attempts, 0);
    assert_eq!(h.takedown_reread_pass().await.unwrap().attempted, 0);
    assert_eq!(
        note(&h, &uri, false).await,
        Some(Note::CouldNotReread {
            since,
            may_never_succeed: true
        })
    );
    assert_eq!(
        note(&h, &uri, true).await,
        Some(Note::CouldNotReread {
            since,
            may_never_succeed: false
        }),
        "a reachable relay can still capture an edit"
    );

    *h.pds.answer.lock().unwrap() = Some(RecordAnswer::NotFound);
    for n in 1..=3 {
        let selected = make_due(&pool, &uri).await;
        let r = h.takedown_reread_pass().await.unwrap();
        assert_eq!((r.attempted, r.booked), (1, 1));
        let s = st(&pool, &uri).await;
        assert_eq!(s.attempts, n);
        assert_eq!(s.next_at, Some(selected + tr::step_after(n)), "slot {n}");
        assert_eq!(s.failing, Some(since), "the mark keeps its first time");
        assert!(!s.deleted && !s.e5_due, "{s:?}");
    }
    assert_eq!(calls(&h), (0, 3), "prism is never read; the PDS each time");
    assert!(matches!(
        note(&h, &uri, false).await,
        Some(Note::CouldNotReread { .. })
    ));
}

/// A label-only takedown (no outbox row) of a kryphocron post whose capture
/// failed: the author's PDS still serves it, so the note does not say "may
/// never succeed"; the re-read stores the version, clears the mark and
/// makes the capture `captured_late`, with no E5 re-read. Once the label is
/// negated nothing governs the re-reads: the flag ends without a read.
#[crate::testing::cairn_test]
async fn a_label_only_takedown_is_re_read_from_the_pds_until_its_label_ends(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    let uri = priv_uri();
    let t0 = Utc::now() - TimeDelta::minutes(10);
    LabelFixture::new(TEST_KRYPHOCRON_LABELER, &uri, TAKEDOWN, t0)
        .insert(&pool)
        .await;
    flag(&pool, &uri, false).await;
    exec(
        &pool,
        "UPDATE subject_record_state SET takedown_capture = 'failed'",
    )
    .await;
    assert!(matches!(
        note(&h, &uri, false).await,
        Some(Note::CouldNotReread {
            may_never_succeed: false,
            ..
        })
    ));

    let v = value(POST_PRIVATE, 2);
    *h.pds.answer.lock().unwrap() = Some(pds_version(&uri, &v));
    make_due(&pool, &uri).await;
    assert_eq!(h.takedown_reread_pass().await.unwrap().booked, 1);
    let s = st(&pool, &uri).await;
    assert_eq!(s.failing, None);
    assert_eq!(s.capture.as_deref(), Some("captured_late"));
    assert!(!s.e5_due, "an ordinary reading, not the E5 fallback");
    let (provenance, flagged): (String, bool) = sqlx::query_as(
        "SELECT provenance, e5_fallback FROM subject_snapshot WHERE uri = $1 AND cid = $2",
    )
    .bind(&uri)
    .bind(cid_of(&v))
    .fetch_one(&pool)
    .await
    .unwrap();
    // Flagged: E5 has not served it, though no
    // fallback episode runs.
    assert_eq!((provenance.as_str(), flagged), ("author_pds", true));
    assert_eq!(note(&h, &uri, false).await, None, "no note once re-read");

    LabelFixture::new(TEST_KRYPHOCRON_LABELER, &uri, TAKEDOWN, Utc::now())
        .negation()
        .insert(&pool)
        .await;
    make_due(&pool, &uri).await;
    let r = h.takedown_reread_pass().await.unwrap();
    assert_eq!(r.attempted, 0);
    assert_eq!(st(&pool, &uri).await.next_at, None, "the flag ended");
    assert_eq!(calls(&h).1, 1, "no read after the label ended");
}

/// Edits after the takedown, for a public post: with a record cache in `public_sources` after
/// `"prism"`, the re-read skips prism and stores the cache's edit; a
/// failing re-read sets the mark and the next one with a version clears it.
/// After the reversal the re-reads stop.
#[crate::testing::cairn_test]
async fn a_record_cache_serves_edits_after_the_takedown_until_the_reversal(pool: PgPool) {
    let h = with_sources(&pool, Mode::Full, vec![PublicSource::Prism, cache()]);
    let uri = pub_uri();
    OutboxFixture::record(&TestSubject::public_post(AUTHOR, "3kq"), "bafyrecord")
        .insert(&pool)
        .await;
    flag(&pool, &uri, true).await;
    assert_eq!(st(&pool, &uri).await.failing, None, "the own read had one");

    let d = value(COLL, 4);
    *h.pds.answer.lock().unwrap() = Some(pds_version(&uri, &d));
    make_due(&pool, &uri).await;
    h.takedown_reread_pass().await.unwrap();
    let source: String =
        sqlx::query_scalar("SELECT source FROM subject_snapshot WHERE uri = $1 AND cid = $2")
            .bind(&uri)
            .bind(cid_of(&d))
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(source, "record_cache");
    assert_eq!(st(&pool, &uri).await.failing, None);
    assert_eq!(calls(&h), (0, 1), "prism skipped");

    // The cache fails: the mark is set; it serves again: cleared.
    *h.pds.answer.lock().unwrap() = None;
    make_due(&pool, &uri).await;
    h.takedown_reread_pass().await.unwrap();
    assert!(st(&pool, &uri).await.failing.is_some());
    assert!(matches!(
        note(&h, &uri, false).await,
        Some(Note::CouldNotReread {
            may_never_succeed: false,
            ..
        })
    ));
    *h.pds.answer.lock().unwrap() = Some(pds_version(&uri, &value(COLL, 5)));
    make_due(&pool, &uri).await;
    h.takedown_reread_pass().await.unwrap();
    assert_eq!(st(&pool, &uri).await.failing, None);

    // The reversal clears the flag: no more re-reads.
    let mut c = pool.acquire().await.unwrap();
    assert!(tr::clear(&mut c, &uri).await.unwrap());
    assert!(!tr::clear(&mut c, &uri).await.unwrap());
    drop(c);
    exec(
        &pool,
        "UPDATE subject_record_state SET takedown_reread_failing = clock_timestamp()",
    )
    .await;
    assert_eq!(h.takedown_reread_rows().await.unwrap(), vec![]);
    let s = st(&pool, &uri).await;
    assert_eq!((s.next_at, s.attempts), (None, 0));
    assert_eq!(note(&h, &uri, false).await, None, "no note unflagged");
}

/// Own takedown is not a deletion: `public_sources = ["pds"]`, a takedown
/// whose own read failed, held at the author's PDS by a record row (or, the
/// repeat, an account row of the author): each re-read's `RecordNotFound` is
/// a failed read, so the mark and note stay, `deleted_at` stays null and the
/// report row stays `unavailable` (never `gone`). The note says the re-reads
/// may never succeed (no relay).
async fn own_takedown_is_not_a_deletion(pool: PgPool, account_row: bool) {
    let h = with_sources(&pool, Mode::Full, vec![PublicSource::Pds]);
    let uri = pub_uri();
    let filed = h
        .file_report(
            &report(&uri, Some(cid_of(&value(COLL, 1)))),
            tokio::time::Instant::now() + Duration::from_secs(10),
        )
        .await
        .unwrap();
    assert_eq!(
        filed.snapshot,
        Some(crate::intake::SnapshotStatus::Unavailable)
    );
    let row = if account_row {
        OutboxFixture::account(AUTHOR)
    } else {
        OutboxFixture::record(&TestSubject::public_post(AUTHOR, "3kq"), "bafyrecord")
    };
    row.insert(&pool).await;
    flag(&pool, &uri, false).await;
    let since = st(&pool, &uri).await.failing.unwrap();

    *h.pds.answer.lock().unwrap() = Some(RecordAnswer::NotFound);
    for _ in 0..3 {
        make_due(&pool, &uri).await;
        assert_eq!(h.takedown_reread_pass().await.unwrap().booked, 1);
        let s = st(&pool, &uri).await;
        assert_eq!(s.failing, Some(since));
        assert!(!s.deleted, "{s:?}");
    }
    let status: String = sqlx::query_scalar("SELECT status FROM report_snapshot")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(status, "unavailable");
    assert_eq!(
        note(&h, &uri, false).await,
        Some(Note::CouldNotReread {
            since,
            may_never_succeed: true
        })
    );
}

#[crate::testing::cairn_test]
async fn own_takedown_is_not_a_deletion_under_a_record_row(pool: PgPool) {
    own_takedown_is_not_a_deletion(pool, false).await;
}

#[crate::testing::cairn_test]
async fn own_takedown_is_not_a_deletion_under_an_account_row(pool: PgPool) {
    own_takedown_is_not_a_deletion(pool, true).await;
}

/// Reversal not yet applied: re-reads are governed by the row when one was written,
/// else by the label. A reversal not yet confirmed at the PDS
/// (`applied = false`, unpushed) ends them, though cairn's label still
/// stands; a URI an account takedown captured runs while the account row
/// is applied, or, with no account row, while the DID's label stands.
#[crate::testing::cairn_test]
async fn the_row_governs_where_one_was_written_else_the_label(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    let uri = priv_uri();
    let runs = |uri: String| {
        let pool = pool.clone();
        let own = h.own.clone();
        async move {
            let mut c = pool.acquire().await.unwrap();
            tr::continues(&mut c, &own, &uri, AUTHOR).await.unwrap()
        }
    };
    let t0 = Utc::now() - TimeDelta::minutes(10);
    assert!(!runs(uri.clone()).await, "nothing governs it");
    LabelFixture::new(TEST_KRYPHOCRON_LABELER, &uri, TAKEDOWN, t0)
        .insert(&pool)
        .await;
    assert!(runs(uri.clone()).await, "label-only: the label");
    let row = OutboxFixture::record(&TestSubject::kryphocron_post(AUTHOR, "3kp"), "bafyrecord")
        .insert(&pool)
        .await;
    assert!(runs(uri.clone()).await, "the row is applied");
    // The reversal is not yet pushed: the row is no longer applied.
    sqlx::query("UPDATE enforcement_outbox SET applied = false, generation = 2 WHERE id = $1")
        .bind(row)
        .execute(&pool)
        .await
        .unwrap();
    assert!(!runs(uri.clone()).await, "the row governs, not the label");
    flag(&pool, &uri, false).await;
    make_due(&pool, &uri).await;
    assert_eq!(h.takedown_reread_pass().await.unwrap().attempted, 0);
    assert_eq!(st(&pool, &uri).await.next_at, None, "ended, unread");
    assert_eq!(calls(&h), (0, 0));

    // A URI an account takedown captured.
    let other = format!("at://{AUTHOR}/{COLL}/3kz");
    LabelFixture::new(TEST_PUBLIC_LABELER, AUTHOR, TAKEDOWN, t0)
        .insert(&pool)
        .await;
    assert!(runs(other.clone()).await, "the DID's label");
    let acct = OutboxFixture::account(AUTHOR).insert(&pool).await;
    assert!(runs(other.clone()).await, "the account row");
    sqlx::query("UPDATE enforcement_outbox SET applied = false WHERE id = $1")
        .bind(acct)
        .execute(&pool)
        .await
        .unwrap();
    assert!(!runs(other).await, "the account row governs");
}

/// A second takedown over a flagged URI keeps its schedule; its own read's
/// version answer clears the mark. An account reversal clears the flags of
/// the DID's URIs, except one whose own record takedown still stands.
#[crate::testing::cairn_test]
async fn a_second_flag_keeps_the_schedule_and_an_account_reversal_clears(pool: PgPool) {
    let a = format!("at://{AUTHOR}/{COLL}/3ka");
    let b = format!("at://{AUTHOR}/{COLL}/3kb");
    flag(&pool, &a, false).await;
    exec(
        &pool,
        "UPDATE subject_record_state SET takedown_reread_attempts = 3",
    )
    .await;
    let before = st(&pool, &a).await;
    flag(&pool, &a, true).await;
    let after = st(&pool, &a).await;
    assert_eq!((after.next_at, after.attempts), (before.next_at, 3));
    assert_eq!(after.failing, None);

    flag(&pool, &b, false).await;
    exec(
        &pool,
        "INSERT INTO moderation_subject_status
             (did, record_path, review_state, takendown, created_at, updated_at)
         VALUES ('did:plc:authorzaaaaaaaaaaaaaaaaa', 'app.bsky.feed.post/3kb', 'none', true,
                 clock_timestamp(), clock_timestamp())",
    )
    .await;
    let mut c = pool.acquire().await.unwrap();
    assert_eq!(tr::clear_account(&mut c, AUTHOR).await.unwrap(), 1);
    drop(c);
    assert_eq!(st(&pool, &a).await.next_at, None);
    assert!(
        st(&pool, &b).await.next_at.is_some(),
        "its record takedown stands"
    );
}

/// While the stored live state is deleted (only a PDS reading outside the
/// rule sets it) the note says so instead.
#[crate::testing::cairn_test]
async fn a_deletion_per_the_pds_is_the_note(pool: PgPool) {
    let h = with_sources(&pool, Mode::Full, vec![PublicSource::Pds]);
    let uri = pub_uri();
    // A label-only takedown: the PDS holds no takedown of cairn's.
    LabelFixture::new(
        TEST_PUBLIC_LABELER,
        &uri,
        TAKEDOWN,
        Utc::now() - TimeDelta::minutes(10),
    )
    .insert(&pool)
    .await;
    flag(&pool, &uri, false).await;
    *h.pds.answer.lock().unwrap() = Some(RecordAnswer::NotFound);
    make_due(&pool, &uri).await;
    h.takedown_reread_pass().await.unwrap();
    let s = st(&pool, &uri).await;
    assert!(s.deleted && s.failing.is_some(), "{s:?}");
    assert!(matches!(
        note(&h, &uri, false).await,
        Some(Note::DeletedPerPds { .. })
    ));
}
