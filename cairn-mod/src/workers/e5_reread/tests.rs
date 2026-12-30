//! The E5 re-read against the intake's fakes: stale E5 after a fallback,
//! the two-step drain, not yet indexed, lasting disagreement, the pause from
//! label rows, and the PDS check under cairn's own takedown.

use chrono::{DateTime, TimeDelta, Utc};
use serde_json::Value;
use sqlx::PgPool;
use url::Url;

use super::*;
use crate::config::Mode;
use crate::intake::tests::{
    AUTHOR, FakeIntake, Index, PDS, cid_of, intake, pds_version, priv_uri, scoped, value,
};
use crate::model::snapshot::chain::{IndexLive, IndexVersion, PdsReason, apply_read};
use crate::model::subject::POST_PRIVATE;
use crate::telemetry::Redacted;
use crate::testing::{LabelFixture, OutboxFixture, TEST_PUBLIC_LABELER, TestSubject};

fn pv(n: u32) -> Value {
    value(POST_PRIVATE, n)
}

/// E5 serving `v`, current at prism since `at`.
fn e5_at(v: &Value, at: DateTime<Utc>) -> IndexAnswer {
    IndexAnswer::Versions {
        versions: vec![IndexVersion {
            cid: cid_of(v),
            indexed_at: at,
            value: Redacted(v.clone()),
        }],
        live: Some(IndexLive {
            cid: cid_of(v),
            at,
            tracking: None,
        }),
        degraded: false,
    }
}

fn not_found() -> IndexAnswer {
    IndexAnswer::NotFound { degraded: false }
}

/// A flagged fallback reading: E5 failed, the author's PDS answered.
async fn fallback(h: &FakeIntake, answer: RecordAnswer) {
    let uri = priv_uri();
    let (c, r) = split(&uri);
    let input = ChainInput::new(&uri, AUTHOR, c, r, &[]);
    let outcome = ReadOutcome {
        answers: vec![
            Answer::Index(IndexAnswer::Failed("down".into())),
            Answer::Pds(
                Read {
                    sent_at: Utc::now(),
                    host: Url::parse(PDS).unwrap(),
                    outcome: answer,
                },
                Some(PdsReason::Fallback),
            ),
        ],
        completed: true,
        degraded: false,
        pds_host: None,
        account: None,
        e5_sent_at: None,
    };
    let mut tx = OrderedTx::begin(&h.pool).await.unwrap();
    tx.lock_uri(&uri).await.unwrap();
    apply_read(tx.conn(), &input, &outcome, false, &*h.own)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

/// The URI's re-read state.
#[derive(Debug)]
struct St {
    current: Option<String>,
    deleted: bool,
    marker: bool,
    due: bool,
    since: Option<DateTime<Utc>>,
    stopped: bool,
    at_stop: Option<String>,
    last: Option<String>,
    attempts: i32,
    /// `e5_reread_next_at` less now, in seconds (`None`: `-infinity`).
    next_in: Option<f64>,
    /// `e5_reread_next_at` less `e5_reread_last_attempt_at`, in seconds.
    gap: Option<f64>,
}

async fn st(pool: &PgPool) -> St {
    type Row = (
        Option<String>,
        bool,
        bool,
        bool,
        Option<DateTime<Utc>>,
        bool,
        Option<String>,
        Option<String>,
        i32,
        Option<f64>,
        Option<f64>,
    );
    let r: Row = sqlx::query_as(
        "SELECT current_cid, deleted_at IS NOT NULL, live_from_fallback, e5_reread_due,
                reread_since, e5_reread_stopped_at IS NOT NULL, e5_state_at_stop,
                e5_last_state, e5_reread_attempts,
                CASE WHEN isfinite(e5_reread_next_at)
                     THEN extract(epoch FROM e5_reread_next_at - clock_timestamp())::float8 END,
                CASE WHEN isfinite(e5_reread_next_at) AND isfinite(e5_reread_last_attempt_at)
                     THEN extract(epoch FROM e5_reread_next_at - e5_reread_last_attempt_at)::float8
                END
         FROM subject_record_state WHERE uri = $1",
    )
    .bind(priv_uri())
    .fetch_one(pool)
    .await
    .unwrap();
    St {
        current: r.0,
        deleted: r.1,
        marker: r.2,
        due: r.3,
        since: r.4,
        stopped: r.5,
        at_stop: r.6,
        last: r.7,
        attempts: r.8,
        next_in: r.9,
        gap: r.10,
    }
}

async fn exec(pool: &PgPool, sql: &str) {
    sqlx::query(sql).execute(pool).await.unwrap();
}

async fn make_due(pool: &PgPool) {
    exec(
        pool,
        "UPDATE subject_record_state SET e5_reread_next_at = clock_timestamp() - interval '1 second'",
    )
    .await;
}

fn background(answer: IndexAnswer) -> Index {
    let i = Index::default();
    *i.answer.lock().unwrap() = Some(answer);
    i
}

fn pds_calls(h: &FakeIntake) -> usize {
    *h.pds.get_calls.lock().unwrap()
}

async fn provenance(pool: &PgPool, cid: &str) -> (String, bool) {
    sqlx::query_as(
        "SELECT provenance, e5_fallback FROM subject_snapshot WHERE uri = $1 AND cid = $2",
    )
    .bind(priv_uri())
    .bind(cid)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[test]
fn the_backoff_is_1_5_15_60_240_minutes_then_daily() {
    let m = TimeDelta::minutes;
    assert_eq!(
        (1..=7).map(backoff).collect::<Vec<_>>(),
        [m(1), m(5), m(15), m(60), m(240), m(1440), m(1440)]
    );
}

/// Stale E5 after a fallback: the PDS reported the deletion during the
/// outage; the recovered E5 serves an older version indexed after that
/// reading. The re-read reads the PDS again and the state stays deleted;
/// with the PDS read failing nothing changes; once E5 agrees, no PDS read
/// and both flags clear.
#[crate::testing::cairn_test]
async fn stale_e5_after_fallback(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    fallback(&h, RecordAnswer::NotFound).await;
    let s = st(&pool).await;
    assert!(s.deleted && s.marker && s.due && s.since.is_some());
    assert_eq!(s.next_in, None, "a fallback episode is due at once");

    let v1 = pv(1);
    let later = Utc::now() + TimeDelta::minutes(1);
    *h.pds.answer.lock().unwrap() = Some(RecordAnswer::NotFound);
    let bg = background(e5_at(&v1, later));
    let r = h.e5_reread_pass(&bg).await.unwrap();
    assert_eq!((r.attempted, r.booked), (1, 1));
    assert_eq!(*bg.calls.lock().unwrap(), 1);
    assert_eq!(pds_calls(&h), 1, "the disagreement is checked at the PDS");
    let s = st(&pool).await;
    assert!(s.deleted && s.current.is_none(), "still deleted: {s:?}");
    assert!(s.marker && s.due);
    assert_eq!(s.last.as_deref(), Some(cid_of(&v1).as_str()));
    assert_eq!(provenance(&pool, &cid_of(&v1)).await.0, "index");
    assert_eq!(s.attempts, 1);
    assert!((s.gap.unwrap() - 60.0).abs() < 1.0, "{s:?}");
    // Not due again before its backoff.
    assert_eq!(h.e5_reread_pass(&bg).await.unwrap().attempted, 0);

    // The PDS read failing: nothing changes, the re-read stays due.
    *h.pds.answer.lock().unwrap() = None;
    make_due(&pool).await;
    h.e5_reread_pass(&bg).await.unwrap();
    assert_eq!(pds_calls(&h), 2);
    let s = st(&pool).await;
    assert!(s.deleted && s.marker && s.due, "{s:?}");

    // E5 agrees (it no longer holds the record): no PDS read, both clear.
    *bg.answer.lock().unwrap() = Some(not_found());
    make_due(&pool).await;
    h.e5_reread_pass(&bg).await.unwrap();
    assert_eq!(pds_calls(&h), 2, "no second PDS read on agreement");
    let s = st(&pool).await;
    assert!(s.deleted && !s.marker && !s.due, "{s:?}");
}

/// A two-step drain: E5 serves v2, the re-read settles deleted from the PDS;
/// E5 then serves v3, later: a refresh leaves the state deleted and the flags
/// set (and brings the re-read forward); once E5 answers `RecordNotFound`,
/// the next E5 read (any path) clears the marker and the next re-read clears
/// `e5_reread_due`.
#[crate::testing::cairn_test]
async fn two_step_drain(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    fallback(&h, RecordAnswer::NotFound).await;
    *h.pds.answer.lock().unwrap() = Some(RecordAnswer::NotFound);
    let bg = background(e5_at(&pv(2), Utc::now() + TimeDelta::minutes(1)));
    h.e5_reread_pass(&bg).await.unwrap();
    let s = st(&pool).await;
    assert!(s.deleted && s.marker && s.due);

    // The re-read's next attempt is a day off; a refresh seeing v3 brings it
    // to within 5 minutes and changes nothing else.
    exec(
        &pool,
        "UPDATE subject_record_state SET e5_reread_next_at = clock_timestamp() + interval '1 day'",
    )
    .await;
    *h.index.answer.lock().unwrap() = Some(e5_at(&pv(3), Utc::now() + TimeDelta::minutes(2)));
    h.reread(&priv_uri(), AUTHOR).await.unwrap();
    let s = st(&pool).await;
    assert!(s.deleted && s.marker && s.due, "{s:?}");
    assert!(
        s.next_in.unwrap() <= 300.0 && s.next_in.unwrap() > 290.0,
        "{s:?}"
    );
    assert_eq!(s.attempts, 1, "the same episode");

    // E5 processes the deletion: a refresh's RecordNotFound agrees with the
    // deleted state and clears the marker; the re-read clears the flag.
    *h.index.answer.lock().unwrap() = Some(not_found());
    h.reread(&priv_uri(), AUTHOR).await.unwrap();
    let s = st(&pool).await;
    assert!(s.deleted && !s.marker && s.due, "{s:?}");
    *bg.answer.lock().unwrap() = Some(not_found());
    make_due(&pool).await;
    h.e5_reread_pass(&bg).await.unwrap();
    assert!(!st(&pool).await.due);
}

/// Created and deleted: v1 stored from the PDS as a
/// fallback version, then the PDS reports the deletion. A `RecordNotFound`
/// (re-read or any other path) agrees with the deletion but settles
/// nothing while v1 is held unindexed: the marker and the flag stay. When
/// E5 indexes the create with a later `indexed_at`, the live state stays
/// deleted and the re-read settles it from the PDS; once E5 has served v1
/// and then answers `RecordNotFound`, both clear.
#[crate::testing::cairn_test]
async fn created_and_deleted_keeps_the_marker(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    let v1 = pv(1);
    fallback(&h, pds_version(&priv_uri(), &v1)).await;
    fallback(&h, RecordAnswer::NotFound).await;
    let s = st(&pool).await;
    assert!(s.deleted && s.marker && s.due, "{s:?}");
    assert!(provenance(&pool, &cid_of(&v1)).await.1, "v1 is a fallback");
    *h.pds.answer.lock().unwrap() = Some(RecordAnswer::NotFound);

    // E5 answers RecordNotFound: agrees with the deletion, keeps both.
    let bg = background(not_found());
    h.e5_reread_pass(&bg).await.unwrap();
    assert_eq!(pds_calls(&h), 0);
    let s = st(&pool).await;
    assert!(
        s.deleted && s.marker && s.due,
        "the re-read keeps the flag: {s:?}"
    );
    // Another path's RecordNotFound keeps the marker too.
    *h.index.answer.lock().unwrap() = Some(not_found());
    h.reread(&priv_uri(), AUTHOR).await.unwrap();
    let s = st(&pool).await;
    assert!(s.deleted && s.marker && s.due, "{s:?}");

    // E5 indexes the create, later: another path stores it but the live
    // state stays deleted.
    let later = Utc::now() + TimeDelta::minutes(1);
    *h.index.answer.lock().unwrap() = Some(e5_at(&v1, later));
    h.reread(&priv_uri(), AUTHOR).await.unwrap();
    let s = st(&pool).await;
    assert!(
        s.deleted && s.current.is_none() && s.marker && s.due,
        "{s:?}"
    );
    // The re-read settles it from the PDS.
    *bg.answer.lock().unwrap() = Some(e5_at(&v1, later));
    make_due(&pool).await;
    let before = pds_calls(&h);
    h.e5_reread_pass(&bg).await.unwrap();
    let after = pds_calls(&h);
    assert_eq!(after, before + 1, "settled from the PDS");
    let s = st(&pool).await;
    assert!(
        s.deleted && s.current.is_none() && s.marker && s.due,
        "{s:?}"
    );
    assert_eq!(
        provenance(&pool, &cid_of(&v1)).await,
        ("author_pds".into(), false),
        "E5 has served v1"
    );

    // E5 processes the deletion: nothing unindexed is held, both clear.
    *bg.answer.lock().unwrap() = Some(not_found());
    make_due(&pool).await;
    h.e5_reread_pass(&bg).await.unwrap();
    assert_eq!(pds_calls(&h), after);
    let s = st(&pool).await;
    assert!(s.deleted && !s.marker && !s.due, "{s:?}");
}

/// Not yet indexed, with a fallback version: v2 stored from the PDS as a
/// fallback version; the re-read's `RecordNotFound` keeps the flag (no PDS
/// read); after the drain the next scheduled re-read gets v2, clears
/// `e5_fallback` on it and clears the flag.
#[crate::testing::cairn_test]
async fn not_yet_indexed_with_a_fallback_version(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    let v2 = pv(2);
    fallback(&h, pds_version(&priv_uri(), &v2)).await;
    assert_eq!(
        provenance(&pool, &cid_of(&v2)).await,
        ("author_pds".into(), true)
    );
    let bg = background(not_found());
    h.e5_reread_pass(&bg).await.unwrap();
    let s = st(&pool).await;
    assert!(s.due && s.marker, "{s:?}");
    assert_eq!(s.last.as_deref(), Some("not_held"));
    assert_eq!(pds_calls(&h), 0);

    *bg.answer.lock().unwrap() = Some(e5_at(&v2, Utc::now()));
    make_due(&pool).await;
    h.e5_reread_pass(&bg).await.unwrap();
    let s = st(&pool).await;
    assert!(!s.due && !s.marker, "{s:?}");
    assert_eq!(s.current.as_deref(), Some(cid_of(&v2).as_str()));
    assert_eq!(
        provenance(&pool, &cid_of(&v2)).await,
        ("author_pds".into(), false)
    );
    assert_eq!(pds_calls(&h), 0, "agreement needs no PDS read");
}

/// Not yet indexed, after the ordinary "E5 has no record" read: its PDS
/// version is flagged too, so a `RecordNotFound`
/// re-read keeps both the flag and the marker (no PDS read); when E5 later
/// indexes a stale state, a refresh leaves the live state as the PDS said
/// and brings the re-read forward.
#[crate::testing::cairn_test]
async fn not_yet_indexed_after_an_e5_no_record_read(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    let v1 = pv(1);
    *h.index.answer.lock().unwrap() = Some(not_found());
    *h.pds.answer.lock().unwrap() = Some(pds_version(&priv_uri(), &v1));
    h.reread(&priv_uri(), AUTHOR).await.unwrap();
    assert_eq!(
        provenance(&pool, &cid_of(&v1)).await,
        ("author_pds".into(), true)
    );
    let s = st(&pool).await;
    assert!(s.marker && !s.due, "no episode from this read: {s:?}");
    // An episode running for it (another path saw a disagreement).
    {
        let mut c = pool.acquire().await.unwrap();
        chain::start_reread_episode(&mut c, &priv_uri(), AUTHOR, Episode::HeldDisagreement)
            .await
            .unwrap();
    }
    make_due(&pool).await;
    let before = pds_calls(&h);
    let bg = background(not_found());
    h.e5_reread_pass(&bg).await.unwrap();
    assert_eq!(pds_calls(&h), before);
    let s = st(&pool).await;
    assert!(s.due && s.marker, "{s:?}");
    assert_eq!(s.current.as_deref(), Some(cid_of(&v1).as_str()));

    // E5 indexes it late, with a stale state: a refresh keeps the PDS state
    // and sets the flag again, due within 5 minutes.
    *h.index.answer.lock().unwrap() = Some(e5_at(&pv(0), Utc::now()));
    h.reread(&priv_uri(), AUTHOR).await.unwrap();
    let s = st(&pool).await;
    assert!(s.due && s.marker, "{s:?}");
    assert_eq!(s.current.as_deref(), Some(cid_of(&v1).as_str()));
    assert!(s.next_in.unwrap() <= 300.0, "{s:?}");
}

/// An "E5 has no record" read stores v1
/// from the PDS; the PDS then records the deletion; E5 answers
/// `RecordNotFound`; prism drains the create late. The post stays deleted:
/// v1 is flagged although no fallback stored it, so the `RecordNotFound`
/// keeps the marker, the late create is held, and the re-read settles it
/// from the PDS. Once E5 has served v1 and answers `RecordNotFound`, both
/// clear.
#[crate::testing::cairn_test]
async fn deleted_after_an_e5_no_record_read_stays_deleted(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    let v1 = pv(1);
    *h.index.answer.lock().unwrap() = Some(not_found());
    *h.pds.answer.lock().unwrap() = Some(pds_version(&priv_uri(), &v1));
    h.reread(&priv_uri(), AUTHOR).await.unwrap();
    assert_eq!(
        provenance(&pool, &cid_of(&v1)).await,
        ("author_pds".into(), true),
        "flagged: E5 has not served v1"
    );

    // The PDS records the deletion (still the "no record" path).
    *h.pds.answer.lock().unwrap() = Some(RecordAnswer::NotFound);
    h.reread(&priv_uri(), AUTHOR).await.unwrap();
    let s = st(&pool).await;
    assert!(s.deleted && s.marker && !s.due, "{s:?}");

    // E5 answers RecordNotFound again: it agrees with the deletion, but v1
    // is held unindexed, so the marker stays.
    h.reread(&priv_uri(), AUTHOR).await.unwrap();
    let s = st(&pool).await;
    assert!(s.deleted && s.marker, "the marker is kept: {s:?}");

    // prism drains the create late: held, the post stays deleted, and a
    // re-read is due.
    let later = Utc::now() + TimeDelta::minutes(1);
    *h.index.answer.lock().unwrap() = Some(e5_at(&v1, later));
    h.reread(&priv_uri(), AUTHOR).await.unwrap();
    let s = st(&pool).await;
    assert!(
        s.deleted && s.current.is_none() && s.marker && s.due,
        "stays deleted: {s:?}"
    );
    assert_eq!(
        provenance(&pool, &cid_of(&v1)).await,
        ("author_pds".into(), false),
        "E5 has served v1"
    );

    // The re-read settles it from the PDS: still deleted.
    let bg = background(e5_at(&v1, later));
    make_due(&pool).await;
    let before = pds_calls(&h);
    h.e5_reread_pass(&bg).await.unwrap();
    assert_eq!(pds_calls(&h), before + 1, "settled from the PDS");
    let s = st(&pool).await;
    assert!(
        s.deleted && s.current.is_none() && s.marker && s.due,
        "{s:?}"
    );

    // E5 processes the deletion: nothing unindexed is held, both clear.
    *bg.answer.lock().unwrap() = Some(not_found());
    make_due(&pool).await;
    h.e5_reread_pass(&bg).await.unwrap();
    let s = st(&pool).await;
    assert!(s.deleted && !s.marker && !s.due, "{s:?}");

    // A later PDS read of v1 does not flag it again.
    let mut c = pool.acquire().await.unwrap();
    let uri = priv_uri();
    store_version(
        &mut c,
        NewVersion {
            uri: &uri,
            did: AUTHOR,
            given_cid: None,
            value: &v1,
            source: SourceKind::Pds,
            provenance: Provenance::AuthorPds,
            e5_fallback: false,
            source_relay: None,
            indexed_at: None,
            intake: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        provenance(&pool, &cid_of(&v1)).await,
        ("author_pds".into(), false)
    );
}

/// A lasting disagreement: E5 never processes the deletion. The PDS checks
/// follow the backoff, then daily; at 30 days from `reread_since` the
/// re-read stops with the "still disagrees" state; a disagreeing refresh
/// does not restart it, a manual re-read does. With E5 failing on the
/// attempt at which the limit falls, `e5_state_at_stop` is the last parsed
/// state; a refresh repeating it does not restart, one with a new CID does.
#[crate::testing::cairn_test]
async fn lasting_disagreement(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    fallback(&h, RecordAnswer::NotFound).await;
    *h.pds.answer.lock().unwrap() = Some(RecordAnswer::NotFound);
    let v1 = pv(1);
    let bg = background(e5_at(&v1, Utc::now() + TimeDelta::minutes(1)));
    for n in 1..=7 {
        make_due(&pool).await;
        assert_eq!(h.e5_reread_pass(&bg).await.unwrap().booked, 1);
        let s = st(&pool).await;
        assert_eq!(s.attempts, n);
        let want = backoff(n).num_seconds() as f64;
        assert!((s.gap.unwrap() - want).abs() < 1.0, "attempt {n}: {s:?}");
        assert!(s.due && s.marker && s.deleted);
    }
    assert_eq!(pds_calls(&h), 7, "every attempt checks the PDS");

    // The limit.
    exec(
        &pool,
        "UPDATE subject_record_state SET reread_since = clock_timestamp() - interval '31 days'",
    )
    .await;
    make_due(&pool).await;
    h.e5_reread_pass(&bg).await.unwrap();
    let s = st(&pool).await;
    assert!(!s.due && s.stopped && s.marker && s.deleted, "{s:?}");
    assert_eq!(
        s.at_stop.as_deref(),
        Some(cid_of(&v1).as_str()),
        "still disagrees"
    );
    assert_eq!(h.e5_reread_rows(None).await.unwrap(), vec![]);

    // A disagreeing refresh on the same state does not restart it.
    *h.index.answer.lock().unwrap() = Some(e5_at(&v1, Utc::now() + TimeDelta::minutes(2)));
    h.reread(&priv_uri(), AUTHOR).await.unwrap();
    let s = st(&pool).await;
    assert!(!s.due && s.stopped, "{s:?}");

    // A manual re-read does: a new episode.
    let before = s.since.unwrap();
    h.manual_reread(&priv_uri(), AUTHOR).await.unwrap();
    let s = st(&pool).await;
    assert!(s.due && !s.stopped && s.at_stop.is_none(), "{s:?}");
    assert_eq!(s.attempts, 0);
    assert!(s.since.unwrap() > before);

    // The limit falls on an attempt whose E5 read fails.
    exec(
        &pool,
        "UPDATE subject_record_state SET reread_since = clock_timestamp() - interval '31 days'",
    )
    .await;
    make_due(&pool).await;
    *bg.answer.lock().unwrap() = Some(IndexAnswer::Failed("timeout".into()));
    h.e5_reread_pass(&bg).await.unwrap();
    let s = st(&pool).await;
    assert!(!s.due && s.stopped, "{s:?}");
    assert_eq!(
        s.at_stop.as_deref(),
        Some(cid_of(&v1).as_str()),
        "the last parsed state, not null"
    );
    // A refresh repeating that state does not restart; a new CID does.
    h.reread(&priv_uri(), AUTHOR).await.unwrap();
    assert!(!st(&pool).await.due);
    *h.index.answer.lock().unwrap() = Some(e5_at(&pv(9), Utc::now() + TimeDelta::minutes(3)));
    h.reread(&priv_uri(), AUTHOR).await.unwrap();
    let s = st(&pool).await;
    assert!(s.due && !s.stopped && s.at_stop.is_none(), "{s:?}");
}

/// An account taken down for 41 days, then reversed: no re-read while
/// the label is active; the first comes once the negation is 5 minutes old,
/// whatever the backoff; the limit has not fallen (the takedown is paused
/// time). A grace that expired with prism never restoring: the pause ends at
/// the negation plus 25 h, and the limit falls 30 days of unpaused time
/// after `reread_since`.
#[crate::testing::cairn_test]
async fn the_pause_comes_from_label_rows(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    fallback(&h, pds_version(&priv_uri(), &pv(1))).await;
    exec(
        &pool,
        "UPDATE subject_record_state SET reread_since = clock_timestamp() - interval '45 days',
             e5_reread_last_attempt_at = clock_timestamp() - interval '50 days'",
    )
    .await;
    let now = Utc::now();
    let d = TimeDelta::days;
    LabelFixture::new(TEST_PUBLIC_LABELER, AUTHOR, TAKEDOWN, now - d(41))
        .insert(&pool)
        .await;
    let bg = background(not_found());
    make_due(&pool).await;
    assert_eq!(h.e5_reread_pass(&bg).await.unwrap().attempted, 0);
    assert_eq!(
        *bg.calls.lock().unwrap(),
        0,
        "not attempted under the label"
    );

    exec(
        &pool,
        "UPDATE subject_record_state SET e5_reread_next_at = clock_timestamp() + interval '1 day'",
    )
    .await;
    let p = &pool;
    let neg = move |at| {
        LabelFixture::new(TEST_PUBLIC_LABELER, AUTHOR, TAKEDOWN, at)
            .negation()
            .insert(p)
    };
    neg(Utc::now() - TimeDelta::minutes(4)).await;
    assert!(
        h.e5_reread_rows(None).await.unwrap().is_empty(),
        "under 5 minutes old"
    );
    exec(&pool, "DELETE FROM label WHERE neg").await;
    neg(Utc::now() - TimeDelta::minutes(6)).await;
    assert_eq!(h.e5_reread_rows(None).await.unwrap().len(), 1);
    assert_eq!(h.e5_reread_pass(&bg).await.unwrap().attempted, 1);
    let s = st(&pool).await;
    assert!(s.due && !s.stopped, "41 paused days: {s:?}");
    assert_eq!(
        s.last, None,
        "a RecordNotFound in the grace writes no last state"
    );

    // An expired grace: 10 days of takedown plus 25 h are paused.
    exec(&pool, "DELETE FROM label").await;
    LabelFixture::new(TEST_PUBLIC_LABELER, AUTHOR, TAKEDOWN, now - d(20))
        .insert(&pool)
        .await;
    neg(now - d(10)).await;
    exec(
        &pool,
        "UPDATE subject_record_state
         SET reread_since = clock_timestamp() - interval '40 days 30 minutes'",
    )
    .await;
    make_due(&pool).await;
    h.e5_reread_pass(&bg).await.unwrap();
    let s = st(&pool).await;
    assert!(s.due && !s.stopped, "the limit is 24.5 h away: {s:?}");
    assert_eq!(s.last.as_deref(), Some("not_held"));
    exec(
        &pool,
        "UPDATE subject_record_state
         SET reread_since = clock_timestamp() - interval '41 days 2 hours'",
    )
    .await;
    make_due(&pool).await;
    h.e5_reread_pass(&bg).await.unwrap();
    let s = st(&pool).await;
    assert!(!s.due && s.stopped, "{s:?}");
    assert_eq!(
        s.at_stop.as_deref(),
        Some("not_held"),
        "the index does not hold it"
    );
}

/// While E5 is down (the instance clock set) no re-read is attempted.
#[crate::testing::cairn_test]
async fn no_reread_while_e5_is_down(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    fallback(&h, RecordAnswer::NotFound).await;
    h.e5_clock.record(&pool, false).await.unwrap();
    let bg = background(not_found());
    assert_eq!(h.e5_reread_pass(&bg).await.unwrap().attempted, 0);
    assert_eq!(*bg.calls.lock().unwrap(), 0);
    assert!(st(&pool).await.due);
}

/// The own-takedown rule in the re-read: the PDS check is a failed read under
/// cairn's own takedown (a record row for that PDS): the PDS cannot speak
/// for the record, so the re-read takes E5's live state and clears the
/// marker, with no "still disagrees" stop.
#[crate::testing::cairn_test]
async fn a_pds_check_under_cairns_own_takedown_takes_e5s_state(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    fallback(&h, RecordAnswer::NotFound).await;
    let v1 = pv(1);
    OutboxFixture::record(&TestSubject::kryphocron_post(AUTHOR, "3kp"), &cid_of(&v1))
        .insert(&pool)
        .await;
    *h.pds.answer.lock().unwrap() = Some(RecordAnswer::NotFound);
    let at = Utc::now() - TimeDelta::minutes(1);
    let bg = background(e5_at(&v1, at));
    h.e5_reread_pass(&bg).await.unwrap();
    assert_eq!(pds_calls(&h), 1);
    let s = st(&pool).await;
    assert_eq!(s.current.as_deref(), Some(cid_of(&v1).as_str()));
    assert!(!s.deleted && !s.marker && !s.due && !s.stopped, "{s:?}");
}

/// `e5_served_since_deletion` and `source`.
async fn served(pool: &PgPool) -> (bool, Option<String>) {
    sqlx::query_as(
        "SELECT e5_served_since_deletion, source FROM subject_record_state WHERE uri = $1",
    )
    .bind(priv_uri())
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn db_now(pool: &PgPool) -> DateTime<Utc> {
    sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(pool)
        .await
        .unwrap()
}

fn pds_answer(answer: RecordAnswer, reason: PdsReason) -> Answer {
    Answer::Pds(
        Read {
            sent_at: Utc::now(),
            host: Url::parse(PDS).unwrap(),
            outcome: answer,
        },
        Some(reason),
    )
}

/// Apply one read's `answers` for the kryphocron post, as any path does, with
/// the E5 send time `e5_sent_at`.
async fn apply_answers(h: &FakeIntake, answers: Vec<Answer>, e5_sent_at: Option<DateTime<Utc>>) {
    let uri = priv_uri();
    let (c, r) = split(&uri);
    let input = ChainInput::new(&uri, AUTHOR, c, r, &[]);
    let outcome = ReadOutcome {
        answers,
        completed: true,
        degraded: false,
        pds_host: None,
        account: None,
        e5_sent_at,
    };
    let mut tx = OrderedTx::begin(&h.pool).await.unwrap();
    tx.lock_uri(&uri).await.unwrap();
    apply_read(tx.conn(), &input, &outcome, false, &*h.own)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

/// Never captured, then a stale create: E5 and the PDS both answer
/// `RecordNotFound`, so no version is stored and no flag can hold the
/// deletion. A later `RecordNotFound` keeps the marker (no PDS call); prism's
/// late create is held; the re-read settles it from the PDS; only once E5 has
/// served the URI does its `RecordNotFound` clear the marker. The live state
/// is never current.
#[crate::testing::cairn_test]
async fn never_captured_then_a_stale_create(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    let v1 = pv(1);
    *h.index.answer.lock().unwrap() = Some(not_found());
    *h.pds.answer.lock().unwrap() = Some(RecordAnswer::NotFound);
    h.reread(&priv_uri(), AUTHOR).await.unwrap();
    assert_eq!(pds_calls(&h), 1);
    let s = st(&pool).await;
    assert!(
        s.deleted && s.current.is_none() && s.marker && !s.due,
        "{s:?}"
    );
    assert_eq!(served(&pool).await, (false, Some("pds".into())));
    let versions: i64 = sqlx::query_scalar("SELECT count(*) FROM subject_snapshot WHERE uri = $1")
        .bind(priv_uri())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(versions, 0, "never captured");

    // E5 still has no record: the marker stays, no PDS call.
    h.reread(&priv_uri(), AUTHOR).await.unwrap();
    assert_eq!(pds_calls(&h), 1, "a PDS-reported deletion stands");
    let s = st(&pool).await;
    assert!(s.deleted && s.marker && !s.due, "the marker is kept: {s:?}");
    assert!(!served(&pool).await.0);

    // prism drains the create late: stored, held, the post stays deleted,
    // the URI counts as served, and a re-read is due.
    let later = Utc::now() + TimeDelta::minutes(1);
    *h.index.answer.lock().unwrap() = Some(e5_at(&v1, later));
    h.reread(&priv_uri(), AUTHOR).await.unwrap();
    let s = st(&pool).await;
    assert!(
        s.deleted && s.current.is_none() && s.marker && s.due,
        "{s:?}"
    );
    assert_eq!(
        provenance(&pool, &cid_of(&v1)).await,
        ("index".into(), false)
    );
    assert!(
        served(&pool).await.0,
        "E5 served the URI after the deletion"
    );

    // The re-read reads the PDS once; its reading beside a serving answer
    // keeps the column set.
    let bg = background(e5_at(&v1, later));
    make_due(&pool).await;
    h.e5_reread_pass(&bg).await.unwrap();
    assert_eq!(pds_calls(&h), 2, "one getRecord");
    let s = st(&pool).await;
    assert!(
        s.deleted && s.current.is_none() && s.marker && s.due,
        "{s:?}"
    );
    assert_eq!(served(&pool).await, (true, Some("pds".into())));

    // prism processes the deletion: the next E5 read clears the marker, the
    // re-read clears `e5_reread_due`.
    *h.index.answer.lock().unwrap() = Some(not_found());
    h.reread(&priv_uri(), AUTHOR).await.unwrap();
    let s = st(&pool).await;
    assert!(s.deleted && !s.marker && s.due, "{s:?}");
    *bg.answer.lock().unwrap() = Some(not_found());
    make_due(&pool).await;
    h.e5_reread_pass(&bg).await.unwrap();
    assert_eq!(pds_calls(&h), 2);
    let s = st(&pool).await;
    assert!(
        s.deleted && s.current.is_none() && !s.marker && !s.due,
        "{s:?}"
    );
    assert_eq!(served(&pool).await.1.as_deref(), Some("pds"));

    // Re-created at the same URI: the author re-creates
    // the post (v2) and deletes it before prism drains v2's create. The relay
    // stores v2; the follow-up's PDS-only reading records the deletion again
    // and resets the column, so prism's `RecordNotFound` keeps the marker
    // and its late create of v2 leaves the post deleted.
    let v2 = pv(2);
    {
        let uri = priv_uri();
        let mut c = pool.acquire().await.unwrap();
        store_version(
            &mut c,
            NewVersion {
                uri: &uri,
                did: AUTHOR,
                given_cid: None,
                value: &v2,
                source: SourceKind::Relay,
                provenance: Provenance::SourceAsserted,
                e5_fallback: false,
                source_relay: Some("wss://relay.test"),
                indexed_at: None,
                intake: false,
            },
        )
        .await
        .unwrap();
    }
    assert_eq!(
        provenance(&pool, &cid_of(&v2)).await,
        ("source_asserted".into(), false)
    );
    apply_answers(
        &h,
        vec![pds_answer(RecordAnswer::NotFound, PdsReason::NoRecord)],
        None,
    )
    .await;
    let s = st(&pool).await;
    assert!(s.deleted && s.marker, "{s:?}");
    assert!(!served(&pool).await.0, "a PDS-only reading resets it");

    *h.index.answer.lock().unwrap() = Some(not_found());
    h.reread(&priv_uri(), AUTHOR).await.unwrap();
    let s = st(&pool).await;
    assert!(s.deleted && s.marker, "the marker is kept: {s:?}");

    let later = Utc::now() + TimeDelta::minutes(2);
    *h.index.answer.lock().unwrap() = Some(e5_at(&v2, later));
    h.reread(&priv_uri(), AUTHOR).await.unwrap();
    let s = st(&pool).await;
    assert!(
        s.deleted && s.current.is_none() && s.marker && s.due,
        "v2's drained create leaves the post deleted: {s:?}"
    );
}

/// The send-time rule (two-sided): an E5 answer whose request was sent before
/// another path's PDS reading of the deletion committed does not count for
/// that reading; the same answer sent after its `state_at` does. Both times
/// are the database clock.
#[crate::testing::cairn_test]
async fn the_send_time_rule(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    let v1 = pv(1);
    let later = Utc::now() + TimeDelta::minutes(1);
    fallback(&h, RecordAnswer::NotFound).await;
    let held = db_now(&pool).await;
    // Another path's PDS reading of the deletion commits while the request
    // is held.
    fallback(&h, RecordAnswer::NotFound).await;
    let state_at: DateTime<Utc> =
        sqlx::query_scalar("SELECT state_at FROM subject_record_state WHERE uri = $1")
            .bind(priv_uri())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(held < state_at);

    apply_answers(&h, vec![Answer::Index(e5_at(&v1, later))], Some(held)).await;
    let s = st(&pool).await;
    assert!(s.deleted && s.marker, "{s:?}");
    assert!(!served(&pool).await.0, "sent before the reading: no");
    // The answer counts for nothing, so `RecordNotFound` keeps the marker.
    apply_answers(
        &h,
        vec![Answer::Index(not_found())],
        Some(db_now(&pool).await),
    )
    .await;
    assert!(st(&pool).await.marker);

    // The same answer, sent after the reading's `state_at`, counts.
    let after = db_now(&pool).await;
    assert!(after > state_at);
    apply_answers(&h, vec![Answer::Index(e5_at(&v1, later))], Some(after)).await;
    assert!(served(&pool).await.0, "sent after the reading: yes");
    let s = st(&pool).await;
    assert!(s.deleted && s.current.is_none() && s.marker, "{s:?}");
    // No send time at all never counts.
    fallback(&h, RecordAnswer::NotFound).await;
    assert!(!served(&pool).await.0);
    apply_answers(&h, vec![Answer::Index(e5_at(&v1, later))], None).await;
    assert!(
        !served(&pool).await.0,
        "an unknown send time does not count"
    );
}

/// An applied PDS reading of a deletion takes its own read's E5 answer,
/// whatever the send time: beside a serving answer (a version, or
/// `versions: []` with `live`) it sets the column, beside a "no record"
/// answer it clears it; a reading older than the stored `state_at` leaves it.
#[crate::testing::cairn_test]
async fn a_deletion_reading_takes_its_own_reads_e5_answer(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    let v1 = pv(1);
    let at = Utc::now() - TimeDelta::minutes(1);
    // A capture read: E5 serves a version, the PDS has the deletion.
    apply_answers(
        &h,
        vec![
            Answer::Index(e5_at(&v1, at)),
            pds_answer(RecordAnswer::NotFound, PdsReason::Capture),
        ],
        None,
    )
    .await;
    let s = st(&pool).await;
    assert!(s.deleted && s.marker, "{s:?}");
    assert!(served(&pool).await.0, "its own E5 answer served the URI");

    // A "no record" read: the reading repeats the deletion and resets it.
    apply_answers(
        &h,
        vec![
            Answer::Index(not_found()),
            pds_answer(RecordAnswer::NotFound, PdsReason::NoRecord),
        ],
        None,
    )
    .await;
    assert!(!served(&pool).await.0);

    // `versions: []` with `live` counts as serving.
    let live_only = IndexAnswer::Versions {
        versions: Vec::new(),
        live: Some(IndexLive {
            cid: cid_of(&v1),
            at,
            tracking: None,
        }),
        degraded: false,
    };
    apply_answers(
        &h,
        vec![
            Answer::Index(live_only),
            pds_answer(RecordAnswer::NotFound, PdsReason::Capture),
        ],
        None,
    )
    .await;
    assert!(served(&pool).await.0, "a `live` field serves the URI");

    // A version the CID check drops stored nothing, so it does not serve.
    let bad = IndexAnswer::Versions {
        versions: vec![IndexVersion {
            cid: cid_of(&pv(9)),
            indexed_at: at,
            value: Redacted(v1.clone()),
        }],
        live: None,
        degraded: false,
    };
    apply_answers(
        &h,
        vec![
            Answer::Index(bad),
            pds_answer(RecordAnswer::NotFound, PdsReason::Capture),
        ],
        None,
    )
    .await;
    assert!(!served(&pool).await.0, "a dropped version is not served");

    // A reading older than the stored `state_at` is not applied and leaves
    // the column, even beside a serving answer.
    exec(
        &pool,
        "UPDATE subject_record_state SET state_at = clock_timestamp() + interval '1 hour'",
    )
    .await;
    apply_answers(
        &h,
        vec![
            Answer::Index(e5_at(&v1, at)),
            pds_answer(RecordAnswer::NotFound, PdsReason::Capture),
        ],
        None,
    )
    .await;
    assert!(!served(&pool).await.0, "not applied: left as it was");
}

/// The control: a deleted row whose marker was set before the column's
/// migration starts false, so a `RecordNotFound` keeps the marker until E5
/// serves the URI.
#[crate::testing::cairn_test]
async fn a_row_from_before_the_migration_keeps_its_marker(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    sqlx::query(
        "INSERT INTO subject_record_state
             (uri, did, deleted_at, state_at, checked_at, source, live_from_fallback)
         VALUES ($1, $2, clock_timestamp(), clock_timestamp(), clock_timestamp(), 'pds', true)",
    )
    .bind(priv_uri())
    .bind(AUTHOR)
    .execute(&pool)
    .await
    .unwrap();
    assert!(!served(&pool).await.0, "the column's default");
    *h.index.answer.lock().unwrap() = Some(not_found());
    h.reread(&priv_uri(), AUTHOR).await.unwrap();
    assert!(st(&pool).await.marker, "kept");
    let bg = background(not_found());
    {
        let mut c = pool.acquire().await.unwrap();
        chain::start_reread_episode(&mut c, &priv_uri(), AUTHOR, Episode::Manual)
            .await
            .unwrap();
    }
    h.e5_reread_pass(&bg).await.unwrap();
    let s = st(&pool).await;
    assert!(
        s.deleted && s.marker && !s.due,
        "the re-read keeps it: {s:?}"
    );

    // E5 serves the URI (held), then processes the deletion.
    let v1 = pv(1);
    *h.index.answer.lock().unwrap() = Some(e5_at(&v1, Utc::now() + TimeDelta::minutes(1)));
    h.reread(&priv_uri(), AUTHOR).await.unwrap();
    let s = st(&pool).await;
    assert!(s.deleted && s.current.is_none() && s.marker, "{s:?}");
    *h.index.answer.lock().unwrap() = Some(not_found());
    h.reread(&priv_uri(), AUTHOR).await.unwrap();
    let s = st(&pool).await;
    assert!(s.deleted && !s.marker, "{s:?}");
}

/// The re-read of a public record prism
/// does not index is skipped, not failed: no E5 call, the episode stops as
/// `not_held`. In `kryphocron_only` that is every public record; in
/// `community` a non-member's; a member's is attempted.
#[crate::testing::cairn_test]
async fn a_public_record_prism_does_not_hold_is_skipped(pool: PgPool) {
    let uri = format!("at://{AUTHOR}/app.bsky.feed.post/3kpub");
    let due = |pool: PgPool, uri: String| async move {
        sqlx::query(
            "INSERT INTO subject_record_state (uri, did, e5_reread_due, e5_reread_next_at)
             VALUES ($1, $2, true, clock_timestamp() - interval '1 second')
             ON CONFLICT (uri) DO UPDATE SET e5_reread_due = true,
                 e5_reread_stopped_at = NULL, e5_state_at_stop = NULL,
                 e5_reread_next_at = EXCLUDED.e5_reread_next_at",
        )
        .bind(&uri)
        .bind(AUTHOR)
        .execute(&pool)
        .await
        .unwrap();
    };
    let state = |pool: PgPool, uri: String| async move {
        sqlx::query_as::<_, (bool, bool, Option<String>)>(
            "SELECT e5_reread_due, e5_reread_stopped_at IS NOT NULL, e5_state_at_stop
             FROM subject_record_state WHERE uri = $1",
        )
        .bind(&uri)
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    // kryphocron_only: no public record is at prism.
    due(pool.clone(), uri.clone()).await;
    let h = intake(&pool, scoped(Mode::KryphocronOnly));
    let bg = background(not_found());
    let r = h.e5_reread_pass(&bg).await.unwrap();
    assert_eq!(r.attempted, 0);
    assert_eq!(*bg.calls.lock().unwrap(), 0, "no E5 call");
    assert_eq!(
        state(pool.clone(), uri.clone()).await,
        (false, true, Some("not_held".to_owned()))
    );
    // community, a non-member: skipped the same way.
    due(pool.clone(), uri.clone()).await;
    let h = intake(&pool, scoped(Mode::Community));
    *h.membership.member.lock().unwrap() = false;
    let r = h.e5_reread_pass(&bg).await.unwrap();
    assert_eq!(r.attempted, 0);
    assert_eq!(*bg.calls.lock().unwrap(), 0);
    assert!(!state(pool.clone(), uri.clone()).await.0);
    // community, a member: attempted.
    due(pool.clone(), uri.clone()).await;
    *h.membership.member.lock().unwrap() = true;
    let r = h.e5_reread_pass(&bg).await.unwrap();
    assert_eq!(r.attempted, 1);
    assert_eq!(*bg.calls.lock().unwrap(), 1);
}
