//! The capture before a takedown against fakes (a lagging index, an own
//! takedown at capture, the account capture's bounds).

use std::collections::HashMap;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use serde_json::Value;
use sqlx::PgPool;
use tokio::time::Instant;
use url::Url;

use super::*;
use crate::auth::key::SigningKey;
use crate::config::{Mode, NormalizedUrl, PublicSource};
use crate::intake::tests::{
    AUTHOR, Appview, E1, Index, PDS, Resolver, cid_of, e5_version, pds_version, priv_uri, pub_uri,
    scoped, value,
};
use crate::model::events::{Event, EventType, write_event};
use crate::model::labels::{Labelers, emit_for_event};
use crate::model::scope::ScopeHandle;
use crate::model::snapshot::chain::NO_TOKEN;
use crate::model::snapshot::e5::InstanceClock;
use crate::model::subject::{POST_PRIVATE, Subject};
use crate::relay::TrackedSet;
use crate::relay::tracked::Class;
use crate::testing::{LabelFixture, OutboxFixture, TEST_KRYPHOCRON_LABELER, TestSubject};

const CACHE: &str = "https://cache.example";

/// The author's PDS (and record caches) per host, with the in-flight
/// count of `getRecord`.
#[derive(Default)]
struct Pds {
    answers: Mutex<HashMap<String, RecordAnswer>>,
    delay: Mutex<Duration>,
    calls: Mutex<Vec<String>>,
    in_flight: AtomicUsize,
    max_in_flight: AtomicUsize,
    account_checks: AtomicUsize,
}

impl Pds {
    fn answer(&self, host: &str, a: RecordAnswer) {
        self.answers.lock().unwrap().insert(host.to_owned(), a);
    }
    fn calls(&self) -> usize {
        self.calls.lock().unwrap().len()
    }
}

impl RecordSource for Pds {
    async fn get_record(
        &self,
        host: &Url,
        r: &RecordRef<'_>,
        _cid: Option<&str>,
    ) -> Read<RecordAnswer> {
        let h = host.as_str().trim_end_matches('/').to_owned();
        self.calls.lock().unwrap().push(r.uri());
        let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_in_flight.fetch_max(now, Ordering::SeqCst);
        let d = *self.delay.lock().unwrap();
        if !d.is_zero() {
            tokio::time::sleep(d).await;
        }
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
        let outcome = self
            .answers
            .lock()
            .unwrap()
            .get(&h)
            .cloned()
            .unwrap_or(RecordAnswer::Failed(ReadFailure::Status(502)));
        Read {
            sent_at: Utc::now(),
            host: host.clone(),
            outcome,
        }
    }

    async fn account_state(&self, host: &Url, _did: &str) -> AccountRead {
        self.account_checks.fetch_add(1, Ordering::SeqCst);
        AccountRead {
            sent_at: Utc::now(),
            latest_commit_sent_at: None,
            host: host.clone(),
            outcome: crate::clients::pds::AccountStep::State(
                crate::clients::pds::AccountState::Active,
            ),
        }
    }
}

type CaptureIntake = Intake<E1, Index, Pds, Appview, Resolver>;

fn capture_intake(pool: &PgPool, sources: Vec<PublicSource>) -> CaptureIntake {
    let mut config = crate::testing::config_with("postgres://u@h/d", "/k", "").config;
    config.snapshot.public_sources = sources;
    Intake {
        pool: pool.clone(),
        config: Arc::new(config),
        scope: ScopeHandle::fixed(scoped(Mode::Community)),
        membership: Arc::new(E1::new()),
        index: Arc::new(Index::default()),
        pds: Arc::new(Pds::default()),
        appview: Arc::new(Appview::default()),
        resolver: Arc::new(Resolver {
            delay: Mutex::new(Duration::ZERO),
            gone: Mutex::new(false),
        }),
        own: Arc::new(crate::testing::own_takedown_rule()),
        e5_clock: Arc::new(InstanceClock::default()),
        tracked: TrackedSet::new(),
    }
}

fn default_capture(pool: &PgPool) -> CaptureIntake {
    capture_intake(pool, vec![PublicSource::Prism, PublicSource::Pds])
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(10)
}

fn pv(n: u32) -> Value {
    value(POST_PRIVATE, n)
}

/// Read and store a record's capture in one transaction, as a record
/// takedown does.
async fn capture(h: &CaptureIntake, uri: &str) -> Captured {
    let (reads, pre) = h.capture_read(uri, AUTHOR, deadline()).await.unwrap();
    let mut tx = OrderedTx::begin(&h.pool).await.unwrap();
    tx.lock_uri(uri).await.unwrap();
    let c = apply_capture(
        tx.conn(),
        &reads,
        &h.config.snapshot.public_sources,
        &*h.own,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    pre.committed();
    c
}

#[derive(Debug, PartialEq, Eq, sqlx::FromRow)]
struct State {
    takedown_capture: Option<String>,
    takedown_capture_e5: Option<String>,
    takedown_capture_pds: Option<String>,
    takedown_capture_at: Option<DateTime<Utc>>,
    live_from_fallback: bool,
    e5_reread_due: bool,
    deleted_at: Option<DateTime<Utc>>,
    current_cid: Option<String>,
}

async fn state(pool: &PgPool, uri: &str) -> State {
    sqlx::query_as(
        "SELECT takedown_capture, takedown_capture_e5, takedown_capture_pds, takedown_capture_at,
                live_from_fallback, e5_reread_due, deleted_at, current_cid
         FROM subject_record_state WHERE uri = $1",
    )
    .bind(uri)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn version(pool: &PgPool, uri: &str, cid: &str) -> Option<(String, String, bool)> {
    sqlx::query_as(
        "SELECT source, provenance, e5_fallback FROM subject_snapshot WHERE uri = $1 AND cid = $2",
    )
    .bind(uri)
    .bind(cid)
    .fetch_optional(pool)
    .await
    .unwrap()
}

#[crate::testing::cairn_test]
async fn a_kryphocron_capture_reads_e5_and_the_pds_and_agreement_sets_no_marks(pool: PgPool) {
    let h = default_capture(&pool);
    let uri = priv_uri();
    let x = pv(1);
    *h.index.answer.lock().unwrap() = Some(e5_version(&x));
    h.pds.answer(PDS, pds_version(&uri, &x));
    let c = capture(&h, &uri).await;
    assert_eq!(
        (c.outcome, c.e5, c.pds),
        (
            CaptureOutcome::Captured,
            Some(E5Capture::Version),
            PdsCapture::Ok
        )
    );
    assert_eq!(*h.index.calls.lock().unwrap(), 1);
    assert_eq!(h.pds.calls(), 1, "exactly one getRecord");
    let s = state(&pool, &uri).await;
    assert_eq!(s.takedown_capture.as_deref(), Some("captured"));
    assert!(s.takedown_capture_at.is_some());
    assert!(!s.live_from_fallback, "the two agree");
    assert!(!s.e5_reread_due);
    assert_eq!(
        version(&pool, &uri, &cid_of(&x)).await,
        Some(("prism_index".into(), "index".into(), false)),
        "E5's version, not flagged: E5 served it"
    );
}

#[crate::testing::cairn_test]
async fn the_capture_is_stored_before_the_takedown_label(pool: PgPool) {
    let h = default_capture(&pool);
    let uri = priv_uri();
    let x = pv(1);
    *h.index.answer.lock().unwrap() = Some(e5_version(&x));
    h.pds.answer(PDS, pds_version(&uri, &x));
    let (reads, _pre) = h.capture_read(&uri, AUTHOR, deadline()).await.unwrap();
    let labelers = Labelers::new(
        crate::testing::TEST_PUBLIC_LABELER,
        Arc::new(SigningKey::from_bytes([0x42; 32])),
        TEST_KRYPHOCRON_LABELER,
        Arc::new(SigningKey::from_bytes([0x43; 32])),
    );
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_uri(&uri).await.unwrap();
    apply_capture(
        tx.conn(),
        &reads,
        &h.config.snapshot.public_sources,
        &*h.own,
    )
    .await
    .unwrap();
    let mut ev = Event::new(
        EventType::Takedown,
        Subject::record(&uri).unwrap(),
        "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa",
    );
    ev.subject_cid = Some(cid_of(&x));
    let w = write_event(&mut tx, &ev).await.unwrap();
    emit_for_event(&mut tx, &labelers, &ev, &w).await.unwrap();
    tx.commit().await.unwrap();
    // The label is the event's, stamped with its `created_at`, read after
    // the capture's rows were written.
    let (fetched, event_at, labels): (DateTime<Utc>, DateTime<Utc>, i64) = sqlx::query_as(
        "SELECT s.fetched_at, e.created_at,
                (SELECT count(*) FROM label l WHERE l.uri = $1 AND l.val = '!takedown')
         FROM subject_snapshot s, moderation_event e
         WHERE s.uri = $1 AND e.id = $2",
    )
    .bind(&uri)
    .bind(w.event_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(labels, 1);
    assert!(fetched <= event_at, "the version precedes the label");
}

#[crate::testing::cairn_test]
async fn e5_failing_leaves_the_pds_answer_as_a_flagged_capture(pool: PgPool) {
    let h = default_capture(&pool);
    let uri = priv_uri();
    let x = pv(1);
    *h.index.answer.lock().unwrap() = Some(IndexAnswer::Failed("timeout".into()));
    h.pds.answer(PDS, pds_version(&uri, &x));
    let c = capture(&h, &uri).await;
    assert_eq!(
        (c.outcome, c.e5, c.pds),
        (
            CaptureOutcome::Captured,
            Some(E5Capture::Failed),
            PdsCapture::Ok
        )
    );
    assert_eq!(
        version(&pool, &uri, &cid_of(&x)).await,
        Some(("pds".into(), "author_pds".into(), true))
    );
}

#[crate::testing::cairn_test]
async fn both_failing_is_a_failed_capture(pool: PgPool) {
    let h = default_capture(&pool);
    let uri = priv_uri();
    *h.index.answer.lock().unwrap() = Some(IndexAnswer::Failed("timeout".into()));
    let c = capture(&h, &uri).await;
    assert_eq!(
        (c.outcome, c.e5, c.pds),
        (
            CaptureOutcome::Failed,
            Some(E5Capture::Failed),
            PdsCapture::Failed
        )
    );
    assert_eq!(
        state(&pool, &uri).await.takedown_capture.as_deref(),
        Some("failed")
    );
}

#[crate::testing::cairn_test]
async fn a_lagging_index_stores_both_and_flags_the_newer_pds_version(pool: PgPool) {
    let h = default_capture(&pool);
    let uri = priv_uri();
    let (x, y) = (pv(1), pv(2));
    *h.index.answer.lock().unwrap() = Some(e5_version(&x));
    h.pds.answer(PDS, pds_version(&uri, &y));
    let c = capture(&h, &uri).await;
    assert_eq!(c.outcome, CaptureOutcome::Captured);
    assert_eq!(
        version(&pool, &uri, &cid_of(&x)).await,
        Some(("prism_index".into(), "index".into(), false))
    );
    assert_eq!(
        version(&pool, &uri, &cid_of(&y)).await,
        Some(("pds".into(), "author_pds".into(), true))
    );
    let s = state(&pool, &uri).await;
    assert_eq!(s.current_cid.as_deref(), Some(cid_of(&y).as_str()));
    assert!(s.live_from_fallback);
    assert!(s.e5_reread_due);

    // The PDS failing: E5's version is the capture.
    let h = default_capture(&pool);
    let other = format!("at://{AUTHOR}/{POST_PRIVATE}/3kz");
    *h.index.answer.lock().unwrap() = Some(e5_version(&x));
    let c = capture(&h, &other).await;
    assert_eq!(
        (c.outcome, c.pds),
        (CaptureOutcome::Captured, PdsCapture::Failed)
    );
}

#[crate::testing::cairn_test]
async fn a_pds_deletion_against_an_e5_version_is_held(pool: PgPool) {
    let h = default_capture(&pool);
    let uri = priv_uri();
    let x = pv(1);
    *h.index.answer.lock().unwrap() = Some(e5_version(&x));
    h.pds.answer(PDS, RecordAnswer::NotFound);
    let c = capture(&h, &uri).await;
    assert_eq!(
        (c.outcome, c.pds),
        (CaptureOutcome::Captured, PdsCapture::Ok)
    );
    let s = state(&pool, &uri).await;
    assert!(s.deleted_at.is_some(), "the live state is deleted");
    assert!(s.e5_reread_due, "a held disagreement");

    // No version anywhere and the PDS's deletion: `deleted`.
    let h = default_capture(&pool);
    let other = format!("at://{AUTHOR}/{POST_PRIVATE}/3kz");
    *h.index.answer.lock().unwrap() = Some(IndexAnswer::NotFound { degraded: false });
    h.pds.answer(PDS, RecordAnswer::NotFound);
    let c = capture(&h, &other).await;
    assert_eq!(
        (c.outcome, c.e5, c.pds),
        (
            CaptureOutcome::Deleted,
            Some(E5Capture::NotHeld),
            PdsCapture::Ok
        )
    );
}

#[crate::testing::cairn_test]
async fn an_earlier_takedown_still_applied_makes_both_answers_failed_reads(pool: PgPool) {
    let h = default_capture(&pool);
    let uri = priv_uri();
    let subject = TestSubject::kryphocron_post(AUTHOR, "3kp");
    // An earlier takedown's reversal not yet confirmed at the PDS, and its
    // negation still pending: the record row may still be applied, and the
    // `!takedown` label still stands at prism.
    OutboxFixture::record(&subject, "bafyold")
        .applied(false)
        .insert(&pool)
        .await;
    LabelFixture::new(
        TEST_KRYPHOCRON_LABELER,
        &uri,
        "!takedown",
        Utc::now() - TimeDelta::hours(1),
    )
    .insert(&pool)
    .await;
    *h.index.answer.lock().unwrap() = Some(IndexAnswer::NotFound { degraded: false });
    h.pds.answer(PDS, RecordAnswer::NotFound);
    let c = capture(&h, &uri).await;
    assert_eq!(
        (c.outcome, c.e5, c.pds),
        (CaptureOutcome::Failed, None, PdsCapture::OwnTakedown)
    );
    let s = state(&pool, &uri).await;
    assert_eq!(s.deleted_at, None, "not the author's deletion");
    assert_eq!(
        s.takedown_capture_e5, None,
        "prism's removal records nothing"
    );
    assert_eq!(s.takedown_capture_pds.as_deref(), Some("own_takedown"));
}

#[crate::testing::cairn_test]
async fn a_standing_takedown_is_never_given_a_worse_outcome(pool: PgPool) {
    let h = default_capture(&pool);
    let uri = priv_uri();
    let x = pv(1);
    *h.index.answer.lock().unwrap() = Some(e5_version(&x));
    h.pds.answer(PDS, pds_version(&uri, &x));
    capture(&h, &uri).await;
    // The record taken down; a later capture (an account takedown) fails.
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    write_event(
        &mut tx,
        &Event::new(
            EventType::Takedown,
            Subject::record(&uri).unwrap(),
            "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa",
        ),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let before = state(&pool, &uri).await;
    let h = default_capture(&pool);
    *h.index.answer.lock().unwrap() = Some(IndexAnswer::NotFound { degraded: false });
    let c = capture(&h, &uri).await;
    assert_eq!(c.outcome, CaptureOutcome::Failed, "this read's outcome");
    let after = state(&pool, &uri).await;
    assert_eq!(after.takedown_capture.as_deref(), Some("captured"), "kept");
    assert_eq!(after.takedown_capture_at, before.takedown_capture_at);
    assert_eq!(
        after.takedown_capture_e5.as_deref(),
        Some("version"),
        "not not_held"
    );
}

#[crate::testing::cairn_test]
async fn a_public_capture_reads_the_pds_after_prism_and_skips_what_lies_between(pool: PgPool) {
    let cache = PublicSource::RecordCache(NormalizedUrl::https(CACHE).unwrap());
    let uri = pub_uri();
    let (x, y) = (
        value("app.bsky.feed.post", 1),
        value("app.bsky.feed.post", 2),
    );

    let h = capture_intake(
        &pool,
        vec![PublicSource::Prism, cache.clone(), PublicSource::Pds],
    );
    *h.index.answer.lock().unwrap() = Some(e5_version(&x));
    h.pds.answer(PDS, pds_version(&uri, &y));
    h.pds.answer(CACHE, pds_version(&uri, &x));
    let c = capture(&h, &uri).await;
    assert_eq!(
        (c.outcome, c.pds),
        (CaptureOutcome::Captured, PdsCapture::Ok)
    );
    assert_eq!(h.pds.calls(), 1, "the cache is not read, the PDS is");
    assert!(
        version(&pool, &uri, &cid_of(&y)).await.is_some(),
        "Y captured"
    );

    // A cache before prism answers: the PDS is not read.
    let other = format!("at://{AUTHOR}/app.bsky.feed.post/3kr");
    let h = capture_intake(&pool, vec![cache, PublicSource::Prism, PublicSource::Pds]);
    h.pds.answer(CACHE, pds_version(&other, &x));
    let c = capture(&h, &other).await;
    assert_eq!(
        (c.outcome, c.pds),
        (CaptureOutcome::Captured, PdsCapture::NotRead)
    );
    assert_eq!(*h.index.calls.lock().unwrap(), 0);
}

#[crate::testing::cairn_test]
async fn a_token_miss_moves_no_clock_and_rests_on_the_pds(pool: PgPool) {
    let h = default_capture(&pool);
    let uri = priv_uri();
    let x = pv(1);
    *h.index.answer.lock().unwrap() = Some(IndexAnswer::Failed(NO_TOKEN.into()));
    h.pds.answer(PDS, pds_version(&uri, &x));
    let c = capture(&h, &uri).await;
    assert_eq!(
        (c.outcome, c.e5),
        (CaptureOutcome::Captured, Some(E5Capture::Failed))
    );
    assert_eq!(h.e5_clock.since(), None, "no instance clock");
    let clock: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT e5_failing_since FROM subject_record_state WHERE uri = $1")
            .bind(&uri)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(clock, None, "no URI clock");
}

async fn tracked_records(pool: &PgPool, n: usize, open: &[usize]) -> Vec<String> {
    let mut uris = Vec::new();
    for i in 0..n {
        let rkey = format!("r{i:02}");
        let subject = TestSubject::kryphocron_post(AUTHOR, &rkey);
        crate::testing::EventFixture::new("modEventComment", &subject)
            .insert(pool)
            .await;
        if open.contains(&i) {
            sqlx::query(
                "INSERT INTO moderation_subject_status
                     (did, record_path, review_state, created_at, updated_at)
                 VALUES ($1, $2, 'open', clock_timestamp(), clock_timestamp())",
            )
            .bind(AUTHOR)
            .bind(format!("{POST_PRIVATE}/{rkey}"))
            .execute(pool)
            .await
            .unwrap();
        }
        uris.push(subject.uri().unwrap());
    }
    uris
}

#[crate::testing::cairn_test]
async fn an_account_capture_orders_bounds_and_stores_each_uri(pool: PgPool) {
    let h = default_capture(&pool);
    let uris = tracked_records(&pool, 20, &[3, 7]).await;
    *h.index.answer.lock().unwrap() = Some(IndexAnswer::NotFound { degraded: false });
    *h.pds.delay.lock().unwrap() = Duration::from_millis(100);
    let background = Index::default();
    *background.answer.lock().unwrap() = Some(IndexAnswer::NotFound { degraded: false });
    let got = h
        .capture_account(AUTHOR, deadline(), 8, &background)
        .await
        .unwrap();
    let order: Vec<&str> = got.uris.iter().map(|c| c.uri.as_str()).collect();
    assert_eq!(order[0], profile_uri(AUTHOR), "the profile first");
    let mut open: Vec<&str> = order[1..3].to_vec();
    open.sort_unstable();
    assert_eq!(
        open,
        [uris[3].as_str(), uris[7].as_str()],
        "then the open records"
    );
    assert_eq!(order[3], uris[19], "then the latest event first");
    assert_eq!(got.uris.len(), 21);
    assert!(
        h.pds.max_in_flight.load(Ordering::SeqCst) <= MAX_IN_FLIGHT,
        "at most 8 PDS reads at once"
    );
    assert_eq!(
        h.pds.account_checks.load(Ordering::SeqCst),
        1,
        "one account check"
    );
    assert_eq!(*h.index.calls.lock().unwrap(), 8, "the first 8 interactive");
    assert_eq!(
        *background.calls.lock().unwrap(),
        13,
        "the rest on the reserve"
    );
    // No outcome is written yet: the takedown's event transaction writes
    // them.
    let stored: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM subject_record_state WHERE did = $1 AND takedown_capture IS NOT NULL",
    )
    .bind(AUTHOR)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stored, 0);
    // Written in a transaction, each URI's outcome is stored.
    let mut c = pool.acquire().await.unwrap();
    record_account_outcomes(&mut c, AUTHOR, &got.uris)
        .await
        .unwrap();
    drop(c);
    let stored: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM subject_record_state WHERE did = $1 AND takedown_capture IS NOT NULL",
    )
    .bind(AUTHOR)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stored, 21);
    for u in &uris {
        assert_eq!(h.tracked.uri_class(u), Class::Pending, "pre-added");
    }
    drop(got);
    assert_eq!(
        h.tracked.uri_class(&uris[0]),
        Class::Untracked,
        "discarded unused"
    );
}

#[crate::testing::cairn_test]
async fn a_429_from_the_pds_stops_further_reads_to_it(pool: PgPool) {
    let h = default_capture(&pool);
    tracked_records(&pool, 20, &[]).await;
    *h.index.answer.lock().unwrap() = Some(IndexAnswer::NotFound { degraded: false });
    h.pds.answer(
        PDS,
        RecordAnswer::Failed(ReadFailure::Xrpc {
            status: 429,
            error: "RateLimitExceeded".into(),
        }),
    );
    *h.pds.delay.lock().unwrap() = Duration::from_millis(50);
    let background = Index::default();
    let got = h
        .capture_account(AUTHOR, deadline(), 8, &background)
        .await
        .unwrap();
    assert!(
        h.pds.calls() <= MAX_IN_FLIGHT,
        "{} reads sent",
        h.pds.calls()
    );
    assert!(got.uris.iter().all(|c| c.pds == PdsCapture::Failed));
}
