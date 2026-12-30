//! The deferral worker and the park bounds, against the identity stubs and
//! genuine signed frames.
//!
//! **Time.** The process clock (the resolver's: cache age, the per-DID
//! 60-s limit, the per-relay budgets) is a [`ManualClock`] the tests move.
//! The database clock is never faked: the retry schedule and the 24-hour
//! deadline are reached by moving a bundle's `next_at` or `created_at`
//! directly.
//!
//! **Filler bundles.** The park bounds are reached with bundles written
//! straight into `relay_pending_verification` ([`fill`]), each with its own
//! `pending` hosting row and a `bundle_bytes` of the test's choosing (the
//! bounds read that column); their CAR is empty, so a filler never verifies.

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, Instant};

use chrono::{DateTime, TimeDelta, Utc};
use proto_blue::lex_data::Cid;
use serde_json::json;
use sqlx::PgPool;

use super::apply::{CommitApplied, apply_commit};
use super::chain::tid_at;
use super::deferral::{
    self, DID_MAX_BUNDLES, DID_MAX_BYTES, FetchOutcome, POOL_MAX_BUNDLES, RELAY_MAX_BUNDLES,
    RELAY_MAX_BYTES, RETRY_MINUTES, URI_MAX_BUNDLES, Verifier,
};
use super::frame::Action;
use super::outcome::{SettleKey, Settled, settle_bundle};
use super::signed_repo::{AuthorKey, CommitFrame, Curve, Repo};
use super::tests::{DID, R1, R2, consumer_with, count, post, track, tracked_set, uri};
use super::tests_ii::pds;
use super::tracked::TrackedSet;
use super::verify::Class;
use crate::clients::did::DidResolver;
use crate::clock::ManualClock;
use crate::testing::identity::Identity;
use crate::testing::{EventFixture, Reply, TestSubject};

const COLL: &str = "app.bsky.feed.post";

/// A fresh, increasing rev (half an hour ago plus a step per call).
fn next_rev() -> String {
    static N: AtomicI64 = AtomicI64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    tid_at(Utc::now() - TimeDelta::minutes(30) + TimeDelta::milliseconds(n))
}

fn uri_of(did: &str, rkey: &str) -> String {
    format!("at://{did}/{COLL}/{rkey}")
}

/// Track `did` and its posts `rkeys`.
async fn track_did(pool: &PgPool, did: &str, rkeys: &[&str]) {
    for rkey in rkeys {
        EventFixture::new("modEventReport", &TestSubject::public_post(did, rkey))
            .insert(pool)
            .await;
    }
    sqlx::query("INSERT INTO tracked_account (did) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(did)
        .execute(pool)
        .await
        .unwrap();
}

/// A genuine create of `rkey` signed by `repo`'s current key, carrying its
/// record block (text `text`). Returns the frame and the record's CID.
fn create(repo: &Repo, rev: &str, rkey: &str, text: &str, seq: i64) -> (CommitFrame, Cid) {
    let (cid, block) = post(text);
    let f = repo
        .commit(
            rev,
            &[(Action::Create, format!("{COLL}/{rkey}"), Some(cid.clone()))],
            &[(cid.clone(), block)],
        )
        .frame(seq);
    (f, cid)
}

/// The identity stubs and a resolver on a manual clock.
struct Env {
    clock: ManualClock,
    id: Identity,
}

impl Env {
    async fn start() -> Self {
        let clock = ManualClock::at(Utc::now());
        let id = Identity::start_with_clock(Arc::new(clock.clone())).await;
        Self { clock, id }
    }

    fn resolver(&self) -> &DidResolver {
        &self.id.resolver
    }

    fn verifier(&self, pool: &PgPool, per_minute: u32) -> Verifier {
        Verifier::new(pool.clone(), self.id.resolver.clone(), per_minute)
    }

    /// Move the process clock past the per-DID 60-s limit and the budget
    /// window.
    fn a_minute_later(&self) {
        self.clock.advance(TimeDelta::seconds(61));
    }

    async fn apply(
        &self,
        pool: &PgPool,
        relay: &str,
        set: &TrackedSet,
        f: &CommitFrame,
    ) -> CommitApplied {
        apply_commit(pool, relay, &f.decoded(), set, self.resolver())
            .await
            .unwrap()
    }
}

async fn class_at(pool: &PgPool, uri: &str, rev: &str) -> String {
    sqlx::query_scalar(
        "SELECT verification FROM hosting_event WHERE kind = 'record' AND uri = $1 AND rev = $2",
    )
    .bind(uri)
    .bind(rev)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn bundles_of(pool: &PgPool, did: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM relay_pending_verification WHERE did = $1")
        .bind(did)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn gapped(pool: &PgPool, did: &str) -> bool {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM relay_gap WHERE did = $1)")
        .bind(did)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn clear_gaps(pool: &PgPool) {
    sqlx::query("DELETE FROM relay_gap")
        .execute(pool)
        .await
        .unwrap();
}

async fn versions(pool: &PgPool, uri: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM subject_snapshot WHERE uri = $1")
        .bind(uri)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Make every parked bundle due now.
async fn all_due(pool: &PgPool) {
    sqlx::query("UPDATE relay_pending_verification SET next_at = '-infinity'")
        .execute(pool)
        .await
        .unwrap();
}

/// Park `n` filler bundles for `did` on `relay`, each `bytes` long by
/// `bundle_bytes`, parked `age` minutes ago, due now or only tomorrow. The
/// URIs carry `tag` so fillers never collide.
#[allow(clippy::too_many_arguments)]
async fn fill(
    pool: &PgPool,
    relay: &str,
    did: &str,
    n: i32,
    bytes: i64,
    tag: &str,
    age: i32,
    due: bool,
) {
    sqlx::query(
        "WITH h AS (
             INSERT INTO hosting_event
                 (did, uri, kind, op, cid, rev, relay, seq, received_at, verification, evidence_at)
             SELECT $2, 'at://' || $2 || '/app.bsky.feed.post/' || $5 || g, 'record', 'create',
                    'bafy' || $5 || g, 'fill' || g, $1, g, clock_timestamp(), 'pending',
                    clock_timestamp()
             FROM generate_series(1, $3) g
             RETURNING id, uri, cid, rev, seq)
         INSERT INTO relay_pending_verification
             (relay, did, uri, op, cid, rev, seq, commit_cid, hosting_event_id, bundle,
              bundle_bytes, lookup, created_at, next_at)
         SELECT $1, $2, uri, 'create', cid, rev, seq, 'bafyfill', id, ''::bytea, $4::int,
                'absent', clock_timestamp() - make_interval(mins => $6),
                CASE WHEN $7 THEN '-infinity'::timestamptz
                     ELSE clock_timestamp() + interval '1 day' END
         FROM h",
    )
    .bind(relay)
    .bind(did)
    .bind(n)
    .bind(bytes)
    .bind(tag)
    .bind(age)
    .bind(due)
    .execute(pool)
    .await
    .unwrap();
}

/// Wait (up to `secs`) until `did`'s document has been requested `n` times.
async fn until_fetched(id: &Identity, did: &str, n: usize, secs: u64) {
    let start = Instant::now();
    while id.fetches(did) < n {
        assert!(
            start.elapsed() < Duration::from_secs(secs),
            "{did} not fetched in time"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn settled_of(f: &deferral::Fetch) -> &[Settled] {
    match &f.outcome {
        Some(FetchOutcome::Fetched(s)) => s,
        other => panic!("{}: {other:?}", f.did),
    }
}

// ---------------------------------------------------------------------------
// Key rotation
// ---------------------------------------------------------------------------

/// The cache holds key 1 (current), the commit is signed with key
/// 2: `pending`, then `verified` after the worker's fetch, which settles the
/// DID's bundles from both relays at once; a second failing frame within
/// 60 s makes no second fetch.
async fn rotation(pool: PgPool, curve: Curve, did: &str) {
    let env = Env::start().await;
    track_did(&pool, did, &["a", "b"]).await;
    let set = tracked_set(&pool).await;
    let repo = Repo::new(did, AuthorKey::from_seed(curve, b"key one"));
    env.id.make_current(&repo).await.unwrap();
    repo.rotate(AuthorKey::from_seed(curve, b"key two"));
    env.id.serve(&repo);
    let rev = next_rev();
    let (f, _) = create(&repo, &rev, "a", "rotated", 1);
    let a = env.apply(&pool, R1, &set, &f).await;
    let b = env.apply(&pool, R2, &set, &f).await;
    assert_eq!((a.parked, a.verified, b.parked, b.verified), (1, 0, 1, 0));
    assert_eq!(class_at(&pool, &uri_of(did, "a"), &rev).await, "pending");
    assert_eq!(
        versions(&pool, &uri_of(did, "a")).await,
        0,
        "parked, not stored"
    );
    assert_eq!(env.id.fetches(did), 1, "the consumer never fetched");

    let report = env.verifier(&pool, 60).run_once().await.unwrap();
    assert_eq!(env.id.fetches(did), 2, "one worker fetch");
    assert_eq!(report.fetches.len(), 1);
    let settled = settled_of(&report.fetches[0]);
    let mut relays: Vec<&str> = settled.iter().map(|s| s.relay.as_str()).collect();
    relays.sort_unstable();
    assert_eq!(relays, [R1, R2], "one fetch settles both relays' bundles");
    assert!(settled.iter().all(|s| s.class == Class::Verified));
    assert_eq!(class_at(&pool, &uri_of(did, "a"), &rev).await, "verified");
    assert_eq!(versions(&pool, &uri_of(did, "a")).await, 1);
    assert_eq!(bundles_of(&pool, did).await, 0);
    assert!(!gapped(&pool, did).await);

    // A second failing frame (a third key) within 60 s: deferred, and the
    // worker does not fetch again.
    repo.rotate(AuthorKey::from_seed(curve, b"key three"));
    let rev2 = next_rev();
    let (f2, _) = create(&repo, &rev2, "b", "third key", 2);
    assert_eq!(env.apply(&pool, R1, &set, &f2).await.parked, 1);
    env.clock.advance(TimeDelta::seconds(30));
    let report = env.verifier(&pool, 60).run_once().await.unwrap();
    assert!(report.fetches.is_empty());
    assert_eq!(report.waiting, [did.to_owned()]);
    assert_eq!(env.id.fetches(did), 2, "no second fetch within 60 s");
    assert_eq!(class_at(&pool, &uri_of(did, "b"), &rev2).await, "pending");
    assert_eq!(bundles_of(&pool, did).await, 1);
}

#[crate::testing::cairn_test]
async fn key_rotation_k256(pool: PgPool) {
    rotation(pool, Curve::K256, "did:plc:rotationk256zaaaaaaaaaaa").await;
}

#[crate::testing::cairn_test]
async fn key_rotation_p256(pool: PgPool) {
    rotation(pool, Curve::P256, "did:plc:rotationp256zaaaaaaaaaaa").await;
}

// ---------------------------------------------------------------------------
// A stale key is never verified
// ---------------------------------------------------------------------------

async fn stale_key(pool: PgPool, curve: Curve, did: &str) {
    let env = Env::start().await;
    track_did(&pool, did, &["a"]).await;
    let set = tracked_set(&pool).await;
    let repo = Repo::new(did, AuthorKey::from_seed(curve, b"key one"));
    env.id.make_current(&repo).await.unwrap();
    let rev = next_rev();
    // Signed with key 1, which the (soon stale) cache entry names.
    let (f, _) = create(&repo, &rev, "a", "old key", 1);
    env.clock.advance(TimeDelta::seconds(301));
    repo.rotate(AuthorKey::from_seed(curve, b"key two"));
    env.id.serve(&repo);
    let a = env.apply(&pool, R1, &set, &f).await;
    assert_eq!(
        (a.parked, a.verified),
        (1, 0),
        "the stale entry verifies nothing"
    );
    assert_eq!(class_at(&pool, &uri_of(did, "a"), &rev).await, "pending");

    let report = env.verifier(&pool, 60).run_once().await.unwrap();
    let settled = settled_of(&report.fetches[0]);
    assert_eq!(settled.len(), 1);
    assert_eq!(settled[0].class, Class::BadSignature);
    assert_eq!(
        class_at(&pool, &uri_of(did, "a"), &rev).await,
        "bad_signature"
    );
    assert_eq!(versions(&pool, &uri_of(did, "a")).await, 0, "refused");
    assert!(gapped(&pool, did).await, "a DID gap");
    assert_eq!(bundles_of(&pool, did).await, 0);
}

#[crate::testing::cairn_test]
async fn stale_key_k256(pool: PgPool) {
    stale_key(pool, Curve::K256, "did:plc:stalekeyk256zaaaaaaaaaaa").await;
}

#[crate::testing::cairn_test]
async fn stale_key_p256(pool: PgPool) {
    stale_key(pool, Curve::P256, "did:plc:stalekeyp256zaaaaaaaaaaa").await;
}

// ---------------------------------------------------------------------------
// Resolution down
// ---------------------------------------------------------------------------

/// The directory is down: `pending`, retried at 1, 5, 15, 60 and
/// 240 minutes, then `identity_unavailable`, stored unverified, no gap. A
/// `429` from the directory first is not an attempt.
#[crate::testing::cairn_test]
async fn resolution_down_retries_then_stores_unverified(pool: PgPool) {
    let env = Env::start().await;
    let did = "did:plc:resolutiondownzaaaaaaaaa";
    track_did(&pool, did, &["a"]).await;
    let set = tracked_set(&pool).await;
    let repo = Repo::for_did(did);
    let rev = next_rev();
    let (f, cid) = create(&repo, &rev, "a", "unresolvable", 1);
    assert_eq!(env.apply(&pool, R1, &set, &f).await.parked, 1);
    let v = env.verifier(&pool, 60);

    // A 429 from plc.directory: not an attempt.
    env.id.answer(did, [Reply::status(429)]);
    let report = v.run_once().await.unwrap();
    assert_eq!(report.fetches[0].outcome, Some(FetchOutcome::NotAnAttempt));
    let (attempts, due): (i32, bool) = sqlx::query_as(
        "SELECT attempts, next_at = '-infinity' FROM relay_pending_verification WHERE did = $1",
    )
    .bind(did)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((attempts, due), (0, true), "retries not advanced");

    env.id.answer(did, [Reply::status(502)]);
    for (i, minutes) in RETRY_MINUTES.iter().enumerate() {
        env.a_minute_later();
        let report = v.run_once().await.unwrap();
        assert!(matches!(
            report.fetches[0].outcome,
            Some(FetchOutcome::Failed { retried: 1, .. })
        ));
        let (attempts, wait): (i32, f64) = sqlx::query_as(
            "SELECT attempts, extract(epoch FROM next_at - clock_timestamp())::float8
             FROM relay_pending_verification WHERE did = $1",
        )
        .bind(did)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(attempts, i32::try_from(i + 1).unwrap());
        let want = (*minutes * 60) as f64;
        assert!((want - 10.0..=want).contains(&wait), "retry {i}: {wait}");
        assert_eq!(class_at(&pool, &uri_of(did, "a"), &rev).await, "pending");
        // Not due until then: a pass now does not fetch.
        env.a_minute_later();
        let idle = v.run_once().await.unwrap();
        assert!(idle.fetches.is_empty() && idle.waiting.is_empty());
        all_due(&pool).await;
    }
    env.a_minute_later();
    let report = v.run_once().await.unwrap();
    let Some(FetchOutcome::Failed { unavailable, .. }) = &report.fetches[0].outcome else {
        panic!("{report:?}");
    };
    assert_eq!(unavailable.len(), 1);
    assert_eq!(env.id.fetches(did), 7, "one 429, then six attempts");
    assert_eq!(
        class_at(&pool, &uri_of(did, "a"), &rev).await,
        "identity_unavailable"
    );
    let (proof, reason): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT commit_proof, commit_proof_reason FROM subject_snapshot WHERE uri = $1 AND cid = $2",
    )
    .bind(uri_of(did, "a"))
    .bind(cid.to_string_base32())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        (proof.as_deref(), reason.as_deref()),
        (Some("unverified"), Some("identity_unavailable"))
    );
    assert!(!gapped(&pool, did).await, "no gap");
    assert_eq!(bundles_of(&pool, did).await, 0);
}

/// A fetched document with no `#atproto` key settles `no_key`, stored
/// unverified.
#[crate::testing::cairn_test]
async fn a_document_without_a_key_settles_no_key(pool: PgPool) {
    let env = Env::start().await;
    let did = "did:plc:keylessauthorzaaaaaaaaaa";
    track_did(&pool, did, &["a"]).await;
    let set = tracked_set(&pool).await;
    let rev = next_rev();
    let (f, _) = create(&Repo::for_did(did), &rev, "a", "no key", 1);
    assert_eq!(env.apply(&pool, R1, &set, &f).await.parked, 1);
    env.id.answer(
        did,
        [Reply::json(
            200,
            &json!({"id": did, "alsoKnownAs": [], "verificationMethod": [], "service": []}),
        )],
    );
    env.verifier(&pool, 60).run_once().await.unwrap();
    assert_eq!(class_at(&pool, &uri_of(did, "a"), &rev).await, "no_key");
    assert_eq!(versions(&pool, &uri_of(did, "a")).await, 1);
    assert!(!gapped(&pool, did).await);
}

// ---------------------------------------------------------------------------
// A slow document host; a bundle parked after a fetch
// ---------------------------------------------------------------------------

/// While the worker waits on a slow `did:web` host, the consumer's
/// next frame is applied at once. That frame (signed with a key
/// rotated in after the fetch started) is parked after the fetch, so the
/// fetch does not settle it (it would be `bad_signature`); the next fetch
/// verifies it.
#[crate::testing::cairn_test]
async fn a_slow_host_does_not_stall_the_consumer(pool: PgPool) {
    let env = Env::start().await;
    let did = "did:web:slow.example";
    track_did(&pool, did, &["a", "b"]).await;
    let set = tracked_set(&pool).await;
    let repo = Repo::for_did(did);
    env.id.serve_after(&repo, Duration::from_secs(3));
    let rev1 = next_rev();
    let (f1, _) = create(&repo, &rev1, "a", "before the fetch", 1);
    assert_eq!(env.apply(&pool, R1, &set, &f1).await.parked, 1);

    let worker = deferral::start_every(env.verifier(&pool, 60), Duration::from_millis(20));
    until_fetched(&env.id, did, 1, 3).await;

    repo.rotate(AuthorKey::k256(9));
    let rev2 = next_rev();
    let (f2, _) = create(&repo, &rev2, "b", "after the fetch started", 2);
    let mut consumer = consumer_with(&pool, R1, &set, env.id.resolver.clone());
    let started = Instant::now();
    consumer.handle(&f2.encode()).await.unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the consumer waited: {:?}",
        started.elapsed()
    );
    assert_eq!(class_at(&pool, &uri_of(did, "b"), &rev2).await, "pending");
    assert_eq!(
        bundles_of(&pool, did).await,
        2,
        "parked while the fetch runs"
    );

    // The slow fetch ends: the first bundle verifies, the second waits.
    let start = Instant::now();
    while class_at(&pool, &uri_of(did, "a"), &rev1).await != "verified" {
        assert!(start.elapsed() < Duration::from_secs(8), "never settled");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    worker.abort();
    assert_eq!(class_at(&pool, &uri_of(did, "b"), &rev2).await, "pending");
    assert_eq!(bundles_of(&pool, did).await, 1);

    // The next fetch (the rotated key served) verifies it.
    env.id.serve(&repo);
    env.a_minute_later();
    env.verifier(&pool, 60).run_once().await.unwrap();
    assert_eq!(class_at(&pool, &uri_of(did, "b"), &rev2).await, "verified");
    assert_eq!(env.id.fetches(did), 2);
    assert!(!gapped(&pool, did).await);
}

// ---------------------------------------------------------------------------
// Row states, replay, purge race; dated by the frame
// ---------------------------------------------------------------------------

/// A copy refused (`deferred_cap`, its relay full) while another
/// relay's bundle of the row is parked leaves the row `pending`; the parked
/// bundle then verifies it.
#[crate::testing::cairn_test]
async fn a_refused_copy_leaves_a_row_with_a_parked_bundle_pending(pool: PgPool) {
    let env = Env::start().await;
    track(&pool, "a").await;
    let set = tracked_set(&pool).await;
    let repo = super::tests::author(DID);
    env.id.serve(&repo);
    let rev = next_rev();
    let (f, _) = create(&repo, &rev, "a", "two copies", 1);
    assert_eq!(env.apply(&pool, R1, &set, &f).await.parked, 1);
    fill(
        &pool,
        R2,
        "did:plc:fillerauthorzaaaaaaaaaaa",
        i32::try_from(RELAY_MAX_BUNDLES).unwrap(),
        10,
        "r2x",
        5,
        false,
    )
    .await;
    let b = env.apply(&pool, R2, &set, &f).await;
    assert_eq!((b.parked, b.deferred_cap, b.refused), (0, 1, 1));
    assert!(b.gap, "deferred_cap writes a DID gap");
    assert!(gapped(&pool, DID).await);
    assert_eq!(class_at(&pool, &uri("a"), &rev).await, "pending");
    assert_eq!(
        count(
            &pool,
            &format!("SELECT count(*) FROM relay_pending_verification WHERE relay = '{R2}'")
        )
        .await,
        RELAY_MAX_BUNDLES,
        "nothing parked past the bound"
    );
    env.verifier(&pool, 60).run_once().await.unwrap();
    assert_eq!(class_at(&pool, &uri("a"), &rev).await, "verified");
}

/// A settle racing a purge settles nothing: the worker's fetch
/// finishes after the DID's bundles are gone, and a settle of a removed
/// bundle writes nothing.
#[crate::testing::cairn_test]
async fn a_settle_racing_a_purge_settles_nothing(pool: PgPool) {
    let env = Env::start().await;
    let did = "did:web:purged.example";
    track_did(&pool, did, &["a"]).await;
    let set = tracked_set(&pool).await;
    let repo = Repo::for_did(did);
    env.id.serve_after(&repo, Duration::from_millis(800));
    let rev = next_rev();
    let (f, _) = create(&repo, &rev, "a", "purged", 1);
    assert_eq!(env.apply(&pool, R1, &set, &f).await.parked, 1);
    let id: i64 = sqlx::query_scalar("SELECT id FROM relay_pending_verification WHERE did = $1")
        .bind(did)
        .fetch_one(&pool)
        .await
        .unwrap();
    let pass = env.verifier(&pool, 60).pass().await.unwrap();
    until_fetched(&env.id, did, 1, 3).await;
    // The purge removes the DID's bundles.
    sqlx::query("DELETE FROM relay_pending_verification WHERE did = $1")
        .bind(did)
        .execute(&pool)
        .await
        .unwrap();
    for h in pass.fetches {
        let f = h.await.unwrap();
        assert!(settled_of(&f).is_empty(), "nothing settled");
    }
    assert!(
        settle_bundle(&pool, id, SettleKey::Fetched(None))
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(class_at(&pool, &uri_of(did, "a"), &rev).await, "pending");
    assert_eq!(versions(&pool, &uri_of(did, "a")).await, 0);
    assert!(!gapped(&pool, did).await);
}

/// Apart from the takedown flag (tested elsewhere), a late settle is dated by
/// its bundle's `created_at` (the frame's arrival), never the settle.
#[crate::testing::cairn_test]
async fn a_late_settle_is_dated_by_its_bundle(pool: PgPool) {
    let env = Env::start().await;
    track(&pool, "a").await;
    let set = tracked_set(&pool).await;
    let repo = super::tests::author(DID);
    let rev = next_rev();
    let (f, _) = create(&repo, &rev, "a", "late", 1);
    assert_eq!(env.apply(&pool, R1, &set, &f).await.parked, 1);
    let parked_at: DateTime<Utc> = sqlx::query_scalar(
        "UPDATE relay_pending_verification SET created_at = created_at - interval '2 hours'
         RETURNING created_at",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    env.id.serve(&repo);
    env.verifier(&pool, 60).run_once().await.unwrap();
    let (class, evidence_at, now): (String, DateTime<Utc>, DateTime<Utc>) = sqlx::query_as(
        "SELECT verification, evidence_at, clock_timestamp() FROM hosting_event
         WHERE kind = 'record' AND uri = $1",
    )
    .bind(uri("a"))
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(class, "verified");
    assert_eq!(evidence_at, parked_at, "dated by the bundle");
    assert!(evidence_at < now - TimeDelta::hours(1));
}

// ---------------------------------------------------------------------------
// Park bounds per URI and per relay; replay
// ---------------------------------------------------------------------------

/// The 21st pending bundle for a URI from one relay is
/// `deferred_cap` with a DID gap, while a replayed frame parks nothing and
/// uses no bound; relay A at its 2,000-bundle or 64 MiB bound does not
/// stop relay B's op being parked and verified.
#[crate::testing::cairn_test]
async fn park_bounds_per_uri_and_per_relay(pool: PgPool) {
    let env = Env::start().await;
    track(&pool, "u").await;
    track(&pool, "v").await;
    track(&pool, "w").await;
    let set = tracked_set(&pool).await;
    let repo = super::tests::author(DID);
    let mut last = None;
    for i in 0..URI_MAX_BUNDLES {
        let (f, _) = create(&repo, &next_rev(), "u", &format!("edit {i}"), i + 1);
        assert_eq!(env.apply(&pool, R1, &set, &f).await.parked, 1, "{i}");
        last = Some(f);
    }
    // A replay of the 20th frame parks nothing, and is not capped.
    let replay = env.apply(&pool, R1, &set, last.as_ref().unwrap()).await;
    assert_eq!((replay.parked, replay.deferred_cap), (0, 0));
    assert!(!gapped(&pool, DID).await);
    // The 21st: deferred_cap, a gap, no bundle.
    let rev21 = next_rev();
    let (f21, _) = create(&repo, &rev21, "u", "edit 21", 21);
    let a = env.apply(&pool, R1, &set, &f21).await;
    assert_eq!((a.parked, a.deferred_cap), (0, 1));
    assert_eq!(class_at(&pool, &uri("u"), &rev21).await, "deferred_cap");
    assert!(gapped(&pool, DID).await);
    assert_eq!(bundles_of(&pool, DID).await, URI_MAX_BUNDLES);
    assert_eq!(versions(&pool, &uri("u")).await, 0, "nothing stored");
    sqlx::query("DELETE FROM relay_pending_verification")
        .execute(&pool)
        .await
        .unwrap();

    // Relay A at its 2,000-bundle bound: A's op is deferred_cap, B's parks
    // and verifies.
    fill(
        &pool,
        R1,
        "did:plc:fillerauthorzaaaaaaaaaaa",
        i32::try_from(RELAY_MAX_BUNDLES).unwrap(),
        10,
        "count",
        5,
        false,
    )
    .await;
    env.id.serve(&repo);
    let rev_v = next_rev();
    let (fv, _) = create(&repo, &rev_v, "v", "relay full", 30);
    let a = env.apply(&pool, R1, &set, &fv).await;
    assert_eq!((a.parked, a.deferred_cap), (0, 1));
    let b = env.apply(&pool, R2, &set, &fv).await;
    assert_eq!((b.parked, b.deferred_cap), (1, 0));
    // The fillers are not due: the pass fetches only the author.
    let report = env.verifier(&pool, 60).run_once().await.unwrap();
    assert_eq!(report.fetches.len(), 1);
    assert_eq!(report.fetches[0].relay, R2);
    assert_eq!(class_at(&pool, &uri("v"), &rev_v).await, "verified");
    assert_eq!(versions(&pool, &uri("v")).await, 1);

    // Relay A at its 64 MiB bound (the worker's document has expired, so
    // the op defers again).
    env.clock.advance(TimeDelta::seconds(301));
    sqlx::query("DELETE FROM relay_pending_verification")
        .execute(&pool)
        .await
        .unwrap();
    fill(
        &pool,
        R1,
        "did:plc:fillerauthorzaaaaaaaaaaa",
        1,
        RELAY_MAX_BYTES,
        "bytes",
        5,
        false,
    )
    .await;
    let rev_w = next_rev();
    let (fw, _) = create(&repo, &rev_w, "w", "relay bytes full", 31);
    let a = env.apply(&pool, R1, &set, &fw).await;
    assert_eq!((a.parked, a.deferred_cap), (0, 1));
    let b = env.apply(&pool, R2, &set, &fw).await;
    assert_eq!((b.parked, b.deferred_cap), (1, 0));
    env.a_minute_later();
    env.verifier(&pool, 60).run_once().await.unwrap();
    assert_eq!(class_at(&pool, &uri("w"), &rev_w).await, "verified");
}

// ---------------------------------------------------------------------------
// Budgets per relay; #identity spam
// ---------------------------------------------------------------------------

/// Relay A spending its fetch budget does not defer relay B's
/// settles; a DID whose oldest bundle's relay has no budget is charged to
/// the relay of its next one; relay A spamming `#identity` defers only its
/// own frames.
#[crate::testing::cairn_test]
async fn budgets_are_per_relay(pool: PgPool) {
    let env = Env::start().await;
    track(&pool, "a").await;
    track(&pool, "b").await;
    let set = tracked_set(&pool).await;
    let repo = super::tests::author(DID);
    env.id.serve(&repo);
    let (a1, a2) = (
        "did:plc:spenderonezaaaaaaaaaaaaa",
        "did:plc:spendertwozaaaaaaaaaaaaa",
    );
    // Relay A's backlog, older than B's bundle: two DIDs whose directory
    // answers 429 (not attempts: they stay due).
    fill(&pool, R1, a1, 1, 10, "a1x", 10, true).await;
    fill(&pool, R1, a2, 1, 10, "a2x", 9, true).await;
    env.id.answer(a1, [Reply::status(429)]);
    env.id.answer(a2, [Reply::status(429)]);
    let rev = next_rev();
    let (f, _) = create(&repo, &rev, "a", "relay b", 1);
    assert_eq!(env.apply(&pool, R2, &set, &f).await.parked, 1);

    let v = env.verifier(&pool, 1);
    let report = v.run_once().await.unwrap();
    assert_eq!((env.id.fetches(a1), env.id.fetches(a2)), (1, 0));
    assert_eq!(report.waiting, [a2.to_owned()], "A's budget is spent");
    let mine = report.fetches.iter().find(|f| f.did == DID).unwrap();
    assert_eq!(mine.relay, R2, "charged to B");
    assert_eq!(class_at(&pool, &uri("a"), &rev).await, "verified");

    // A DID whose oldest bundle is on A (budget spent) and another on B:
    // charged to B.
    env.a_minute_later();
    let both = "did:plc:bothrelayszaaaaaaaaaaaaa";
    fill(
        &pool,
        R1,
        "did:plc:spenderthreezaaaaaaaaaaa",
        1,
        10,
        "a3x",
        30,
        true,
    )
    .await;
    env.id
        .answer("did:plc:spenderthreezaaaaaaaaaaa", [Reply::status(429)]);
    fill(&pool, R1, both, 1, 10, "bothx", 20, true).await;
    fill(&pool, R2, both, 1, 10, "bothy", 1, true).await;
    env.id.answer(both, [Reply::status(429)]);
    sqlx::query("DELETE FROM relay_pending_verification WHERE did IN ($1, $2)")
        .bind(a1)
        .bind(a2)
        .execute(&pool)
        .await
        .unwrap();
    let report = v.run_once().await.unwrap();
    let charged: Vec<(&str, &str)> = report
        .fetches
        .iter()
        .map(|f| (f.did.as_str(), f.relay.as_str()))
        .collect();
    assert!(
        charged.contains(&("did:plc:spenderthreezaaaaaaaaaaa", R1)),
        "{charged:?}"
    );
    assert!(charged.contains(&(both, R2)), "{charged:?}");

    // #identity spam on A: A's frames defer, B's verify at once.
    env.a_minute_later();
    env.id.make_current(&repo).await.unwrap();
    env.resolver().note_identity(R1, DID);
    let rev_b = next_rev();
    let (fb, _) = create(&repo, &rev_b, "b", "identity spam", 2);
    let on_a = env.apply(&pool, R1, &set, &fb).await;
    assert_eq!((on_a.parked, on_a.verified), (1, 0));
    let on_b = env.apply(&pool, R2, &set, &fb).await;
    assert_eq!((on_b.parked, on_b.verified), (0, 1), "B is not deferred");
    assert_eq!(class_at(&pool, &uri("b"), &rev_b).await, "verified");
}

// ---------------------------------------------------------------------------
// A did:web author whose host answers 429
// ---------------------------------------------------------------------------

/// A `did:web` author whose host answers `429`, with large parked
/// bundles on every relay: its own ops go `deferred_cap` past 4 MiB on each
/// relay, another DID's op on the same relay still parks and verifies; the
/// host's `429` is an attempt; its bundles settle `identity_unavailable` at
/// the 24-hour deadline.
#[crate::testing::cairn_test]
async fn a_did_web_429_author_fills_only_its_own_share(pool: PgPool) {
    let env = Env::start().await;
    let web = "did:web:busy.example";
    track_did(&pool, web, &["a", "b"]).await;
    track(&pool, "x").await;
    let set = tracked_set(&pool).await;
    let wrepo = Repo::for_did(web);
    env.id.answer(web, [Reply::status(429)]);
    let rev1 = next_rev();
    let (f1, c1) = create(&wrepo, &rev1, "a", "parks", 1);
    assert_eq!(env.apply(&pool, R1, &set, &f1).await.parked, 1);
    // Large bundles fill the author's 4 MiB on both relays.
    fill(&pool, R1, web, 1, DID_MAX_BYTES - 64, "w1x", 5, false).await;
    fill(&pool, R2, web, 1, DID_MAX_BYTES - 64, "w2x", 5, false).await;
    let rev2 = next_rev();
    let (f2, _) = create(&wrepo, &rev2, "b", "past 4 MiB", 2);
    let a = env.apply(&pool, R1, &set, &f2).await;
    let b = env.apply(&pool, R2, &set, &f2).await;
    assert_eq!((a.deferred_cap, b.deferred_cap), (1, 1));
    assert_eq!(
        class_at(&pool, &uri_of(web, "b"), &rev2).await,
        "deferred_cap"
    );
    assert!(gapped(&pool, web).await);

    // Another DID's op on the same relay parks and verifies.
    let repo = super::tests::author(DID);
    env.id.serve(&repo);
    let rev_x = next_rev();
    let (fx, _) = create(&repo, &rev_x, "x", "another author", 3);
    assert_eq!(env.apply(&pool, R1, &set, &fx).await.parked, 1);
    let report = env.verifier(&pool, 60).run_once().await.unwrap();
    assert_eq!(class_at(&pool, &uri("x"), &rev_x).await, "verified");
    let w = report.fetches.iter().find(|f| f.did == web).unwrap();
    assert!(
        matches!(w.outcome, Some(FetchOutcome::Failed { retried: 1, .. })),
        "a did:web host's 429 is an attempt: {w:?}"
    );

    // By 24 hours its bundle settles identity_unavailable: stored
    // unverified, no gap.
    clear_gaps(&pool).await;
    sqlx::query(
        "UPDATE relay_pending_verification SET created_at = created_at - interval '24 hours'
         WHERE did = $1 AND uri = $2",
    )
    .bind(web)
    .bind(uri_of(web, "a"))
    .execute(&pool)
    .await
    .unwrap();
    let report = env.verifier(&pool, 60).run_once().await.unwrap();
    assert_eq!(report.deadline.len(), 1);
    assert_eq!(report.deadline[0].class, Class::IdentityUnavailable);
    assert_eq!(
        class_at(&pool, &uri_of(web, "a"), &rev1).await,
        "identity_unavailable"
    );
    let stored: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM subject_snapshot WHERE uri = $1 AND cid = $2
         AND commit_proof_reason = 'identity_unavailable'",
    )
    .bind(uri_of(web, "a"))
    .bind(c1.to_string_base32())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stored, 1);
    assert!(!gapped(&pool, web).await);
}

// ---------------------------------------------------------------------------
// The failing-DID pool
// ---------------------------------------------------------------------------

/// Sixteen `did:web` DIDs park the relay full before their first fetch
/// fails (half with a `429` from their host, half with a `502`): during
/// that pass a resolving DID's op is `deferred_cap` with a gap; after the
/// fetches the excess over the pool's quarter settles `deferred_cap` at once,
/// oldest first (nothing stored, a gap per DID, never
/// `identity_unavailable`), and a resolving DID's op parks and verifies.
#[crate::testing::cairn_test]
async fn failing_dids_hold_the_room_only_until_their_fetch(pool: PgPool) {
    let env = Env::start().await;
    track(&pool, "a").await;
    track(&pool, "b").await;
    let set = tracked_set(&pool).await;
    let per_did = i32::try_from(DID_MAX_BUNDLES).unwrap();
    let dids: Vec<String> = (0..16)
        .map(|i| format!("did:web:fail{i:02}.example"))
        .collect();
    for (i, d) in dids.iter().enumerate() {
        let i = i32::try_from(i).unwrap();
        // DID 0 is the oldest.
        fill(
            &pool,
            R1,
            d,
            per_did,
            DID_MAX_BYTES / DID_MAX_BUNDLES,
            &format!("f{i}x"),
            100 - i,
            true,
        )
        .await;
        env.id
            .answer(d, [Reply::status(if i % 2 == 0 { 429 } else { 502 })]);
    }
    let repo = super::tests::author(DID);
    env.id.serve(&repo);
    let rev_a = next_rev();
    let (fa, _) = create(&repo, &rev_a, "a", "relay full", 1);
    let a = env.apply(&pool, R1, &set, &fa).await;
    assert_eq!((a.parked, a.deferred_cap), (0, 1), "the relay is full");
    assert!(gapped(&pool, DID).await);
    clear_gaps(&pool).await;

    let report = env.verifier(&pool, 60).run_once().await.unwrap();
    assert_eq!(report.fetches.len(), 16);
    let evicted: Vec<&str> = report
        .fetches
        .iter()
        .filter_map(|f| match &f.outcome {
            Some(FetchOutcome::Failed { evicted, .. }) => Some(evicted),
            _ => None,
        })
        .flatten()
        .map(|s| {
            assert_eq!(s.class, Class::DeferredCap);
            s.did.as_str()
        })
        .collect();
    let excess = RELAY_MAX_BUNDLES - POOL_MAX_BUNDLES;
    assert_eq!(i64::try_from(evicted.len()).unwrap(), excess);
    assert_eq!(
        count(
            &pool,
            &format!("SELECT count(*) FROM relay_pending_verification WHERE relay = '{R1}'")
        )
        .await,
        POOL_MAX_BUNDLES
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM hosting_event WHERE verification = 'deferred_cap' AND did LIKE 'did:web:fail%'"
        )
        .await,
        excess
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM hosting_event WHERE verification = 'identity_unavailable'"
        )
        .await,
        0,
        "a single failure never settles identity_unavailable"
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM subject_snapshot").await,
        0
    );
    // Oldest first: DIDs 0..12 are gone, 12..16 kept; a gap per evicted DID.
    for (i, d) in dids.iter().enumerate() {
        let left = bundles_of(&pool, d).await;
        if i < 12 {
            assert_eq!(left, 0, "{d}");
            assert!(gapped(&pool, d).await, "{d}");
        } else {
            assert_eq!(left, DID_MAX_BUNDLES, "{d}");
            assert!(!gapped(&pool, d).await, "{d}");
        }
    }

    // After that pass a resolving DID's op parks and verifies.
    let rev_b = next_rev();
    let (fb, _) = create(&repo, &rev_b, "b", "room again", 2);
    assert_eq!(env.apply(&pool, R1, &set, &fb).await.parked, 1);
    env.verifier(&pool, 60).run_once().await.unwrap();
    assert_eq!(class_at(&pool, &uri("b"), &rev_b).await, "verified");
}

/// A plc.directory `429` for many `did:plc` DIDs makes none of them
/// failing and evicts nothing.
#[crate::testing::cairn_test]
async fn a_directory_429_evicts_nothing(pool: PgPool) {
    let env = Env::start().await;
    let per_did = i32::try_from(DID_MAX_BUNDLES).unwrap();
    for i in 0..8 {
        let d = crate::testing::plc(&format!("ratelimited{i}"));
        fill(
            &pool,
            R1,
            &d,
            per_did,
            1000,
            &format!("p{i}x"),
            50 - i,
            true,
        )
        .await;
        env.id.answer(&d, [Reply::status(429)]);
    }
    let report = env.verifier(&pool, 60).run_once().await.unwrap();
    assert_eq!(report.fetches.len(), 8);
    assert!(
        report
            .fetches
            .iter()
            .all(|f| f.outcome == Some(FetchOutcome::NotAnAttempt))
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM relay_pending_verification").await,
        8 * DID_MAX_BUNDLES,
        "nothing evicted"
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM relay_pending_verification WHERE attempts > 0"
        )
        .await,
        0,
        "none failing"
    );
    assert_eq!(count(&pool, "SELECT count(*) FROM relay_gap").await, 0);
}

/// The failing-DID pool is enforced at park time too: a failing DID's new
/// op is `deferred_cap` once the pool's quarter is full on the relay, while
/// a resolving DID's op still parks.
#[crate::testing::cairn_test]
async fn the_failing_pool_is_enforced_when_a_bundle_parks(pool: PgPool) {
    let env = Env::start().await;
    let web = "did:web:down.example";
    track_did(&pool, web, &["a"]).await;
    track(&pool, "x").await;
    let set = tracked_set(&pool).await;
    // Four failing DIDs fill the pool's 500 bundles; the author is failing
    // (one tried bundle).
    let per_did = i32::try_from(DID_MAX_BUNDLES).unwrap();
    for i in 0..4 {
        fill(
            &pool,
            R1,
            &format!("did:web:pool{i}.example"),
            per_did,
            10,
            &format!("q{i}x"),
            5,
            false,
        )
        .await;
    }
    sqlx::query("UPDATE relay_pending_verification SET attempts = 1")
        .execute(&pool)
        .await
        .unwrap();
    fill(&pool, R2, web, 1, 10, "wx", 5, false).await;
    sqlx::query("UPDATE relay_pending_verification SET attempts = 1 WHERE did = $1")
        .bind(web)
        .execute(&pool)
        .await
        .unwrap();
    let wrepo = Repo::for_did(web);
    let rev = next_rev();
    let (f, _) = create(&wrepo, &rev, "a", "failing author", 1);
    let a = env.apply(&pool, R1, &set, &f).await;
    assert_eq!((a.parked, a.deferred_cap), (0, 1), "the pool is full on R1");
    let rev_x = next_rev();
    let (fx, _) = create(&super::tests::author(DID), &rev_x, "x", "resolving", 2);
    assert_eq!(env.apply(&pool, R1, &set, &fx).await.parked, 1);
}

// ---------------------------------------------------------------------------
// Settling never delays the main relay passes
// ---------------------------------------------------------------------------

/// While the deferral worker waits on a 5 s `did:web` fetch, the
/// main relay worker still expires a missing rev into a DID gap and makes a
/// due follow-up read.
#[crate::testing::cairn_test]
async fn a_slow_fetch_does_not_delay_the_missing_rev_deadline_or_the_followup(pool: PgPool) {
    let env = Env::start().await;
    let web = "did:web:stall.example";
    track_did(&pool, web, &["a"]).await;
    track(&pool, "a").await;
    let set = tracked_set(&pool).await;
    let wrepo = Repo::for_did(web);
    env.id.answer(
        web,
        [Reply::json(200, &wrepo.document()).delay(Duration::from_secs(6))],
    );
    let (f, _) = create(&wrepo, &next_rev(), "a", "stalls", 1);
    assert_eq!(env.apply(&pool, R1, &set, &f).await.parked, 1);
    let verifier = deferral::start_every(env.verifier(&pool, 60), Duration::from_millis(20));
    until_fetched(&env.id, web, 1, 3).await;

    // A missing rev past its 60 s deadline, and a due follow-up read.
    let seen = (Utc::now() - TimeDelta::minutes(2)).to_rfc3339();
    sqlx::query("INSERT INTO relay_chain (relay, did, missing_revs) VALUES ($1, $2, $3)")
        .bind(R1)
        .bind(DID)
        .bind(json!([{"rev": "3kaaaaaaaaa22", "first_seen_at": seen}]))
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO subject_record_state (uri, did, relay_followup_due) VALUES ($1, $2, clock_timestamp())
         ON CONFLICT (uri) DO UPDATE SET relay_followup_due = clock_timestamp()",
    )
    .bind(uri("a"))
    .bind(DID)
    .execute(&pool)
    .await
    .unwrap();
    let p = pds().await;
    let stub = p.stub;
    let worker = super::start_worker_every(
        pool.clone(),
        p.resolver,
        p.client,
        crate::testing::own_takedown_rule(),
        Duration::from_millis(50),
    );
    let started = Instant::now();
    loop {
        let expired = count(
            &pool,
            &format!(
                "SELECT count(*) FROM relay_chain WHERE did = '{DID}' AND missing_revs = '[]'::jsonb"
            ),
        )
        .await
            == 1;
        // The expired rev's DID gap is served by the same passes (the row
        // is consumed), so the expiry is read off the chain row.
        let read = stub.requests().iter().any(|r| r.path.starts_with("/xrpc/"));
        if expired && read {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "the earlier passes were delayed: expired {expired}, read {read}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // The slow fetch is still in flight: its bundle is untouched.
    let attempts = || async {
        sqlx::query_scalar::<_, i32>(
            "SELECT attempts FROM relay_pending_verification WHERE did = $1",
        )
        .bind(web)
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    assert_eq!(attempts().await, 0);
    worker.abort();
    verifier.abort();
    // Its timeout (5 s) is an attempt; wait for it so no task outlives the
    // test's database.
    while attempts().await == 0 {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "never timed out"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The bounds, the retry schedule and the deadline are the documented ones,
/// and the `429` rule tells the directory from a `did:web` host.
#[test]
fn the_bound_constants_are_the_documented_ones() {
    assert_eq!(RELAY_MAX_BUNDLES, 2_000);
    assert_eq!(RELAY_MAX_BYTES, 64 * 1024 * 1024);
    assert_eq!((DID_MAX_BUNDLES, DID_MAX_BYTES), (125, 4 * 1024 * 1024));
    assert_eq!(URI_MAX_BUNDLES, 20);
    assert_eq!(
        (POOL_MAX_BUNDLES, deferral::POOL_MAX_BYTES),
        (RELAY_MAX_BUNDLES / 4, RELAY_MAX_BYTES / 4)
    );
    assert_eq!(RETRY_MINUTES, [1, 5, 15, 60, 240]);
    assert_eq!(deferral::DEADLINE, TimeDelta::hours(24));
    assert!(deferral::counts_as_attempt(
        "did:web:a.example",
        &crate::clients::did::ResolveError::Status(429)
    ));
    assert!(!deferral::counts_as_attempt(
        "did:plc:abczaaaaaaaaaaaaaaaaaaaa",
        &crate::clients::did::ResolveError::Status(429)
    ));
    assert!(deferral::counts_as_attempt(
        "did:plc:abczaaaaaaaaaaaaaaaaaaaa",
        &crate::clients::did::ResolveError::Status(410)
    ));
}

/// A bundle the database refuses to settle is refused itself (a DID gap,
/// nothing stored), and the bundles after it settle in the same pass.
#[crate::testing::cairn_test]
async fn a_bundle_that_cannot_be_stored_holds_up_no_other(pool: PgPool) {
    let env = Env::start().await;
    let (bad, good) = (
        "did:plc:unstorablezaaaaaaaaaaaaa",
        "did:plc:storablezaaaaaaaaaaaaaaa",
    );
    track_did(&pool, bad, &["a"]).await;
    track_did(&pool, good, &["a"]).await;
    let set = tracked_set(&pool).await;
    let mut revs = Vec::new();
    for (did, seq) in [(bad, 1), (good, 2)] {
        let rev = next_rev();
        let (f, _) = create(&Repo::for_did(did), &rev, "a", "held a day", seq);
        assert_eq!(env.apply(&pool, R1, &set, &f).await.parked, 1);
        revs.push(rev);
    }
    // Both are past the deadline, the bad one first.
    sqlx::query(
        "UPDATE relay_pending_verification
         SET created_at = clock_timestamp() - make_interval(hours => CASE WHEN did = $1 THEN 26
                                                                          ELSE 25 END)",
    )
    .bind(bad)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(&format!(
        "ALTER TABLE subject_snapshot ADD CONSTRAINT refused_by_the_test
             CHECK (did <> '{bad}') NOT VALID"
    ))
    .execute(&pool)
    .await
    .unwrap();
    let report = env.verifier(&pool, 60).run_once().await.unwrap();
    let classes: Vec<(&str, Class)> = report
        .deadline
        .iter()
        .map(|s| (s.did.as_str(), s.class))
        .collect();
    assert_eq!(
        classes,
        [
            (bad, Class::DeferredCap),
            (good, Class::IdentityUnavailable)
        ]
    );
    assert_eq!(versions(&pool, &uri_of(bad, "a")).await, 0);
    assert_eq!(versions(&pool, &uri_of(good, "a")).await, 1);
    assert!(gapped(&pool, bad).await, "read again at its PDS");
    assert_eq!(
        class_at(&pool, &uri_of(good, "a"), &revs[1]).await,
        "identity_unavailable"
    );
    assert_eq!(bundles_of(&pool, bad).await, 0);
    assert_eq!(bundles_of(&pool, good).await, 0);
}
