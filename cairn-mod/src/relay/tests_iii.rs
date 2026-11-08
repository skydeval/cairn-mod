//! what verification outcomes write at the consumer (and when
//! a parked bundle settles), against genuine and tampered signed frames
//! (relay-verification items 1, 2, 2b, 3a–3c, 14, 14b, 14c, 15b, 15f,
//! 15g, 15l;).
//!
//! The takedown flag and the relay-evidence predicate are 's: the
//! replay items assert `signed_state` and the signed-rev mark only. The
//! chain's commit-level rule is 's and has its own tests
//! (`tests_iv`). The park bounds (`deferred_cap`) are 's.

use chrono::{DateTime, TimeDelta, Utc};
use proto_blue::lex_data::Cid;
use sqlx::PgPool;

use super::apply::{CommitApplied, CommitLevel, apply_commit};
use super::car_index::CarIndex;
use super::chain::tid_at;
use super::frame::Action;
use super::outcome::{SettleKey, settle_bundle};
use super::signed_repo::{
    AuthorKey, CommitFrame, FrameOp, HostileNode, Repo, SignedCommit, far_future_rev, hostile,
    top_bit_rev,
};
use super::tests::{
    Capture, DID, R1, R2, author, both_curves, count, curve, idle_resolver, last_rev, path, post,
    track, tracked_set, uri, verifying_resolver,
};

// Every case here signs: each runs once per curve.
both_curves!(
    a_genuine_update_is_verified_with_a_proof_that_re_verifies_and_raises_the_mark,
    each_refused_class_stores_nothing_writes_its_class_and_its_gap,
    a_mixed_frame_steps_once_stores_one_version_and_gaps_once,
    a_forged_first_copy_is_raised_by_the_genuine_one,
    a_forged_copy_settling_bad_signature_leaves_a_verified_row,
    a_forged_first_copy_then_a_genuine_identity_unavailable_one,
    a_replayed_commit_with_made_up_ops_is_verified_older_state,
    with_no_mark_a_commit_before_the_floor_is_older_state,
    a_far_future_rev_never_raises_the_mark,
    verified_without_content_until_a_copy_carries_the_block,
    keyless_failure_frames_are_held_to_the_op_cap,
    a_proof_without_content_is_taken_by_a_later_store,
    a_copy_with_the_block_of_a_proved_commit_is_stored_not_parked,
    a_commit_with_no_tracked_op_is_checked_but_never_deferred,
);
use super::tracked::TrackedSet;
use super::verify::{self, Class, Found, FrameKind, KeyCheck, Lookup};
use crate::clients::did::DidResolver;
use crate::model::record::{decode_block, value_to_json};
use crate::model::snapshot::{NewVersion, Provenance, SourceKind, store_version};
use crate::testing::identity::Identity;
use crate::testing::{EventFixture, TestSubject, VersionFixture};

const COLL: &str = "app.bsky.feed.post";

/// A rev `secs` from now, on the author's clock.
fn rev_at(secs: i64) -> String {
    tid_at(Utc::now() + TimeDelta::seconds(secs))
}

/// The test author's commit of `ops` at `rev`, carrying `records`.
fn signed(
    rev: &str,
    ops: &[(Action, String, Option<Cid>)],
    records: &[(Cid, Vec<u8>)],
) -> SignedCommit {
    author(DID).commit(rev, ops, records)
}

fn create(rkey: &str, cid: &Cid) -> (Action, String, Option<Cid>) {
    (Action::Create, path(rkey), Some(cid.clone()))
}

fn update(rkey: &str, cid: &Cid) -> (Action, String, Option<Cid>) {
    (Action::Update, path(rkey), Some(cid.clone()))
}

async fn apply_with(
    pool: &PgPool,
    relay: &str,
    set: &TrackedSet,
    resolver: &DidResolver,
    f: &CommitFrame,
) -> CommitApplied {
    apply_commit(pool, relay, &f.decoded(), set, resolver)
        .await
        .unwrap()
}

/// Applied with a current document for the author.
async fn verified(pool: &PgPool, relay: &str, set: &TrackedSet, f: &CommitFrame) -> CommitApplied {
    apply_with(pool, relay, set, &verifying_resolver(pool).await, f).await
}

/// Applied with no current document (the op is deferred).
async fn deferred(pool: &PgPool, relay: &str, set: &TrackedSet, f: &CommitFrame) -> CommitApplied {
    apply_with(pool, relay, set, &idle_resolver(), f).await
}

type RowT = (
    String,
    String,
    i64,
    Option<bool>,
    Option<String>,
    Option<String>,
    Option<String>,
);

/// `(verification, relay, seq, content_held, signed_state, signed_rev,
/// commit_cid)` of the record row of `uri` at `rev`.
async fn row(pool: &PgPool, uri: &str, rev: &str) -> RowT {
    sqlx::query_as(
        "SELECT verification, relay, seq, content_held, signed_state, signed_rev, commit_cid
         FROM hosting_event WHERE kind = 'record' AND uri = $1 AND rev = $2",
    )
    .bind(uri)
    .bind(rev)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn class_of(pool: &PgPool, uri: &str) -> String {
    sqlx::query_scalar("SELECT verification FROM hosting_event WHERE kind = 'record' AND uri = $1")
        .bind(uri)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn gapped(pool: &PgPool) -> bool {
    count(
        pool,
        &format!("SELECT count(*) FROM relay_gap WHERE did = '{DID}'"),
    )
    .await
        > 0
}

async fn clear_gaps(pool: &PgPool) {
    sqlx::query("DELETE FROM relay_gap")
        .execute(pool)
        .await
        .unwrap();
}

async fn stored(pool: &PgPool, uri: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM subject_snapshot WHERE uri = $1")
        .bind(uri)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn mark(pool: &PgPool, uri: &str) -> Option<String> {
    sqlx::query_scalar("SELECT relay_signed_rev FROM subject_record_state WHERE uri = $1")
        .bind(uri)
        .fetch_optional(pool)
        .await
        .unwrap()
        .flatten()
}

async fn followup_queued(pool: &PgPool, uri: &str) -> bool {
    sqlx::query_scalar(
        "SELECT relay_followup_due <> '-infinity' FROM subject_record_state WHERE uri = $1",
    )
    .bind(uri)
    .fetch_optional(pool)
    .await
    .unwrap()
    .unwrap_or(false)
}

async fn bundle_of(pool: &PgPool, relay: &str) -> (i64, DateTime<Utc>) {
    sqlx::query_as("SELECT id, created_at FROM relay_pending_verification WHERE relay = $1")
        .bind(relay)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// `(commit_proof, commit_proof_reason, commit_proof_rev, commit_proof_cid)`.
type ProofCols = (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

async fn proof_cols(pool: &PgPool, uri: &str, cid: &Cid) -> ProofCols {
    sqlx::query_as(
        "SELECT commit_proof, commit_proof_reason, commit_proof_rev, commit_proof_cid
         FROM subject_snapshot WHERE uri = $1 AND cid = $2",
    )
    .bind(uri)
    .bind(cid.to_string_base32())
    .fetch_one(pool)
    .await
    .unwrap()
}

fn key() -> String {
    author(DID).key().multibase()
}

/// : a genuine update is stored verified, its proof row
/// re-verifies on its own, and the URI's signed-rev mark is raised.
async fn a_genuine_update_is_verified_with_a_proof_that_re_verifies_and_raises_the_mark(
    pool: PgPool,
) {
    track(&pool, "a").await;
    let set = tracked_set(&pool).await;
    let (v1, b1) = post("first");
    let (v2, b2) = post("edited");
    let (r1, r2) = (rev_at(-30), rev_at(-20));
    let first = signed(&r1, &[create("a", &v1)], &[(v1.clone(), b1)]);
    verified(&pool, R1, &set, &first.frame(1)).await;
    assert_eq!(mark(&pool, &uri("a")).await, Some(r1.clone()));
    let edit = signed(&r2, &[update("a", &v2)], &[(v2.clone(), b2)]);
    let a = verified(&pool, R1, &set, &edit.frame(2)).await;
    assert_eq!((a.written, a.verified, a.stored, a.gap), (1, 1, 1, false));
    assert_eq!(
        a.commit,
        Some(CommitLevel::Verified {
            data: edit.data.clone()
        })
    );

    // The version: stored, still source_asserted, with its commit proof.
    let commit_cid = edit.cid.to_string_base32();
    assert_eq!(
        proof_cols(&pool, &uri("a"), &v2).await,
        (
            Some("verified".into()),
            None,
            Some(r2.clone()),
            Some(commit_cid.clone())
        )
    );
    let (prov, live): (String, Option<String>) = sqlx::query_as(
        "SELECT s.provenance, r.current_cid FROM subject_snapshot s
         JOIN subject_record_state r ON r.uri = s.uri WHERE s.uri = $1 AND s.cid = $2",
    )
    .bind(uri("a"))
    .bind(v2.to_string_base32())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((prov.as_str(), live), ("source_asserted", None), "");

    // The row: verified newer state with its content, dated by arrival.
    assert_eq!(
        row(&pool, &uri("a"), &r2).await,
        (
            "verified".into(),
            R1.into(),
            2,
            Some(true),
            Some("newer".into()),
            Some(r2.clone()),
            Some(commit_cid.clone())
        )
    );
    let same: bool = sqlx::query_scalar(
        "SELECT evidence_at = received_at FROM hosting_event WHERE uri = $1 AND rev = $2",
    )
    .bind(uri("a"))
    .bind(&r2)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(same);
    assert_eq!(mark(&pool, &uri("a")).await, Some(r2.clone()), "raised");
    assert!(followup_queued(&pool, &uri("a")).await);

    // The proof row re-verifies with nothing but its own blocks and key.
    let (blocks, key_mb, source, host, row_commit): (Vec<u8>, String, String, String, String) =
        sqlx::query_as(
            "SELECT blocks, key, proof_source, proof_host, commit_cid FROM relay_proof
             WHERE uri = $1 AND cid = $2",
        )
        .bind(uri("a"))
        .bind(v2.to_string_base32())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        (key_mb.as_str(), source.as_str(), host.as_str()),
        (key().as_str(), "relay", R1)
    );
    assert_eq!(row_commit, commit_cid);
    let mut index = CarIndex::new(&blocks);
    let commit = verify::check_commit(&mut index, FrameKind::Proof { did: DID }).unwrap();
    assert_eq!(commit.rev, r2);
    assert!(matches!(
        verify::verify_with_key(&commit, Some(&key_mb)),
        KeyCheck::Verified { .. }
    ));
    let found = Lookup::new().find(&mut index, &commit.data, path("a").as_bytes());
    assert_eq!(found.outcome, Ok(Found::Present(v2.clone())));
    assert_eq!(index.block(&v2), None, "never the record block");
}

/// : each refused class (each built by one tamper) stores
/// nothing, writes its class on the row, queues the follow-up read, and
/// writes a DID gap except `mst_invalid` (the author's). A bad 64-byte
/// signature is `pending` at the consumer (the chain steps, as in )
/// and `bad_signature` with a gap when its bundle settles.
async fn each_refused_class_stores_nothing_writes_its_class_and_its_gap(pool: PgPool) {
    let (other, _) = post("not the commit");
    let (v, b) = post("a record");
    let (hv, _) = super::signed_repo::record(COLL, 1);
    let (tree, target) = hostile(HostileNode::UnsortedKeys, COLL, &hv);
    let hostile_rkey = target.rsplit('/').next().unwrap().to_owned();
    let names = [
        "missing",
        "invalid",
        "mismatch",
        "shortsig",
        "wrongcid",
        "incomplete",
        hostile_rkey.as_str(),
    ];
    for n in names {
        track(&pool, n).await;
    }
    let set = tracked_set(&pool).await;
    let op = |n: &str| [create(n, &v)];
    let block = || [(v.clone(), b.clone())];
    let cases: Vec<(&str, CommitFrame, Class, bool)> = vec![
        (
            "missing",
            signed(&rev_at(-60), &op("missing"), &block())
                .frame(1)
                .with_commit_field(Some(other.clone())),
            Class::CommitMissing,
            true,
        ),
        (
            "invalid",
            signed(&top_bit_rev(), &op("invalid"), &block()).frame(2),
            Class::CommitInvalid,
            true,
        ),
        (
            "mismatch",
            signed(&rev_at(-58), &op("mismatch"), &block())
                .frame(3)
                .with_rev(&rev_at(-1000)),
            Class::FrameMismatch,
            true,
        ),
        (
            "shortsig",
            signed(&rev_at(-57), &op("shortsig"), &block())
                .sig_len(63)
                .frame(4),
            Class::BadSignature,
            true,
        ),
        (
            "wrongcid",
            signed(&rev_at(-56), &op("wrongcid"), &block())
                .frame(5)
                .with_op_cid(0, Some(other.clone())),
            Class::MstMismatch,
            true,
        ),
        (
            "incomplete",
            {
                let s = signed(&rev_at(-55), &op("incomplete"), &block());
                let nodes = s.path_nodes(&path("incomplete"));
                s.frame(6).without_block(nodes.last().unwrap())
            },
            Class::MstIncomplete,
            true,
        ),
        (
            hostile_rkey.as_str(),
            signed(&rev_at(-54), &[update(&hostile_rkey, &hv)], &[])
                .over_tree(tree)
                .frame(7),
            Class::MstInvalid,
            false,
        ),
    ];
    for (i, (name, frame, class, gaps)) in cases.into_iter().enumerate() {
        clear_gaps(&pool).await;
        // A relay of its own: its first commit, so the chain adds no gap of
        // its own (a top-bit rev still does: `relay_invalid_rev`).
        let relay = format!("wss://relay-{i}.example");
        let a = verified(&pool, &relay, &set, &frame).await;
        assert_eq!(class_of(&pool, &uri(name)).await, class.as_str(), "{name}");
        assert_eq!(stored(&pool, &uri(name)).await, 0, "{name}: nothing stored");
        assert_eq!(gapped(&pool).await, gaps, "{name}: the DID gap");
        assert_eq!(a.gap, gaps, "{name}");
        assert_eq!((a.written, a.refused), (1, 1), "{name}");
        assert!(followup_queued(&pool, &uri(name)).await, "{name}");
        if class.keyless() && !matches!(class, Class::MstMismatch | Class::MstIncomplete) {
            assert_eq!(a.commit, Some(CommitLevel::Failed(class)), "{name}");
        }
    }
    assert_eq!(
        count(&pool, "SELECT count(*) FROM relay_pending_verification").await,
        0,
        "nothing refused is parked"
    );

    // A bad 64-byte signature: pending at the consumer, then bad_signature.
    track(&pool, "forged").await;
    let set = tracked_set(&pool).await;
    clear_gaps(&pool).await;
    let r = rev_at(-50);
    let forged = signed(&r, &[create("forged", &v)], &block())
        .flipped_sig()
        .frame(8);
    let a = verified(&pool, "wss://relay-forged.example", &set, &forged).await;
    assert_eq!((a.parked, a.gap), (1, false));
    assert_eq!(a.commit, Some(CommitLevel::NotVerified));
    assert_eq!(class_of(&pool, &uri("forged")).await, "pending");
    assert_eq!(
        last_rev(&pool, "wss://relay-forged.example", DID).await,
        Some(r.clone()),
        "the chain steps on a pending frame"
    );
    let (id, _) = bundle_of(&pool, "wss://relay-forged.example").await;
    let s = settle_bundle(&pool, id, SettleKey::Fetched(Some(&key())))
        .await
        .unwrap()
        .unwrap();
    assert_eq!((s.class, s.written.gap), (Class::BadSignature, true));
    assert_eq!(class_of(&pool, &uri("forged")).await, "bad_signature");
    assert_eq!(stored(&pool, &uri("forged")).await, 0);
    assert!(gapped(&pool).await);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM relay_pending_verification").await,
        0
    );
}

/// item 2b: a mixed frame (the commit verifies, one op verified, one
/// `mst_mismatch`): the chain steps once on the signed rev, one version is
/// stored, one DID gap.
async fn a_mixed_frame_steps_once_stores_one_version_and_gaps_once(pool: PgPool) {
    track(&pool, "a").await;
    track(&pool, "b").await;
    let set = tracked_set(&pool).await;
    let (va, ba) = post("a");
    let (vb, bb) = post("b");
    let (forged, _) = post("forged b");
    let r = rev_at(-30);
    let f = signed(
        &r,
        &[create("a", &va), create("b", &vb)],
        &[(va.clone(), ba), (vb.clone(), bb)],
    )
    .frame(1)
    .with_op_cid(1, Some(forged));
    let a = verified(&pool, R1, &set, &f).await;
    assert_eq!((a.verified, a.refused, a.stored, a.gap), (1, 1, 1, true));
    assert_eq!(class_of(&pool, &uri("a")).await, "verified");
    assert_eq!(class_of(&pool, &uri("b")).await, "mst_mismatch");
    assert_eq!(stored(&pool, &uri("a")).await, 1);
    assert_eq!(stored(&pool, &uri("b")).await, 0);
    assert_eq!(last_rev(&pool, R1, DID).await, Some(r));
    let ops: i32 = sqlx::query_scalar("SELECT ops_count FROM relay_chain WHERE relay = $1")
        .bind
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(ops, 2, "one step, both ops counted once");
    assert_eq!(
        count(&pool, "SELECT count(*) FROM relay_gap").await,
        1,
        "one DID gap row"
    );
}

/// item 3a: a forged first copy (refused), then the genuine copy from
/// relay B: the row is raised, its relay and seq replaced, the block stored,
/// and no second follow-up queued (a raised copy is still a copy).
async fn a_forged_first_copy_is_raised_by_the_genuine_one(pool: PgPool) {
    track(&pool, "a").await;
    let set = tracked_set(&pool).await;
    let (v, b) = post("genuine");
    let r = rev_at(-30);
    let s = signed(&r, &[create("a", &v)], &[(v.clone(), b)]);
    let first = verified(&pool, R1, &set, &s.frame(10).with_commit_field(None)).await;
    assert_eq!(first.written, 1);
    assert_eq!(row(&pool, &uri("a"), &r).await.0, "commit_missing");
    sqlx::query("UPDATE subject_record_state SET relay_followup_due = '-infinity'")
        .execute(&pool)
        .await
        .unwrap();
    let second = verified(&pool, R2, &set, &s.frame(20)).await;
    assert_eq!((second.written, second.copies, second.stored), (0, 1, 1));
    let (class, relay, seq, held, state, _, commit_cid) = row(&pool, &uri("a"), &r).await;
    assert_eq!(
        (class.as_str(), relay.as_str(), seq, held, state.as_deref()),
        ("verified", R2, 20, Some(true), Some("newer"))
    );
    assert_eq!(commit_cid, Some(s.cid.to_string_base32()));
    assert_eq!(stored(&pool, &uri("a")).await, 1);
    assert!(
        !followup_queued(&pool, &uri("a")).await,
        "no second follow-up"
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM hosting_event").await,
        1,
        "one row per op"
    );
}

/// item 3b: genuine and verified first, then a forged copy (a bad
/// 64-byte signature) settles `bad_signature`: the row stays verified, and
/// the settle writes its gap.
async fn a_forged_copy_settling_bad_signature_leaves_a_verified_row(pool: PgPool) {
    track(&pool, "a").await;
    let set = tracked_set(&pool).await;
    let r = rev_at(-30);
    // A delete (absence): its row holds no content, so the forged copy is
    // parked rather than taken by the content-held shortcut.
    let s = signed(&r, &[(Action::Delete, path("a"), None)], &[]);
    verified(&pool, R1, &set, &s.frame(1)).await;
    assert_eq!(row(&pool, &uri("a"), &r).await.0, "verified");
    clear_gaps(&pool).await;
    let forged = verified(&pool, R2, &set, &s.clone().flipped_sig().frame(2)).await;
    assert_eq!((forged.parked, forged.copies), (1, 1));
    assert_eq!(
        row(&pool, &uri("a"), &r).await.0,
        "verified",
        "pending never lowers"
    );
    let (id, _) = bundle_of(&pool, R2).await;
    let settled = settle_bundle(&pool, id, SettleKey::Fetched(Some(&key())))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(settled.class, Class::BadSignature);
    let (class, relay, seq, ..) = row(&pool, &uri("a"), &r).await;
    assert_eq!((class.as_str(), relay.as_str(), seq), ("verified", R1, 1));
    assert!(gapped(&pool).await, "the weaker outcome still gaps");
}

/// item 3c (and 15e's first case): a forged first copy, then relay B's
/// genuine copy deferred; the forged bundle settles `bad_signature` while
/// B's is parked (the row stays `pending`), then B's settles
/// `identity_unavailable`: the row becomes stored-unverified evidence with
/// B's relay and seq, dated by B's frame, and the block is stored
/// unverified. A settle of a bundle already gone settles nothing.
async fn a_forged_first_copy_then_a_genuine_identity_unavailable_one(pool: PgPool) {
    track(&pool, "a").await;
    let set = tracked_set(&pool).await;
    let (v, b) = post("genuine");
    let r = rev_at(-30);
    let s = signed(&r, &[create("a", &v)], &[(v.clone(), b)]);
    let forged = verified(&pool, R1, &set, &s.clone().flipped_sig().frame(1)).await;
    assert_eq!(forged.parked, 1);
    let genuine = deferred(&pool, R2, &set, &s.frame(7)).await;
    assert_eq!((genuine.parked, genuine.copies), (1, 1));
    assert_eq!(row(&pool, &uri("a"), &r).await.0, "pending");
    assert_eq!(
        stored(&pool, &uri("a")).await,
        0,
        "parked blocks are not versions"
    );

    let (forged_id, _) = bundle_of(&pool, R1).await;
    let (genuine_id, genuine_at) = bundle_of(&pool, R2).await;
    let s1 = settle_bundle(&pool, forged_id, SettleKey::Fetched(Some(&key())))
        .await
        .unwrap()
        .unwrap();
    assert_eq!((s1.class, s1.written.gap), (Class::BadSignature, true));
    assert_eq!(
        row(&pool, &uri("a"), &r).await.0,
        "pending",
        "another bundle of the row is parked"
    );
    let s2 = settle_bundle(&pool, genuine_id, SettleKey::Unavailable)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s2.class, Class::IdentityUnavailable);
    let (class, relay, seq, held, state, ..) = row(&pool, &uri("a"), &r).await;
    assert_eq!(
        (class.as_str(), relay.as_str(), seq, held, state),
        ("identity_unavailable", R2, 7, None, None)
    );
    let evidence_at: DateTime<Utc> =
        sqlx::query_scalar("SELECT evidence_at FROM hosting_event WHERE uri = $1")
            .bind(uri("a"))
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        evidence_at, genuine_at,
        "dated by its frame, not the settle"
    );
    assert_eq!(
        proof_cols(&pool, &uri("a"), &v).await,
        (
            Some("unverified".into()),
            Some("identity_unavailable".into()),
            None,
            None
        )
    );
    let source_relay: Option<String> =
        sqlx::query_scalar("SELECT source_relay FROM subject_snapshot WHERE uri = $1")
            .bind(uri("a"))
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(source_relay.as_deref(), Some);
    // Settled bundles are gone; settling one again settles nothing.
    assert!(
        settle_bundle(&pool, genuine_id, SettleKey::Unavailable)
            .await
            .unwrap()
            .is_none()
    );
}

/// : a replay of an old genuine commit with a made-up delete of
/// a record created later and a made-up update of an untouched record:
/// each verifies as state at R, and is older state (R is at or below the
/// URI's mark); the mark is unchanged.
async fn a_replayed_commit_with_made_up_ops_is_verified_older_state(pool: PgPool) {
    track(&pool, "b").await;
    track(&pool, "c").await;
    let set = tracked_set(&pool).await;
    let (yb, bb) = post("b original");
    let (yb2, bb2) = post("b edited");
    let (zc, bc) = post("c");
    let (xa, _) = post("a, untracked");
    let (r0, r1, r2) = (rev_at(-50), rev_at(-40), rev_at(-30));
    verified(
        &pool,
        R1,
        &set,
        &signed(&r0, &[create("b", &yb)], &[(yb.clone(), bb)]).frame(1),
    )
    .await;
    let old = signed(&r1, &[create("a", &xa)], &[]);
    verified(&pool, R1, &set, &old.frame(2)).await;
    verified(
        &pool,
        R1,
        &set,
        &signed(
            &r2,
            &[create("c", &zc), update("b", &yb2)],
            &[(zc.clone(), bc), (yb2.clone(), bb2)],
        )
        .frame(3),
    )
    .await;
    assert_eq!(row(&pool, &uri("b"), &r2).await.4.as_deref(), Some("newer"));
    assert_eq!(mark(&pool, &uri("b")).await, Some(r2.clone()));
    assert_eq!(mark(&pool, &uri("c")).await, Some(r2.clone()));

    // The old commit replayed by relay B with ops of its own.
    let mut replay = old.frame(9);
    replay.ops = vec![
        FrameOp {
            action: Action::Delete,
            path: path("c"),
            cid: None,
            prev: None,
        },
        FrameOp {
            action: Action::Update,
            path: path("b"),
            cid: Some(yb.clone()),
            prev: None,
        },
    ];
    let a = verified(&pool, R2, &set, &replay).await;
    assert_eq!((a.verified, a.gap), (2, false));
    for rkey in ["c", "b"] {
        let (class, _, _, _, state, signed_rev, _) = row(&pool, &uri(rkey), &r1).await;
        assert_eq!(
            (class.as_str(), state.as_deref(), signed_rev.as_deref()),
            ("verified", Some("older"), Some(r1.as_str())),
            "{rkey}"
        );
        assert_eq!(mark(&pool, &uri(rkey)).await, Some(r2.clone()), "{rkey}");
    }
}

/// item 14b and r9 N4: with no mark, R before the URI's floor is older
/// state: the floor is the earliest held version (captured from the PDS
/// only) minus 5 minutes, or, with none held, the URI's first moderation
/// event minus 5 minutes. A genuine commit after the floor is newer.
async fn with_no_mark_a_commit_before_the_floor_is_older_state(pool: PgPool) {
    track(&pool, "p").await;
    track(&pool, "q").await;
    let set = tracked_set(&pool).await;
    let (vp, bp) = post("p from the pds");
    VersionFixture::new(&TestSubject::public_post(DID, "p"), &vp.to_string_base32())
        .value(bp)
        .from_pds()
        .insert(&pool)
        .await;
    let hour_ago = rev_at(-3600);
    verified(
        &pool,
        R1,
        &set,
        &signed(&hour_ago, &[update("p", &vp)], &[]).frame(1),
    )
    .await;
    let (class, _, _, held, state, ..) = row(&pool, &uri("p"), &hour_ago).await;
    assert_eq!(
        (class.as_str(), held, state.as_deref()),
        ("verified", Some(true), Some("older"))
    );
    // The PDS version now carries the proof.
    assert_eq!(
        proof_cols(&pool, &uri("p"), &vp).await.0.as_deref(),
        Some("verified")
    );

    // N4: no version held, so the floor is the report's time.
    let (vq, _) = post("q");
    let old = rev_at(-3590);
    verified(
        &pool,
        R1,
        &set,
        &signed(&old, &[create("q", &vq)], &[]).frame(2),
    )
    .await;
    assert_eq!(
        row(&pool, &uri("q"), &old).await.4.as_deref(),
        Some("older")
    );
    let (vq2, _) = post("q edited");
    let recent = rev_at(-10);
    verified(
        &pool,
        R1,
        &set,
        &signed(&recent, &[update("q", &vq2)], &[]).frame(3),
    )
    .await;
    assert_eq!(
        row(&pool, &uri("q"), &recent).await.4.as_deref(),
        Some("newer")
    );
    assert_eq!(mark(&pool, &uri("q")).await, Some(recent));
}

/// item 14c: an author-signed far-future rev verifies but never raises
/// the mark (older state); a later genuine op is still newer state.
async fn a_far_future_rev_never_raises_the_mark(pool: PgPool) {
    track(&pool, "f").await;
    let set = tracked_set(&pool).await;
    let (v1, _) = post("far");
    let far = far_future_rev();
    let a = verified(
        &pool,
        R1,
        &set,
        &signed(&far, &[create("f", &v1)], &[]).frame(1),
    )
    .await;
    assert_eq!(a.verified, 1);
    assert_eq!(
        row(&pool, &uri("f"), &far).await.4.as_deref(),
        Some("older")
    );
    assert_eq!(mark(&pool, &uri("f")).await, None);
    let (v2, _) = post("now");
    let now = rev_at(-5);
    verified(
        &pool,
        R1,
        &set,
        &signed(&now, &[update("f", &v2)], &[]).frame(2),
    )
    .await;
    assert_eq!(
        row(&pool, &uri("f"), &now).await.4.as_deref(),
        Some("newer")
    );
    assert_eq!(mark(&pool, &uri("f")).await, Some(now));
}

/// item 15b: a verified newer-state update with its block stripped, and
/// one from a relay at its 20-version cap, are verified without content
/// (`content_held = false`, nothing stored); a later copy that carries the
/// block stores it and sets `content_held`.
async fn verified_without_content_until_a_copy_carries_the_block(pool: PgPool) {
    let cap = Capture::default();
    let _guard = cap.install();
    track(&pool, "s").await;
    track(&pool, "t").await;
    let set = tracked_set(&pool).await;

    let (vs, bs) = post("s edit");
    let r = rev_at(-20);
    let s = signed(&r, &[update("s", &vs)], &[(vs.clone(), bs)]);
    let a = verified(&pool, R1, &set, &s.frame(1).without_block(&vs)).await;
    assert_eq!((a.verified, a.stored), (1, 0));
    let (_, _, _, held, state, ..) = row(&pool, &uri("s"), &r).await;
    assert_eq!((held, state.as_deref()), (Some(false), Some("newer")));
    assert_eq!(stored(&pool, &uri("s")).await, 0);
    let b = verified(&pool, R2, &set, &s.frame(2)).await;
    assert_eq!((b.copies, b.stored), (1, 1));
    assert_eq!(row(&pool, &uri("s"), &r).await.3, Some(true));

    // R1 already holds 20 unraised versions of t.
    for i in 0..20 {
        sqlx::query(
            "INSERT INTO subject_snapshot (uri, did, cid, value_cbor, source, cid_source,
                 provenance, source_relay, fetched_at, observed_at)
             VALUES ($1, $2, $3, '\\xa0', 'relay', 'given', 'source_asserted', $4,
                     clock_timestamp(), clock_timestamp())",
        )
        .bind(uri("t"))
        .bind(DID)
        .bind(format!("bafyfake{i}"))
        .bind
        .execute(&pool)
        .await
        .unwrap();
    }
    let (vt, bt) = post("t edit");
    let rt = rev_at(-10);
    let t = signed(&rt, &[update("t", &vt)], &[(vt.clone(), bt)]);
    let capped = verified(&pool, R1, &set, &t.frame(3)).await;
    assert_eq!((capped.verified, capped.stored), (1, 0));
    assert!(cap.text().contains("relay_version_cap"));
    let (_, _, _, held, state, ..) = row(&pool, &uri("t"), &rt).await;
    assert_eq!((held, state.as_deref()), (Some(false), Some("newer")));
    let later = verified(&pool, R2, &set, &t.frame(4)).await;
    assert_eq!(later.stored, 1);
    assert_eq!(row(&pool, &uri("t"), &rt).await.3, Some(true));
    assert_eq!(
        proof_cols(&pool, &uri("t"), &vt).await.0.as_deref(),
        Some("verified")
    );
}

/// item 15f: commit-level keyless failures count against the op cap
/// like any frame; past 10,000 tracked ops a day they are counted, not
/// verified and not written, and a gap is written.
async fn keyless_failure_frames_are_held_to_the_op_cap(pool: PgPool) {
    track(&pool, "a").await;
    track(&pool, "b").await;
    let set = tracked_set(&pool).await;
    sqlx::query(
        "INSERT INTO relay_chain (relay, did, ops_day, ops_count)
         VALUES ($1, $2, (clock_timestamp() AT TIME ZONE 'UTC')::date, 9998)",
    )
    .bind
    .bind(DID)
    .execute(&pool)
    .await
    .unwrap();
    let (v, _) = post("x");
    let one = signed(&rev_at(-30), &[create("a", &v)], &[])
        .frame(1)
        .with_commit_field(None);
    let a = verified(&pool, R1, &set, &one).await;
    assert_eq!((a.capped, a.written, a.refused), (false, 1, 1));
    let counted: i32 = sqlx::query_scalar("SELECT ops_count FROM relay_chain WHERE relay = $1")
        .bind
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(counted, 9999, "counted");
    clear_gaps(&pool).await;
    let two = signed(&rev_at(-20), &[create("a", &v), create("b", &v)], &[])
        .frame(2)
        .with_commit_field(None);
    let b = verified(&pool, R1, &set, &two).await;
    assert!(b.capped && b.gap);
    assert_eq!((b.written, b.refused, b.commit), (0, 0, None));
    assert_eq!(count(&pool, "SELECT count(*) FROM hosting_event").await, 1);
    assert!(gapped(&pool).await);
}

/// item 15g: a verified op without content gets its proof row, and a
/// later PDS store of the same (uri, cid) is `commit_proof = verified`
/// (from the hosting row when the proof was too large to keep); a delete
/// after a re-creation gets its own absence proof row.
async fn a_proof_without_content_is_taken_by_a_later_store(pool: PgPool) {
    let cap = Capture::default();
    let _guard = cap.install();
    track(&pool, "g").await;
    track(&pool, "d").await;
    let set = tracked_set(&pool).await;
    let (vg, bg) = post("g");
    let r = rev_at(-30);
    let s = signed(&r, &[create("g", &vg)], &[]);
    verified(&pool, R1, &set, &s.frame(1)).await;
    assert_eq!(row(&pool, &uri("g"), &r).await.3, Some(false));
    assert_eq!(
        count(
            &pool,
            &format!(
                "SELECT count(*) FROM relay_proof WHERE uri = '{}' AND cid = '{}'",
                uri("g"),
                vg.to_string_base32()
            )
        )
        .await,
        1
    );
    pds_store(&pool, DID, &uri("g"), &vg, &bg).await;
    assert_eq!(
        proof_cols(&pool, &uri("g"), &vg).await,
        (
            Some("verified".into()),
            None,
            Some(r.clone()),
            Some(s.cid.to_string_base32())
        )
    );

    // Create, delete, re-create, delete: one absence row per delete's rev.
    let (vd, _) = post("d");
    let revs: Vec<String> = (0..4).map(|i| rev_at(-20 + i)).collect();
    for (i, rv) in revs.iter().enumerate() {
        let op = if i % 2 == 0 {
            create("d", &vd)
        } else {
            (Action::Delete, path("d"), None)
        };
        verified(
            &pool,
            R1,
            &set,
            &signed(rv, &[op], &[]).frame(10 + i as i64),
        )
        .await;
    }
    let absences: Vec<String> =
        sqlx::query_scalar("SELECT rev FROM relay_proof WHERE uri = $1 AND cid = '' ORDER BY rev")
            .bind(uri("d"))
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(absences, vec![revs[1].clone(), revs[3].clone()]);

    // A proof over 64 KiB is not kept; the store takes the hosting row's.
    const DID2: &str = "did:plc:bigtreeauthoraaaaaaaa";
    let repo = Repo::new(DID2, AuthorKey::for_did(curve(), DID2));
    let id = Identity::start().await;
    id.make_current(&repo).await.unwrap();
    let mut rkeys: Vec<String> = (0..1000)
        .map(|i| format!("{i:04}{}", "x".repeat(500)))
        .filter(|k| verify::key_layer(path(k).as_bytes()) == 0)
        .take(150)
        .collect();
    let target = rkeys.remove(0);
    let (filler, _) = post("filler");
    for k in &rkeys {
        repo.seed(&path(k), filler.clone());
    }
    EventFixture::new("modEventReport", &TestSubject::public_post(DID2, &target))
        .insert(&pool)
        .await;
    sqlx::query("INSERT INTO tracked_account (did) VALUES ($1)")
        .bind(DID2)
        .execute(&pool)
        .await
        .unwrap();
    let set = tracked_set(&pool).await;
    let (vt, bt) = post("in a big tree");
    let rb = rev_at(-10);
    let big = repo.commit(&rb, &[create(&target, &vt)], &[]);
    let a = apply_commit(&pool, R1, &big.frame(1).decoded(), &set, &id.resolver)
        .await
        .unwrap();
    assert_eq!(a.verified, 1);
    assert!(cap.text().contains("relay_proof_too_large"));
    let big_uri = format!("at://{DID2}/{COLL}/{target}");
    assert_eq!(
        count(
            &pool,
            &format!("SELECT count(*) FROM relay_proof WHERE did = '{DID2}'")
        )
        .await,
        0
    );
    pds_store(&pool, DID2, &big_uri, &vt, &bt).await;
    assert_eq!(
        proof_cols(&pool, &big_uri, &vt).await,
        (
            Some("verified".into()),
            None,
            Some(rb),
            Some(big.cid.to_string_base32())
        )
    );
}

/// Store `block` as the author's PDS's answer for `uri`.
async fn pds_store(pool: &PgPool, did: &str, uri: &str, cid: &Cid, block: &[u8]) {
    let json = value_to_json(&decode_block(block).unwrap());
    let cid = cid.to_string_base32();
    let mut conn = pool.acquire().await.unwrap();
    store_version(
        &mut conn,
        NewVersion {
            uri,
            did,
            given_cid: Some(&cid),
            value: &json,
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
}

/// item 15l (and 15e's second case): a copy of a verified, content-less
/// row with the same commit CID and the block is stored verified at once,
/// not parked, even with no current document; a copy of a verified,
/// content-held row is not parked either.
async fn a_copy_with_the_block_of_a_proved_commit_is_stored_not_parked(pool: PgPool) {
    track(&pool, "l").await;
    let set = tracked_set(&pool).await;
    let (v, b) = post("l");
    let r = rev_at(-30);
    let s = signed(&r, &[create("l", &v)], &[(v.clone(), b)]);
    verified(&pool, R1, &set, &s.frame(1).without_block(&v)).await;
    assert_eq!(row(&pool, &uri("l"), &r).await.3, Some(false));
    let copy = deferred(&pool, R2, &set, &s.frame(2)).await;
    assert_eq!((copy.parked, copy.stored, copy.copies), (0, 1, 1));
    let (class, relay, _, held, ..) = row(&pool, &uri("l"), &r).await;
    assert_eq!(
        (class.as_str(), relay.as_str(), held),
        ("verified", R1, Some(true))
    );
    assert_eq!(
        proof_cols(&pool, &uri("l"), &v).await,
        (
            Some("verified".into()),
            None,
            Some(r.clone()),
            Some(s.cid.to_string_base32())
        )
    );
    // Proved and held: a further deferred copy parks nothing.
    let again = deferred(&pool, "wss://relay-three.example", &set, &s.frame(3)).await;
    assert_eq!(again.parked, 0);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM relay_pending_verification").await,
        0
    );
}

///: a tracked DID's commit touching no tracked URI gets the
/// commit-level steps only, against a current document only, never
/// deferred: no row, no bundle.
async fn a_commit_with_no_tracked_op_is_checked_but_never_deferred(pool: PgPool) {
    track(&pool, "a").await;
    let set = tracked_set(&pool).await;
    let (v, _) = post("untracked");
    let s = signed(&rev_at(-30), &[create("zz", &v)], &[]);
    let idle = deferred(&pool, R1, &set, &s.frame(1)).await;
    assert_eq!(idle.commit, Some(CommitLevel::NotVerified));
    let current = verified(&pool, R1, &set, &s.frame(1)).await;
    assert_eq!(
        current.commit,
        Some(CommitLevel::Verified {
            data: s.data.clone()
        })
    );
    let short = verified(&pool, R1, &set, &s.clone().sig_len(63).frame(1)).await;
    assert_eq!(short.commit, Some(CommitLevel::Failed(Class::BadSignature)));
    // a keyless failure takes no chain step, and gaps.
    assert!(idle.chain && current.chain && !short.chain && short.gap);
    assert_eq!(count(&pool, "SELECT count(*) FROM hosting_event").await, 0);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM relay_pending_verification").await,
        0
    );
}
