//! the chain's commit-level rule, `last_data` and the `prevData`
//! check, and the `#sync` reset rule, against genuine and tampered signed
//! frames for k256 and p256 authors (relay-verification,,;
//!, "A DID gap is persisted
//! at once", "Gaps"; items 2, 2b, 15d, 16, 17, 18).
//!
//! Every invariant is read back from the tables: `relay_chain` (`last_rev`,
//! `missing_revs`, `last_data`, the day counter), `relay_gap` and the
//! `sync` hosting rows.

use std::sync::Arc;

use chrono::{TimeDelta, Utc};
use sqlx::PgPool;

use super::apply::{CommitApplied, CommitLevel, apply_commit};
use super::chain::{OPS_PER_DAY, tid_at};
use super::frame::Action;
use super::outcome::{SettleKey, settle_bundle};
use super::signed_repo::{
    AuthorKey, CommitFrame, Curve, Repo, SignedCommit, far_future_rev, top_bit_rev,
};
use super::tests::{Capture, count, idle_resolver, post, tracked_set};
use super::tests_ii::apply_sync_from;
use super::tracked::TrackedSet;
use super::verify::Class;
use crate::clients::did::DidResolver;
use crate::testing::identity::Identity;
use crate::testing::{EventFixture, TestSubject};

const CURVES: [Curve; 2] = [Curve::K256, Curve::P256];

/// A rev `secs` from now, on the author's clock.
fn rev_at(secs: i64) -> String {
    tid_at(Utc::now() + TimeDelta::seconds(secs))
}

fn path(rkey: &str) -> String {
    format!("app.bsky.feed.post/{rkey}")
}

/// A relay chain row as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Chain {
    last_rev: Option<String>,
    missing: Vec<String>,
    last_data: Option<String>,
    ops: i32,
}

/// A tracked author on one curve, with a resolver holding its current
/// document, and its own relay.
struct Author {
    did: String,
    repo: Repo,
    id: Identity,
    set: Arc<TrackedSet>,
    relay: String,
}

impl Author {
    /// The author on `curve`, its URIs `rkeys` reported (tracked).
    async fn new(pool: &PgPool, curve: Curve, rkeys: &[&str]) -> Self {
        let tag = match curve {
            Curve::K256 => "k",
            Curve::P256 => "p",
        };
        let did = format!("did:plc:rvseven{tag}author");
        let repo = Repo::new(&did, AuthorKey::for_did(curve, &did));
        let id = Identity::start().await;
        id.make_current(&repo).await.unwrap();
        for rkey in rkeys {
            EventFixture::new("modEventReport", &TestSubject::public_post(&did, rkey))
                .insert(pool)
                .await;
        }
        sqlx::query("INSERT INTO tracked_account (did) VALUES ($1) ON CONFLICT DO NOTHING")
            .bind(&did)
            .execute(pool)
            .await
            .unwrap();
        let set = tracked_set(pool).await;
        Self {
            relay: format!("wss://relay-{tag}.example"),
            did,
            repo,
            id,
            set,
        }
    }

    fn key(&self) -> String {
        self.repo.key().multibase()
    }

    /// A genuine commit creating `rkey` at `rev`, carrying its block.
    fn create(&self, rev: &str, rkey: &str, text: &str) -> SignedCommit {
        let (v, b) = post(text);
        self.repo.commit(
            rev,
            &[(Action::Create, path(rkey), Some(v.clone()))],
            &[(v, b)],
        )
    }

    async fn apply_with(&self, pool: &PgPool, f: &CommitFrame, r: &DidResolver) -> CommitApplied {
        apply_commit(pool, &self.relay, &f.decoded(), &self.set, r)
            .await
            .unwrap()
    }

    /// Applied with the author's current document.
    async fn apply(&self, pool: &PgPool, f: &CommitFrame) -> CommitApplied {
        self.apply_with(pool, f, &self.id.resolver).await
    }

    /// Applied with no current document (a tracked op is parked).
    async fn apply_idle(&self, pool: &PgPool, f: &CommitFrame) -> CommitApplied {
        self.apply_with(pool, f, &idle_resolver()).await
    }

    async fn chain(&self, pool: &PgPool) -> Chain {
        let (last_rev, missing, last_data, ops): (
            Option<String>,
            serde_json::Value,
            Option<String>,
            i32,
        ) = sqlx::query_as(
            "SELECT last_rev, missing_revs, last_data, ops_count FROM relay_chain
             WHERE relay = $1 AND did = $2",
        )
        .bind(&self.relay)
        .bind(&self.did)
        .fetch_one(pool)
        .await
        .unwrap();
        Chain {
            last_rev,
            missing: missing
                .as_array()
                .unwrap()
                .iter()
                .map(|m| m["rev"].as_str().unwrap().to_owned())
                .collect(),
            last_data,
            ops,
        }
    }

    /// Remember `rev` as missing on the author's chain.
    async fn remember_missing(&self, pool: &PgPool, rev: &str) {
        sqlx::query("UPDATE relay_chain SET missing_revs = $3 WHERE relay = $1 AND did = $2")
            .bind(&self.relay)
            .bind(&self.did)
            .bind(serde_json::json!([{"rev": rev, "first_seen_at": Utc::now().to_rfc3339()}]))
            .execute(pool)
            .await
            .unwrap();
    }

    async fn gapped(&self, pool: &PgPool) -> bool {
        count(
            pool,
            &format!("SELECT count(*) FROM relay_gap WHERE did = '{}'", self.did),
        )
        .await
            > 0
    }

    /// A verified commit touching no tracked URI at `rev`: the chain starts
    /// there with `last_data` set.
    async fn start(&self, pool: &PgPool, rev: &str) -> SignedCommit {
        let s = self.create(rev, "zz-start", "start");
        let a = self.apply(pool, &s.frame(0)).await;
        assert_eq!(
            a.commit,
            Some(CommitLevel::Verified {
                data: s.data.clone()
            })
        );
        let c = self.chain(pool).await;
        assert_eq!(
            (c.last_rev.as_deref(), c.last_data),
            (Some(rev), Some(data(&s)))
        );
        s
    }

    async fn bundle(&self, pool: &PgPool, rev: &str) -> i64 {
        sqlx::query_scalar(
            "SELECT id FROM relay_pending_verification WHERE relay = $1 AND did = $2 AND rev = $3",
        )
        .bind(&self.relay)
        .bind(&self.did)
        .bind(rev)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    /// Apply a `#sync` of `s` (seq `seq`) with `resolver`.
    async fn sync(
        &self,
        pool: &PgPool,
        s: &SignedCommit,
        seq: i64,
        resolver: &DidResolver,
    ) -> super::apply::SyncApplied {
        apply_sync_from(pool, &self.relay, resolver, &s.sync_frame(seq).encode()).await
    }

    /// `(verification, commit_cid, evidence_at = received_at, signed_rev)`
    /// of the `sync` row with `seq`.
    async fn sync_row(
        &self,
        pool: &PgPool,
        seq: i64,
    ) -> (String, Option<String>, bool, Option<String>) {
        sqlx::query_as(
            "SELECT verification, commit_cid, evidence_at = received_at, signed_rev
             FROM hosting_event WHERE kind = 'sync' AND did = $1 AND seq = $2",
        )
        .bind(&self.did)
        .bind(seq)
        .fetch_one(pool)
        .await
        .unwrap()
    }
}

fn data(s: &SignedCommit) -> String {
    s.data.to_string_base32()
}

async fn clear_gaps(pool: &PgPool) {
    sqlx::query("DELETE FROM relay_gap")
        .execute(pool)
        .await
        .unwrap();
}

/// : each commit-level keyless failure (`commit_missing`,
/// `commit_invalid`, `frame_mismatch`, a signature not 64 bytes, a 64-byte
/// one out of range for every curve) leaves `last_rev`, `missing_revs` and
/// `last_data` untouched, counts its op and writes a DID gap; so does a
/// commit touching no tracked URI. A bad 64-byte signature steps as
/// `pending` (`last_data` cleared), and its settle writes the gap.
#[crate::testing::cairn_test]
async fn keyless_commit_failures_leave_the_chain_untouched_and_gap(pool: PgPool) {
    let cap = Capture::default();
    let _guard = cap.install();
    for curve in CURVES {
        let a = Author::new(&pool, curve, &["a"]).await;
        let r0 = rev_at(-300);
        a.start(&pool, &r0).await;
        a.remember_missing(&pool, &rev_at(-305)).await;
        let before = a.chain(&pool).await;
        let (other, _) = post("not the commit");
        let cases: Vec<(&str, CommitFrame, Class)> = vec![
            (
                "commit_missing",
                a.create(&rev_at(-290), "a", "m")
                    .frame(1)
                    .with_commit_field(Some(other.clone())),
                Class::CommitMissing,
            ),
            (
                "commit_invalid",
                a.create(&top_bit_rev(), "a", "i").frame(2),
                Class::CommitInvalid,
            ),
            (
                "frame_mismatch",
                a.create(&rev_at(-280), "a", "f")
                    .frame(3)
                    .with_rev(&rev_at(-270)),
                Class::FrameMismatch,
            ),
            (
                "short signature",
                a.create(&rev_at(-260), "a", "s").sig_len(63).frame(4),
                Class::BadSignature,
            ),
            (
                "out-of-range signature",
                a.create(&rev_at(-250), "a", "z")
                    .with_sig(vec![0; 64])
                    .frame(5),
                Class::BadSignature,
            ),
        ];
        for (i, (name, mut f, class)) in cases.into_iter().enumerate() {
            f.since = Some(r0.clone());
            clear_gaps(&pool).await;
            let applied = a.apply(&pool, &f).await;
            assert_eq!(applied.commit, Some(CommitLevel::Failed(class)), "{name}");
            assert!(!applied.chain, "{name}: no step");
            let after = a.chain(&pool).await;
            assert_eq!(
                (&after.last_rev, &after.missing, &after.last_data),
                (&before.last_rev, &before.missing, &before.last_data),
                "{name}: the chain untouched"
            );
            assert_eq!(
                after.ops,
                before.ops + i32::try_from(i).unwrap() + 1,
                "{name}: its op counted"
            );
            assert!(a.gapped(&pool).await, "{name}: a DID gap");
        }
        assert!(cap.text().contains("relay_invalid_rev"), "#279 kept");

        // T4: a keyless failure of a commit touching no tracked URI.
        clear_gaps(&pool).await;
        let mut f = a
            .create(&rev_at(-240), "zz-untracked", "u")
            .frame(6)
            .with_commit_field(None);
        f.since = Some(r0.clone());
        let applied = a.apply(&pool, &f).await;
        assert_eq!(
            applied.commit,
            Some(CommitLevel::Failed(Class::CommitMissing))
        );
        let after = a.chain(&pool).await;
        assert_eq!(
            (&after.last_rev, &after.missing, &after.last_data),
            (&before.last_rev, &before.missing, &before.last_data)
        );
        assert!(a.gapped(&pool).await);

        // A bad 64-byte signature: pending, so the chain steps as in 
        // and `last_data` is cleared; no gap until its bundle settles.
        clear_gaps(&pool).await;
        let r1 = rev_at(-200);
        let mut f = a.create(&r1, "a", "forged").flipped_sig().frame(9);
        f.since = Some(r0.clone());
        let applied = a.apply(&pool, &f).await;
        assert_eq!(applied.commit, Some(CommitLevel::NotVerified));
        assert_eq!((applied.parked, applied.gap), (1, false));
        let stepped = a.chain(&pool).await;
        assert_eq!(
            (
                stepped.last_rev.as_deref(),
                &stepped.missing,
                &stepped.last_data
            ),
            (Some(r1.as_str()), &before.missing, &None)
        );
        assert!(!a.gapped(&pool).await);
        let id = a.bundle(&pool, &r1).await;
        let s = settle_bundle(&pool, id, SettleKey::Fetched(Some(&a.key())))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (s.class, s.written.gap, s.chain_data),
            (Class::BadSignature, true, false)
        );
        assert!(a.gapped(&pool).await, "the settle writes the gap");
        let settled = a.chain(&pool).await;
        assert_eq!(
            (settled.last_rev, settled.last_data),
            (Some(r1.clone()), None)
        );
    }
}

/// item 2b: a mixed frame (the commit verifies, one op verified, one
/// `mst_mismatch`) steps once on the signed rev, sets `last_data`, counts
/// both ops and writes one DID gap row; its genuine `prevData` passes.
#[crate::testing::cairn_test]
async fn a_mixed_frame_steps_once_on_the_signed_rev(pool: PgPool) {
    let cap = Capture::default();
    let _guard = cap.install();
    for curve in CURVES {
        let a = Author::new(&pool, curve, &["a", "b"]).await;
        let r0 = rev_at(-300);
        let base = a.start(&pool, &r0).await;
        clear_gaps(&pool).await;
        let (va, ba) = post("a");
        let (vb, bb) = post("b");
        let (forged, _) = post("forged b");
        let r = rev_at(-200);
        let s = a.repo.commit(
            &r,
            &[
                (Action::Create, path("a"), Some(va.clone())),
                (Action::Create, path("b"), Some(vb.clone())),
            ],
            &[(va, ba), (vb, bb)],
        );
        assert_eq!(
            (s.since.as_deref(), s.prev_data.as_ref()),
            (Some(r0.as_str()), Some(&base.data))
        );
        let applied = a
            .apply(&pool, &s.frame(1).with_op_cid(1, Some(forged)))
            .await;
        assert_eq!(
            (
                applied.verified,
                applied.refused,
                applied.stored,
                applied.gap
            ),
            (1, 1, 1, true)
        );
        let c = a.chain(&pool).await;
        assert_eq!(
            (c.last_rev, c.last_data, c.ops),
            (Some(r.clone()), Some(data(&s)), 2)
        );
        assert_eq!(
            count(
                &pool,
                &format!("SELECT count(*) FROM relay_gap WHERE did = '{}'", a.did)
            )
            .await,
            1
        );
    }
    assert!(!cap.text().contains("relay_prevdata_mismatch"));
}

/// item 15d: a verified far-future `#sync` writes its row and a gap and
/// does not reset the chain.
#[crate::testing::cairn_test]
async fn a_verified_far_future_sync_writes_its_row_and_a_gap_but_no_reset(pool: PgPool) {
    let cap = Capture::default();
    let _guard = cap.install();
    for curve in CURVES {
        let a = Author::new(&pool, curve, &["a"]).await;
        a.start(&pool, &rev_at(-300)).await;
        a.remember_missing(&pool, &rev_at(-305)).await;
        let before = a.chain(&pool).await;
        clear_gaps(&pool).await;
        let far = far_future_rev();
        let sync = a.repo.sync(&far);
        let s = a.sync(&pool, &sync, 5, &a.id.resolver).await;
        assert_eq!((s.class, s.reset), (Class::Verified, false));
        assert_eq!(a.chain(&pool).await, before, "no reset");
        assert!(a.gapped(&pool).await);
        assert_eq!(
            a.sync_row(&pool, 5).await,
            (
                "verified".into(),
                Some(sync.cid.to_string_base32()),
                true,
                Some(far)
            )
        );
    }
    assert!(cap.text().contains("relay_future_rev"));
}

/// : a `prevData` other than `last_data` on a verified commit
/// (`since` = `last_rev`) is a DID gap and the step still moves; a matching
/// or absent `prevData` writes none; a pending frame nulls `last_data`,
/// and its bundle settling verified sets it again while `last_rev` is still
/// its rev, but not once the chain has moved on.
#[crate::testing::cairn_test]
async fn the_prevdata_check_and_last_data(pool: PgPool) {
    let cap = Capture::default();
    let _guard = cap.install();
    for curve in CURVES {
        let a = Author::new(&pool, curve, &["a"]).await;
        let revs: Vec<String> = (0..7).map(|i| rev_at(-300 + i * 10)).collect();
        let base = a.start(&pool, &revs[0]).await;

        // A mismatch: a gap, and the chain still steps.
        clear_gaps(&pool).await;
        let s1 = a.create(&revs[1], "a", "one");
        assert_eq!(s1.prev_data.as_ref(), Some(&base.data));
        let (other, _) = post("not the data");
        let mut f1 = s1.frame(1);
        f1.prev_data = Some(other);
        let applied = a.apply(&pool, &f1).await;
        assert_eq!((applied.verified, applied.gap), (1, true));
        assert!(a.gapped(&pool).await);
        assert!(cap.text().contains("relay_prevdata_mismatch"));
        let c = a.chain(&pool).await;
        assert_eq!(
            (c.last_rev.as_deref(), c.last_data),
            (Some(revs[1].as_str()), Some(data(&s1)))
        );

        // A matching prevData: no gap.
        clear_gaps(&pool).await;
        let s2 = a.create(&revs[2], "a", "two");
        assert!(!a.apply(&pool, &s2.frame(2)).await.gap);
        assert!(!a.gapped(&pool).await);
        assert_eq!(a.chain(&pool).await.last_data, Some(data(&s2)));

        // An absent prevData is not checked.
        let mut f3 = a.create(&revs[3], "a", "three").frame(3);
        f3.prev_data = None;
        assert!(!a.apply(&pool, &f3).await.gap);
        assert!(!a.gapped(&pool).await);

        // A pending frame steps and nulls last_data ...
        let s4 = a.create(&revs[4], "a", "four");
        let applied = a.apply_idle(&pool, &s4.frame(4)).await;
        assert_eq!(
            (applied.parked, applied.gap, applied.commit),
            (1, false, Some(CommitLevel::NotVerified))
        );
        let c = a.chain(&pool).await;
        assert_eq!(
            (c.last_rev.as_deref(), c.last_data),
            (Some(revs[4].as_str()), None)
        );
        // ... and its bundle settling verified while last_rev is its rev
        // sets it again.
        let id = a.bundle(&pool, &revs[4]).await;
        let settled = settle_bundle(&pool, id, SettleKey::Fetched(Some(&a.key())))
            .await
            .unwrap()
            .unwrap();
        assert_eq!((settled.class, settled.chain_data), (Class::Verified, true));
        assert_eq!(a.chain(&pool).await.last_data, Some(data(&s4)));

        // Once the chain has moved past a pending frame, its verified settle
        // leaves last_data alone.
        let s5 = a.create(&revs[5], "a", "five");
        a.apply_idle(&pool, &s5.frame(5)).await;
        let s6 = a.create(&revs[6], "a", "six");
        let applied = a.apply(&pool, &s6.frame(6)).await;
        assert!(!applied.gap, "no last_data after a pending frame: no check");
        let id = a.bundle(&pool, &revs[5]).await;
        let settled = settle_bundle(&pool, id, SettleKey::Fetched(Some(&a.key())))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (settled.class, settled.chain_data),
            (Class::Verified, false)
        );
        let c = a.chain(&pool).await;
        assert_eq!(
            (c.last_rev.as_deref(), c.last_data),
            (Some(revs[6].as_str()), Some(data(&s6)))
        );
    }
}

/// : a `#sync` verified above `last_rev` resets the chain
/// (`last_rev`, missing revs, `last_data`); one verified at or below it does
/// not; a forged one (a bad 64-byte signature: `unchecked` against the
/// current document; a short one: `bad_signature`) does not; an
/// `unchecked` one (no current document) does not. Each writes its row and
/// a DID gap.
#[crate::testing::cairn_test]
async fn a_sync_resets_the_chain_only_when_verified_and_above_last_rev(pool: PgPool) {
    for curve in CURVES {
        let a = Author::new(&pool, curve, &["a"]).await;
        a.start(&pool, &rev_at(-300)).await;
        a.remember_missing(&pool, &rev_at(-305)).await;

        clear_gaps(&pool).await;
        let rs = rev_at(-200);
        let reset = a.repo.sync(&rs);
        let s = a.sync(&pool, &reset, 1, &a.id.resolver).await;
        assert_eq!((s.class, s.reset), (Class::Verified, true));
        let c = a.chain(&pool).await;
        assert_eq!(
            (c.last_rev.as_deref(), c.missing.is_empty(), c.last_data),
            (Some(rs.as_str()), true, Some(data(&reset)))
        );
        assert!(a.gapped(&pool).await);
        assert_eq!(
            a.sync_row(&pool, 1).await,
            (
                "verified".into(),
                Some(reset.cid.to_string_base32()),
                true,
                Some(rs.clone())
            )
        );

        a.remember_missing(&pool, &rev_at(-205)).await;
        let before = a.chain(&pool).await;
        let idle = idle_resolver();
        let cases: Vec<(&str, SignedCommit, &DidResolver, Class)> = vec![
            (
                "at last_rev",
                a.repo.sync(&rs),
                &a.id.resolver,
                Class::Verified,
            ),
            (
                "below last_rev",
                a.repo.sync(&rev_at(-250)),
                &a.id.resolver,
                Class::Verified,
            ),
            (
                "forged",
                a.repo.sync(&rev_at(-150)).flipped_sig(),
                &a.id.resolver,
                Class::Unchecked,
            ),
            (
                "forged, short",
                a.repo.sync(&rev_at(-140)).sig_len(63),
                &a.id.resolver,
                Class::BadSignature,
            ),
            (
                "no current document",
                a.repo.sync(&rev_at(-130)),
                &idle,
                Class::Unchecked,
            ),
        ];
        for (i, (name, commit, resolver, class)) in cases.into_iter().enumerate() {
            let seq = 10 + i64::try_from(i).unwrap();
            clear_gaps(&pool).await;
            let s = a.sync(&pool, &commit, seq, resolver).await;
            assert_eq!((s.class, s.reset), (class, false), "{name}");
            assert_eq!(a.chain(&pool).await, before, "{name}: no reset");
            assert!(a.gapped(&pool).await, "{name}: a gap");
            let (verification, commit_cid, dated, signed_rev) = a.sync_row(&pool, seq).await;
            assert_eq!(verification, class.as_str(), "{name}");
            assert_eq!(commit_cid, Some(commit.cid.to_string_base32()), "{name}");
            assert!(dated, "{name}: evidence_at is the arrival");
            assert_eq!(
                signed_rev.is_some(),
                class == Class::Verified,
                "{name}: signed_rev only when verified"
            );
        }
    }
}

/// : a tracked DID's commit touching no tracked URI makes no
/// fetch (even when its signature fails against the current document),
/// writes no row and parks nothing; when verified it moves `last_data`,
/// when `unchecked` it clears it, and a replay at or below `last_rev`
/// leaves both alone.
#[crate::testing::cairn_test]
async fn a_commit_with_no_tracked_op_moves_last_data_without_a_fetch_or_a_row(pool: PgPool) {
    for curve in CURVES {
        let a = Author::new(&pool, curve, &["a"]).await;
        assert_eq!(a.id.fetches(&a.did), 1);
        let r0 = rev_at(-300);
        let base = a.start(&pool, &r0).await;

        let r1 = rev_at(-200);
        let s1 = a.create(&r1, "zz-one", "one");
        let applied = a.apply(&pool, &s1.frame(1)).await;
        assert_eq!(
            applied.commit,
            Some(CommitLevel::Verified {
                data: s1.data.clone()
            })
        );
        let c = a.chain(&pool).await;
        assert_eq!(
            (c.last_rev.as_deref(), c.last_data),
            (Some(r1.as_str()), Some(data(&s1)))
        );

        // A verified replay below last_rev leaves both alone.
        a.apply(&pool, &base.frame(2)).await;
        let c = a.chain(&pool).await;
        assert_eq!(
            (c.last_rev.as_deref(), c.last_data),
            (Some(r1.as_str()), Some(data(&s1)))
        );

        // Its signature fails against the current document: `unchecked`, it
        // steps and clears last_data, and nothing is fetched.
        let r2 = rev_at(-100);
        let forged = a.create(&r2, "zz-two", "two").flipped_sig();
        let applied = a.apply(&pool, &forged.frame(3)).await;
        assert_eq!(applied.commit, Some(CommitLevel::NotVerified));
        let c = a.chain(&pool).await;
        assert_eq!(
            (c.last_rev.as_deref(), c.last_data),
            (Some(r2.as_str()), None)
        );

        // A verified replay of r1 now: still below, so last_data stays null.
        a.apply(&pool, &s1.frame(4)).await;
        let c = a.chain(&pool).await;
        assert_eq!(
            (c.last_rev.as_deref(), c.last_data),
            (Some(r2.as_str()), None)
        );

        assert_eq!(a.id.fetches(&a.did), 1, "no fetch");
        for table in ["hosting_event", "relay_pending_verification"] {
            assert_eq!(
                count(
                    &pool,
                    &format!("SELECT count(*) FROM {table} WHERE did = '{}'", a.did)
                )
                .await,
                0,
                "{table}"
            );
        }
    }
}

///: the op cap's forced-gap step moves the chain as in  and
/// clears `last_data` (nothing was verified).
#[crate::testing::cairn_test]
async fn the_op_caps_forced_step_clears_last_data(pool: PgPool) {
    let a = Author::new(&pool, Curve::K256, &["a"]).await;
    let r0 = rev_at(-300);
    a.start(&pool, &r0).await;
    sqlx::query(
        "UPDATE relay_chain SET ops_day = (clock_timestamp() AT TIME ZONE 'UTC')::date,
             ops_count = $3 WHERE relay = $1 AND did = $2",
    )
    .bind(&a.relay)
    .bind(&a.did)
    .bind(OPS_PER_DAY)
    .execute(&pool)
    .await
    .unwrap();
    clear_gaps(&pool).await;
    let r1 = rev_at(-200);
    let applied = a.apply(&pool, &a.create(&r1, "a", "capped").frame(1)).await;
    assert!(applied.capped && applied.gap);
    assert_eq!(applied.commit, None);
    let c = a.chain(&pool).await;
    assert_eq!((c.last_rev, c.last_data), (Some(r1), None));
    assert!(a.gapped(&pool).await);
}
