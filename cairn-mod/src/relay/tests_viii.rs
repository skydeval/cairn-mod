//! The consumer stays alive after every hostile case (no panic, consumer
//! alive).
//!
//! One consumer reads every hostile frame the suite builds, through
//! [`Consumer::handle`] as it reads them off the socket. After each case
//! (after each batch, for the fuzzed inputs) a genuine frame must still be
//! applied by that same consumer: a verified row with its content stored,
//! and the cursor past it. A panic anywhere fails the test. Each case is also
//! checked to have reached the consumer and stored nothing, so a case the
//! consumer silently skipped cannot pass.

use std::collections::BTreeMap;

use chrono::{TimeDelta, Utc};
use proto_blue::lex_data::{Cid, LexValue};
use sqlx::PgPool;

use super::chain::tid_at;
use super::frame::{Action, encode_frame};
use super::signed_repo::{
    AuthorKey, Curve, HostileNode, SignedCommit, hostile, record, top_bit_rev,
};
use super::stream::{Consumer, Ended};
use super::tests::{
    DID, R1, author, both_curves, count, curve, path, post, track, tracked_set, uri,
    verifying_consumer,
};

const COLL: &str = "app.bsky.feed.post";
const FUZZ_BATCHES: usize = 12;

both_curves!(the_consumer_is_alive_after_every_hostile_case);

/// A small deterministic PRNG (xorshift64*), so a failing case reproduces.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    fn byte(&mut self) -> u8 {
        self.next() as u8
    }
}

/// The feed: one seq and one rev per frame, both rising in the order the
/// consumer reads them (every frame is built in that order), so no case is
/// refused for its place in the stream rather than for what it is. Revs sit
/// just before now: after each URI's floor, never in the future.
struct Feed {
    step: i64,
}

impl Feed {
    fn next(&mut self) -> (i64, String) {
        self.step += 1;
        let at = Utc::now() - TimeDelta::seconds(60) + TimeDelta::microseconds(self.step);
        (self.step, tid_at(at))
    }
}

/// The author's commit creating `rkey`, its block carried.
fn creating(rev: &str, rkey: &str) -> (SignedCommit, Cid) {
    let (v, b) = post(&format!("{rkey} at {rev}"));
    let s = author(DID).commit(
        rev,
        &[(Action::Create, path(rkey), Some(v.clone()))],
        &[(v.clone(), b)],
    );
    (s, v)
}

/// A genuine frame creating a fresh tracked URI.
struct Probe {
    rkey: String,
    rev: String,
    seq: i64,
    bytes: Vec<u8>,
}

fn probe(feed: &mut Feed, n: usize) -> Probe {
    let rkey = format!("alive{n}");
    let (seq, rev) = feed.next();
    let bytes = creating(&rev, &rkey).0.frame(seq).encode();
    Probe {
        rkey,
        rev,
        seq,
        bytes,
    }
}

/// A hostile frame: its name, the tracked rkey it targets (none when it
/// targets no tracked URI), and its bytes.
struct Case {
    name: String,
    rkey: Option<String>,
    bytes: Vec<u8>,
}

/// Every built hostile case (the refused classes, the far-future `#sync`,
/// and the decoder's refusals), each followed by its probe.
fn hostile_cases(feed: &mut Feed) -> Vec<(Case, Probe)> {
    let mut out: Vec<(Case, Probe)> = Vec::new();
    let (other, _) = post("not the commit");
    let other_key = match curve() {
        Curve::K256 => AuthorKey::k256(91),
        Curve::P256 => AuthorKey::p256(91),
    };
    fn push(out: &mut Vec<(Case, Probe)>, feed: &mut Feed, case: Case) {
        let p = probe(feed, out.len() + 1);
        out.push((case, p));
    }
    let commit_case = |out: &mut Vec<(Case, Probe)>,
                       feed: &mut Feed,
                       name: &str,
                       f: &dyn Fn(SignedCommit, i64, &Cid) -> Vec<u8>| {
        let rkey = format!("h{}", out.len());
        let (seq, rev) = feed.next();
        let (s, v) = creating(&rev, &rkey);
        let case = Case {
            name: name.to_owned(),
            rkey: Some(rkey),
            bytes: f(s, seq, &v),
        };
        push(out, feed, case);
    };
    let (o, fd) = (&mut out, &mut *feed);
    commit_case(o, fd, "no commit field", &|s, q, _| {
        s.frame(q).with_commit_field(None).encode()
    });
    commit_case(o, fd, "a forged commit field", &|s, q, _| {
        s.frame(q).with_commit_field(Some(other.clone())).encode()
    });
    commit_case(o, fd, "the frame rev not the signed rev", &|s, q, _| {
        s.frame(q)
            .with_rev(&tid_at(Utc::now() - TimeDelta::days(30)))
            .encode()
    });
    commit_case(o, fd, "an untracked repo field", &|s, q, _| {
        s.frame(q)
            .with_repo("did:plc:strangerrepozaaaaaaaaaaa")
            .encode()
    });
    for len in [0, 63, 65, 128] {
        commit_case(o, fd, &format!("a {len}-byte signature"), &|s, q, _| {
            s.sig_len(len).frame(q).encode()
        });
    }
    commit_case(o, fd, "a flipped signature byte", &|s, q, _| {
        s.flipped_sig().frame(q).encode()
    });
    commit_case(o, fd, "a high-S signature", &|s, q, _| {
        s.high_s().frame(q).encode()
    });
    commit_case(o, fd, "another key's signature", &|s, q, _| {
        s.signed_by(&other_key).frame(q).encode()
    });
    commit_case(o, fd, "a forged op CID", &|s, q, _| {
        s.frame(q).with_op_cid(0, Some(other.clone())).encode()
    });
    commit_case(o, fd, "a create with no CID", &|s, q, _| {
        s.frame(q).with_op_cid(0, None).encode()
    });
    commit_case(o, fd, "no commit block", &|s, q, _| {
        let c = s.cid.clone();
        s.frame(q).without_block(&c).encode()
    });
    commit_case(o, fd, "a corrupt commit block", &|s, q, _| {
        let c = s.cid.clone();
        s.frame(q).corrupt_block(&c).encode()
    });
    commit_case(o, fd, "a path node missing", &|s, q, _| {
        let p = s.ops[0].path.clone();
        let last = s.path_nodes(&p).last().cloned().unwrap();
        s.frame(q).without_block(&last).encode()
    });
    commit_case(o, fd, "a corrupt record block", &|s, q, v| {
        s.frame(q).corrupt_block(v).encode()
    });
    commit_case(o, fd, "a corrupt root node", &|s, q, _| {
        let d = s.data.clone();
        s.frame(q).corrupt_block(&d).encode()
    });
    commit_case(o, fd, "no CAR roots", &|s, q, _| {
        let mut f = s.frame(q);
        f.roots.clear();
        f.encode()
    });
    commit_case(o, fd, "a truncated frame", &|s, q, _| {
        let b = s.frame(q).encode();
        b[..b.len() / 2].to_vec()
    });
    commit_case(o, fd, "a flipped-signature #sync", &|s, q, _| {
        s.flipped_sig().sync_frame(q).encode()
    });

    // Author-signed hostile MST nodes.
    let (hv, _) = record(COLL, 1);
    for shape in HostileNode::ALL {
        let (tree, target) = hostile(shape, COLL, &hv);
        let rkey = target.rsplit('/').next().unwrap().to_owned();
        let (seq, rev) = fd.next();
        let s = author(DID)
            .commit(
                &rev,
                &[(Action::Update, path(&rkey), Some(hv.clone()))],
                &[],
            )
            .over_tree(tree);
        let case = Case {
            name: format!("{shape:?}"),
            rkey: Some(rkey),
            bytes: s.frame(seq).encode(),
        };
        push(o, fd, case);
    }

    // Frames the decoder refuses: a tracked DID readable, then not.
    let (seq, rev) = fd.next();
    let body = LexValue::Map(BTreeMap::from([
        ("seq".to_owned(), LexValue::Integer(seq)),
        ("repo".to_owned(), LexValue::String(DID.into())),
        ("rev".to_owned(), LexValue::String(rev)),
        ("ops".to_owned(), LexValue::Array(Vec::new())),
        ("blocks".to_owned(), LexValue::Bytes(vec![0xff; 40])),
    ]));
    let undecodable = [
        (
            "a commit whose CAR is garbage",
            encode_frame("#commit", &body),
        ),
        (
            "a #commit header over a string body",
            encode_frame("#commit", &LexValue::String("x".into())),
        ),
        ("no bytes at all", Vec::new()),
    ];
    for (name, bytes) in undecodable {
        let case = Case {
            name: name.to_owned(),
            rkey: None,
            bytes,
        };
        push(o, fd, case);
    }
    let (seq, _) = fd.next();
    let top = author(DID).commit(&top_bit_rev(), &[], &[]);
    let case = Case {
        name: "a top-bit rev".to_owned(),
        rkey: None,
        bytes: top.frame(seq).encode(),
    };
    push(o, fd, case);
    out
}

async fn stored(pool: &PgPool, rkey: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM subject_snapshot WHERE uri = $1")
        .bind(uri(rkey))
        .fetch_one(pool)
        .await
        .unwrap()
}

/// What a frame can leave behind: `(rows, the latest gap write, parked
/// bundles)`.
async fn trace(pool: &PgPool) -> (i64, i64, i64) {
    (
        count(pool, "SELECT count(*) FROM hosting_event").await,
        count(pool, "SELECT coalesce(max(version), 0) FROM relay_gap").await,
        count(pool, "SELECT count(*) FROM relay_pending_verification").await,
    )
}

/// `c` applies the genuine probe `p`, so it is still reading.
async fn assert_alive(pool: &PgPool, c: &mut Consumer, p: &Probe, after: &str) {
    c.handle(&p.bytes)
        .await
        .unwrap_or_else(|e| panic!("after {after}: the probe ended the read loop: {e:?}"));
    let (class, held): (String, Option<bool>) = sqlx::query_as(
        "SELECT verification, content_held FROM hosting_event
         WHERE kind = 'record' AND uri = $1 AND rev = $2",
    )
    .bind(uri(&p.rkey))
    .bind(&p.rev)
    .fetch_optional(pool)
    .await
    .unwrap()
    .unwrap_or_else(|| panic!("after {after}: the probe wrote no row"));
    assert_eq!(
        (class.as_str(), held),
        ("verified", Some(true)),
        "after {after}"
    );
    assert_eq!(
        stored(pool, &p.rkey).await,
        1,
        "after {after}: probe stored"
    );
    assert!(
        c.storable_cursor() >= Some(p.seq),
        "after {after}: the cursor passed the probe"
    );
}

/// A random input: random bytes, or a byte-level mutation of `genuine`.
fn fuzzed(rng: &mut Rng, genuine: &[u8]) -> Vec<u8> {
    if rng.below(3) == 0 {
        return (0..rng.below(300)).map(|_| rng.byte()).collect();
    }
    let mut f = genuine.to_vec();
    for _ in 0..1 + rng.below(4) {
        if f.is_empty() {
            break;
        }
        let at = rng.below(f.len());
        match rng.below(5) {
            0 => f[at] ^= 1 << rng.below(8),
            1 => f[at] = rng.byte(),
            2 => f.insert(at, rng.byte()),
            3 => {
                f.remove(at);
            }
            _ => f.truncate(at),
        }
    }
    f
}

async fn the_consumer_is_alive_after_every_hostile_case(pool: PgPool) {
    let mut feed = Feed { step: 0 };
    let first = probe(&mut feed, 0);
    let cases = hostile_cases(&mut feed);
    let (seq, rev) = feed.next();
    let genuine = creating(&rev, "hfuzz").0.frame(seq).encode();
    let fuzz_probes: Vec<Probe> = (0..FUZZ_BATCHES)
        .map(|i| probe(&mut feed, cases.len() + 1 + i))
        .collect();

    for r in cases.iter().filter_map(|(h, _)| h.rkey.as_deref()) {
        track(&pool, r).await;
    }
    for p in cases
        .iter()
        .map(|(_, p)| p)
        .chain(&fuzz_probes)
        .chain([&first])
    {
        track(&pool, &p.rkey).await;
    }
    track(&pool, "hfuzz").await;
    let set = tracked_set(&pool).await;
    let mut c = verifying_consumer(&pool, R1, &set).await;
    assert_alive(&pool, &mut c, &first, "nothing").await;

    for (h, p) in &cases {
        let before = trace(&pool).await;
        c.handle(&h.bytes)
            .await
            .unwrap_or_else(|e| panic!("{}: ended the read loop: {e:?}", h.name));
        if let Some(r) = &h.rkey {
            assert_eq!(stored(&pool, r).await, 0, "{}: nothing stored", h.name);
        }
        // It reached the consumer: it wrote a row, a gap or a parked bundle
        // (an untracked repo's frame is read past, by design).
        let reached = trace(&pool).await != before || h.name == "an untracked repo field";
        assert!(reached, "{}: the consumer did nothing with it", h.name);
        assert_alive(&pool, &mut c, p, &h.name).await;
    }

    // Fuzzed (at the consumer): random bytes and byte-level
    // mutations of a genuine frame, a probe after each batch.
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    for (batch, p) in fuzz_probes.iter().enumerate() {
        for _ in 0..20 {
            // An error frame ends the read loop by design (the connection
            // is dropped and redialled); nothing else may.
            if let Err(e) = c.handle(&fuzzed(&mut rng, &genuine)).await {
                assert_eq!(e, Ended::ErrorFrame, "batch {batch}");
            }
        }
        assert_alive(&pool, &mut c, p, &format!("fuzz batch {batch}")).await;
    }
}
