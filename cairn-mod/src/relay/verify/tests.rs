//! the verifier's unit vectors, for k256 and p256 keys, and the
//! fuzz harness (relay-verification items 9, 10, 11, 12, 12b, 12c, 15d,
//! 21).

use std::collections::BTreeMap;

use proto_blue::crypto::{K256Keypair, Keypair, P256Keypair};
use proto_blue::lex_cbor;
use proto_blue::lex_data::{Cid, LexValue};

use super::*;
use crate::relay::frame::{car, encode_frame};

const DID: &str = "did:plc:verifytestaaaaaaaaaaaaaaa";
const REV: &str = "3l3qo2vutsw2b";
const COLL: &str = "app.bsky.feed.post";

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

struct Author {
    name: &'static str,
    kp: Box<dyn Keypair>,
    /// The curve's group order, big-endian (for the high-S vector).
    order: [u8; 32],
}

impl Author {
    fn multibase(&self) -> String {
        self.kp.did().strip_prefix("did:key:").unwrap().to_owned()
    }
}

const P256_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

fn authors() -> Vec<Author> {
    vec![
        Author {
            name: "k256",
            kp: Box::new(K256Keypair::from_private_key(&[7u8; 32]).unwrap()),
            order: K256_ORDER,
        },
        Author {
            name: "p256",
            kp: Box::new(P256Keypair::from_private_key(&[9u8; 32]).unwrap()),
            order: P256_ORDER,
        },
    ]
}

/// `n - s`, big-endian.
fn negate(order: &[u8; 32], s: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let mut d = i16::from(order[i]) - i16::from(s[i]) - borrow;
        borrow = 0;
        if d < 0 {
            d += 256;
            borrow = 1;
        }
        out[i] = d as u8;
    }
    out
}

// ---------------------------------------------------------------------------
// Blocks, trees, commits
// ---------------------------------------------------------------------------

fn record(n: i64) -> (Cid, Vec<u8>) {
    let v = LexValue::Map(BTreeMap::from([
        ("$type".to_owned(), LexValue::String(COLL.into())),
        ("n".to_owned(), LexValue::Integer(n)),
    ]));
    let b = lex_cbor::encode(&v).unwrap();
    (Cid::for_cbor(&b), b)
}

fn key(rkey: &str) -> Vec<u8> {
    op_key(COLL, rkey)
}

fn entry_value(p: i64, k: &[u8], v: &Cid, t: Option<&Cid>) -> LexValue {
    LexValue::Map(BTreeMap::from([
        ("p".to_owned(), LexValue::Integer(p)),
        ("k".to_owned(), LexValue::Bytes(k.to_vec())),
        ("v".to_owned(), LexValue::Cid(v.clone())),
        (
            "t".to_owned(),
            t.cloned().map_or(LexValue::Null, LexValue::Cid),
        ),
    ]))
}

fn node_value(left: Option<&Cid>, entries: Vec<LexValue>) -> LexValue {
    LexValue::Map(BTreeMap::from([
        (
            "l".to_owned(),
            left.cloned().map_or(LexValue::Null, LexValue::Cid),
        ),
        ("e".to_owned(), LexValue::Array(entries)),
    ]))
}

/// A node with prefix-compressed keys, as a conforming PDS writes it.
fn node(left: Option<&Cid>, entries: &[(Vec<u8>, Cid, Option<Cid>)]) -> LexValue {
    let mut prev: Vec<u8> = Vec::new();
    let mut out = Vec::new();
    for (k, v, t) in entries {
        let p = prev.iter().zip(k).take_while(|(a, b)| a == b).count();
        out.push(entry_value(p as i64, &k[p..], v, t.as_ref()));
        prev.clone_from(k);
    }
    node_value(left, out)
}

fn put(v: &LexValue, blocks: &mut Vec<(Cid, Vec<u8>)>) -> Cid {
    let b = lex_cbor::encode(v).unwrap();
    let c = Cid::for_cbor(&b);
    blocks.push((c.clone(), b));
    c
}

/// A genuine MST over sorted `(key, value)` pairs, at `layer`: the repo
/// spec's tree, empty intermediate nodes included.
fn build(keys: &[(Vec<u8>, Cid)], layer: u32, blocks: &mut Vec<(Cid, Vec<u8>)>) -> Option<Cid> {
    if keys.is_empty() {
        return None;
    }
    let mut groups: Vec<Vec<(Vec<u8>, Cid)>> = vec![Vec::new()];
    let mut here: Vec<(Vec<u8>, Cid)> = Vec::new();
    for (k, v) in keys {
        let l = key_layer(k);
        assert!(l <= layer, "a key above its node");
        if l == layer {
            here.push((k.clone(), v.clone()));
            groups.push(Vec::new());
        } else {
            groups.last_mut().unwrap().push((k.clone(), v.clone()));
        }
    }
    let child = |g: &[(Vec<u8>, Cid)], blocks: &mut Vec<(Cid, Vec<u8>)>| {
        if layer == 0 {
            assert!(g.is_empty());
            None
        } else {
            build(g, layer - 1, blocks)
        }
    };
    let left = child(&groups[0], blocks);
    let mut entries = Vec::new();
    for (i, (k, v)) in here.iter().enumerate() {
        entries.push((k.clone(), v.clone(), child(&groups[i + 1], blocks)));
    }
    Some(put(&node(left.as_ref(), &entries), blocks))
}

struct Tree {
    root: Cid,
    blocks: Vec<(Cid, Vec<u8>)>,
}

fn tree(keys: &[Vec<u8>]) -> Tree {
    let mut pairs: Vec<(Vec<u8>, Cid)> = keys
        .iter()
        .enumerate()
        .map(|(i, k)| (k.clone(), record(i as i64).0))
        .collect();
    pairs.sort();
    pairs.dedup_by(|a, b| a.0 == b.0);
    let mut blocks = Vec::new();
    let top = pairs.iter().map(|(k, _)| key_layer(k)).max();
    let root = match top {
        None => put(&node(None, &[]), &mut blocks),
        Some(top) => build(&pairs, top, &mut blocks).unwrap(),
    };
    Tree { root, blocks }
}

fn value_of(t: &[Vec<u8>], k: &[u8]) -> Cid {
    let i = t.iter().position(|x| x == k).unwrap();
    record(i as i64).0
}

/// The commit map without `sig`.
fn unsigned(did: &str, rev: &str, data: &Cid) -> BTreeMap<String, LexValue> {
    BTreeMap::from([
        ("did".to_owned(), LexValue::String(did.into())),
        ("version".to_owned(), LexValue::Integer(3)),
        ("data".to_owned(), LexValue::Cid(data.clone())),
        ("rev".to_owned(), LexValue::String(rev.into())),
        ("prev".to_owned(), LexValue::Null),
    ])
}

/// Sign `map` (which must not hold `sig`) and return the commit block.
fn sign(author: &Author, mut map: BTreeMap<String, LexValue>) -> (Cid, Vec<u8>) {
    let bytes = lex_cbor::encode(&LexValue::Map(map.clone())).unwrap();
    let sig = author.kp.sign(&bytes).unwrap();
    map.insert("sig".to_owned(), LexValue::Bytes(sig));
    let b = lex_cbor::encode(&LexValue::Map(map)).unwrap();
    (Cid::for_cbor(&b), b)
}

/// A commit block with `sig` replaced by `sig`.
fn with_sig(map: &BTreeMap<String, LexValue>, sig: Vec<u8>) -> (Cid, Vec<u8>) {
    let mut m = map.clone();
    m.insert("sig".to_owned(), LexValue::Bytes(sig));
    let b = lex_cbor::encode(&LexValue::Map(m)).unwrap();
    (Cid::for_cbor(&b), b)
}

fn signature_of(block: &[u8]) -> Vec<u8> {
    let LexValue::Map(m) = lex_cbor::decode(block).unwrap() else {
        panic!("a map");
    };
    m["sig"].as_bytes().unwrap().to_vec()
}

/// A CAR with the commit as first root, then `blocks`.
fn commit_car(commit: &(Cid, Vec<u8>), blocks: &[(Cid, Vec<u8>)]) -> Vec<u8> {
    let mut all = vec![commit.clone()];
    all.extend_from_slice(blocks);
    car(std::slice::from_ref(&commit.0), &all)
}

fn as_commit<'a>(cid: &'a Cid) -> FrameKind<'a> {
    FrameKind::Commit {
        commit: Some(cid),
        repo: DID,
        rev: REV,
    }
}

/// The class a fully keyed check gives `action` on `rkey` in `car`:
/// `fetched` from the author's document (multibase `key`), or a current
/// one at the consumer.
fn class_of(
    car_bytes: &[u8],
    commit_cid: &Cid,
    action: Action,
    rkey: &str,
    op_cid: Option<&Cid>,
    key: Option<&str>,
    fetched: bool,
) -> Class {
    let mut index = CarIndex::new(car_bytes);
    let commit = match check_commit(&mut index, as_commit(commit_cid)) {
        Ok(c) => c,
        Err(class) => return class,
    };
    let k = verify_with_key(&commit, key);
    let r = Lookup::new().find(&mut index, &commit.data, &key_bytes(rkey));
    classify(action, op_cid, &r.outcome, Some(&k), fetched)
}

fn key_bytes(rkey: &str) -> Vec<u8> {
    key(rkey)
}

fn many_keys(n: usize) -> Vec<Vec<u8>> {
    (0..n).map(|i| key(&format!("3k{i:05}"))).collect()
}

// ---------------------------------------------------------------------------
// Revs
// ---------------------------------------------------------------------------

#[test]
fn revs_are_tids_with_the_top_bit_clear_and_time_is_unmasked() {
    assert!(is_valid_tid(REV));
    for first in "234567ab".chars() {
        assert!(is_valid_tid(&format!("{first}{}", &REV[1..])), "{first}");
    }
    for first in "cdefghijklmnopqrstuvwxyz".chars() {
        assert!(!is_valid_tid(&format!("{first}{}", &REV[1..])), "{first}");
    }
    for bad in [
        "",
        "3l3qo2vutsw2",
        "3l3qo2vutsw2bb",
        "3l3qo2vutsw21",
        "3L3QO2VUTSW2B",
    ] {
        assert!(!is_valid_tid(bad), "{bad}");
        assert_eq!(tid_micros(bad), None);
    }
    // A current TID decodes to its time; string order is time order.
    let t = tid_time(REV).unwrap();
    assert!(t.timestamp() > 1_700_000_000 && t.timestamp() < 1_900_000_000);
    // The last two characters are the clock id (the low 10 bits).
    assert_eq!(tid_micros("3l3qo2vutsw2c"), tid_micros(REV));
    assert!(tid_micros("3l3qo2vutsx2b") > tid_micros(REV));
    assert!(tid_micros("bzzzzzzzzzzzz") > tid_micros("7zzzzzzzzzzzz"));
}

// ---------------------------------------------------------------------------
// Commit-level checks
// ---------------------------------------------------------------------------

///  (verifier level): a genuine create in a multi-layer tree is
/// verified for each key type; the lookup visits more than one node.
#[test]
fn a_genuine_commit_and_lookup_verify_for_each_key_type() {
    let keys = many_keys(300);
    let t = tree(&keys);
    for a in authors() {
        let commit = sign(&a, unsigned(DID, REV, &t.root));
        let bytes = commit_car(&commit, &t.blocks);
        let mut index = CarIndex::new(&bytes);
        let c = check_commit(&mut index, as_commit(&commit.0)).unwrap();
        assert_eq!(c.did, DID);
        assert_eq!(c.rev, REV);
        assert_eq!(c.data, t.root);
        assert_eq!(
            verify_with_key(&c, Some(&a.multibase())),
            KeyCheck::Verified { key: a.multibase() },
            "{}",
            a.name
        );
        let mut deep = 0;
        let mut lookup = Lookup::new();
        for k in &keys {
            let r = lookup.find(&mut index, &c.data, k);
            assert_eq!(r.outcome, Ok(Found::Present(value_of(&keys, k))));
            assert!(r.visited.first() == Some(&t.root));
            deep = deep.max(r.visited.len());
        }
        assert!(deep >= 2, "the tree has more than one layer");
        let k = &keys[17];
        assert_eq!(
            class_of(
                &bytes,
                &commit.0,
                Action::Update,
                std::str::from_utf8(&k[COLL.len() + 1..]).unwrap(),
                Some(&value_of(&keys, k)),
                Some(&a.multibase()),
                false
            ),
            Class::Verified,
            "{}",
            a.name
        );
        // The other author's key does not verify it.
        let other = authors()
            .into_iter()
            .find(|o| o.name != a.name)
            .unwrap()
            .multibase();
        assert_eq!(verify_with_key(&c, Some(&other)), KeyCheck::Failed);
    }
}

///  and r9 N6: a high-S signature fails against the key; a
/// 63-byte one, and 64-byte ones with `r` or `s` zero or past k256's order,
/// are `bad_signature` keylessly, the frame still processed.
#[test]
fn high_s_and_impossible_signatures_are_bad_signature() {
    let t = tree(&many_keys(10));
    for a in authors() {
        let map = unsigned(DID, REV, &t.root);
        let good = sign(&a, map.clone());
        let sig = signature_of(&good.1);
        assert_eq!(sig.len(), 64);

        // High-S: the same (r, n - s) verifies only malleably.
        let mut high = sig[..32].to_vec();
        high.extend(negate(&a.order, &sig[32..]));
        let high_commit = with_sig(&map, high);
        let bytes = commit_car(&high_commit, &t.blocks);
        let mut index = CarIndex::new(&bytes);
        let c = check_commit(&mut index, as_commit(&high_commit.0))
            .expect("a high-S signature is in range: judged against the key");
        assert_eq!(
            verify_with_key(&c, Some(&a.multibase())),
            KeyCheck::Failed,
            "{}",
            a.name
        );
        let k = &many_keys(10)[3];
        let rkey = std::str::from_utf8(&k[COLL.len() + 1..])
            .unwrap()
            .to_owned();
        let cid = value_of(&many_keys(10), k);
        assert_eq!(
            class_of(
                &bytes,
                &high_commit.0,
                Action::Update,
                &rkey,
                Some(&cid),
                Some(&a.multibase()),
                true
            ),
            Class::BadSignature
        );
        assert_eq!(
            class_of(
                &bytes,
                &high_commit.0,
                Action::Update,
                &rkey,
                Some(&cid),
                Some(&a.multibase()),
                false
            ),
            Class::Pending,
            "at the consumer a failing current key defers"
        );

        // Keyless: never verifies under any key.
        let mut r_zero = vec![0u8; 32];
        r_zero.extend_from_slice(&sig[32..]);
        let mut s_order = sig[..32].to_vec();
        s_order.extend_from_slice(&K256_ORDER);
        let mut s_max = sig[..32].to_vec();
        s_max.extend_from_slice(&[0xff; 32]);
        for bad in [
            sig[..63].to_vec(),
            sig.clone().into_iter().chain([0]).collect(),
            Vec::new(),
            r_zero,
            s_order,
            s_max,
        ] {
            let commit = with_sig(&map, bad.clone());
            let bytes = commit_car(&commit, &t.blocks);
            let mut index = CarIndex::new(&bytes);
            assert_eq!(
                check_commit(&mut index, as_commit(&commit.0)),
                Err(Class::BadSignature),
                "{} len {}",
                a.name,
                bad.len()
            );
        }
    }
    // In range for p256 is in range for k256 too: below p256's order passes.
    let mut in_range = vec![1u8; 32];
    in_range.extend_from_slice(&P256_ORDER);
    assert!(!sig_never_verifies(&in_range));
}

/// : a commit with an unknown extra field, signed over it,
/// verifies; removing it after signing does not.
#[test]
fn an_unknown_extra_field_signed_over_verifies() {
    let keys = many_keys(20);
    let t = tree(&keys);
    for a in authors() {
        let mut map = unsigned(DID, REV, &t.root);
        map.insert(
            "zzExtra".to_owned(),
            LexValue::String("future field".into()),
        );
        map.insert("x".to_owned(), LexValue::Integer(1));
        let commit = sign(&a, map.clone());
        let bytes = commit_car(&commit, &t.blocks);
        let k = &keys[5];
        let rkey = std::str::from_utf8(&k[COLL.len() + 1..])
            .unwrap()
            .to_owned();
        assert_eq!(
            class_of(
                &bytes,
                &commit.0,
                Action::Create,
                &rkey,
                Some(&value_of(&keys, k)),
                Some(&a.multibase()),
                false
            ),
            Class::Verified,
            "{}",
            a.name
        );
        // The same signature over the map without the field: fails.
        let sig = signature_of(&commit.1);
        let stripped = with_sig(&unsigned(DID, REV, &t.root), sig);
        let bytes = commit_car(&stripped, &t.blocks);
        assert_eq!(
            class_of(
                &bytes,
                &stripped.0,
                Action::Create,
                &rkey,
                Some(&value_of(&keys, k)),
                Some(&a.multibase()),
                true
            ),
            Class::BadSignature
        );
    }
}

/// item 15d: a non-TID signed rev and a top-bit rev (`d` + a current
/// TID's suffix) are `commit_invalid`.
#[test]
fn non_tid_and_top_bit_revs_are_commit_invalid() {
    let t = tree(&many_keys(5));
    let top_bit = format!("d{}", &REV[1..]);
    let top_bit_j = format!("j{}", &REV[1..]);
    for a in authors() {
        for rev in [
            "3kaaaaaaaab01",
            "notatid",
            "d3qo2vutsw2b",
            top_bit.as_str(),
            top_bit_j.as_str(),
        ] {
            let commit = sign(&a, unsigned(DID, rev, &t.root));
            let bytes = commit_car(&commit, &t.blocks);
            let mut index = CarIndex::new(&bytes);
            let frame = FrameKind::Commit {
                commit: Some(&commit.0),
                repo: DID,
                rev,
            };
            assert_eq!(
                check_commit(&mut index, frame),
                Err(Class::CommitInvalid),
                "{} {rev}",
                a.name
            );
        }
    }
}

#[test]
fn commit_missing_frame_mismatch_and_commit_invalid() {
    let a = &authors()[0];
    let t = tree(&many_keys(5));
    let map = unsigned(DID, REV, &t.root);
    let commit = sign(a, map.clone());
    let check = |bytes: &[u8], kind: FrameKind<'_>| {
        let mut index = CarIndex::new(bytes);
        check_commit(&mut index, kind).map(|_| ())
    };
    let good = commit_car(&commit, &t.blocks);
    assert_eq!(check(&good, as_commit(&commit.0)), Ok(()));

    // commit_missing: no commit field; another commit CID; root block
    // absent; a corrupt block under the root; a root of the wrong form; no
    // roots at all.
    assert_eq!(
        check(
            &good,
            FrameKind::Commit {
                commit: None,
                repo: DID,
                rev: REV
            }
        ),
        Err(Class::CommitMissing)
    );
    let (other, _) = record(99);
    assert_eq!(check(&good, as_commit(&other)), Err(Class::CommitMissing));
    let absent = car(std::slice::from_ref(&commit.0), &t.blocks);
    assert_eq!(
        check(&absent, as_commit(&commit.0)),
        Err(Class::CommitMissing)
    );
    let corrupt = car(
        std::slice::from_ref(&commit.0),
        &[(commit.0.clone(), b"not the commit".to_vec())],
    );
    assert_eq!(
        check(&corrupt, as_commit(&commit.0)),
        Err(Class::CommitMissing)
    );
    let raw = Cid::for_raw(&commit.1);
    let raw_root = car(
        std::slice::from_ref(&raw),
        &[(raw.clone(), commit.1.clone())],
    );
    assert_eq!(check(&raw_root, as_commit(&raw)), Err(Class::CommitMissing));
    let no_roots = car(&[], std::slice::from_ref(&commit));
    assert_eq!(
        check(&no_roots, as_commit(&commit.0)),
        Err(Class::CommitMissing)
    );
    assert_eq!(check(&[], as_commit(&commit.0)), Err(Class::CommitMissing));

    // frame_mismatch: the frame's repo or rev differs from the signed ones.
    assert_eq!(
        check(
            &good,
            FrameKind::Commit {
                commit: Some(&commit.0),
                repo: "did:plc:someoneelse",
                rev: REV
            }
        ),
        Err(Class::FrameMismatch)
    );
    assert_eq!(
        check(
            &good,
            FrameKind::Commit {
                commit: Some(&commit.0),
                repo: DID,
                rev: "3l3qo2vutsw2c"
            }
        ),
        Err(Class::FrameMismatch)
    );

    // commit_invalid: version, a missing or bad field, data of the wrong
    // form (r9 N5), a non-map, a non-canonical encoding.
    let invalid = |mutate: &dyn Fn(&mut BTreeMap<String, LexValue>)| {
        let mut m = map.clone();
        mutate(&mut m);
        let c = sign(a, m);
        let bytes = commit_car(&c, &t.blocks);
        check(&bytes, as_commit(&c.0))
    };
    assert_eq!(
        invalid(&|m| {
            m.insert("version".into(), LexValue::Integer(2));
        }),
        Err(Class::CommitInvalid)
    );
    assert_eq!(
        invalid(&|m| {
            m.remove("prev");
        }),
        Err(Class::CommitInvalid)
    );
    assert_eq!(
        invalid(&|m| {
            m.insert("prev".into(), LexValue::String("x".into()));
        }),
        Err(Class::CommitInvalid)
    );
    assert_eq!(
        invalid(&|m| {
            m.remove("did");
        }),
        Err(Class::CommitInvalid)
    );
    assert_eq!(
        invalid(&|m| {
            m.insert("data".into(), LexValue::Cid(Cid::for_raw(b"x")));
        }),
        Err(Class::CommitInvalid)
    );
    assert_eq!(
        invalid(&|m| {
            m.insert("data".into(), LexValue::Null);
        }),
        Err(Class::CommitInvalid)
    );
    assert_eq!(
        invalid(&|m| {
            m.insert("rev".into(), LexValue::Integer(5));
        }),
        Err(Class::CommitInvalid)
    );
    // `sig` missing or not bytes.
    let unsig = lex_cbor::encode(&LexValue::Map(map.clone())).unwrap();
    let c = Cid::for_cbor(&unsig);
    assert_eq!(
        check(
            &car(std::slice::from_ref(&c), &[(c.clone(), unsig)]),
            as_commit(&c)
        ),
        Err(Class::CommitInvalid)
    );
    // An array, not a map.
    let arr = lex_cbor::encode(&LexValue::Array(vec![LexValue::Integer(3)])).unwrap();
    let c = Cid::for_cbor(&arr);
    assert_eq!(
        check(
            &car(std::slice::from_ref(&c), &[(c.clone(), arr)]),
            as_commit(&c)
        ),
        Err(Class::CommitInvalid)
    );
    // Non-canonical: a map with one-byte integer encoded long (0x18 0x03).
    let mut nc = commit.1.clone();
    let pos = nc.windows(8).position(|w| w == b"version\x03").unwrap();
    nc.splice(pos + 7..pos + 8, [0x18, 0x03]);
    let c = Cid::for_cbor(&nc);
    assert_eq!(
        check(
            &car(std::slice::from_ref(&c), &[(c.clone(), nc)]),
            as_commit(&c)
        ),
        Err(Class::CommitInvalid)
    );
}

#[test]
fn sync_and_proof_reads_take_the_root_as_the_commit() {
    let a = &authors()[1];
    let t = tree(&many_keys(5));
    let commit = sign(a, unsigned(DID, REV, &t.root));
    let only = car(
        std::slice::from_ref(&commit.0),
        std::slice::from_ref(&commit),
    );
    let mut index = CarIndex::new(&only);
    let c = check_commit(&mut index, FrameKind::Sync { did: DID, rev: REV }).unwrap();
    assert_eq!(c.cid, commit.0);
    assert!(matches!(
        verify_with_key(&c, Some(&a.multibase())),
        KeyCheck::Verified { .. }
    ));
    let mut index = CarIndex::new(&only);
    assert_eq!(
        check_commit(
            &mut index,
            FrameKind::Sync {
                did: DID,
                rev: "3l3qo2vutsw2c"
            }
        ),
        Err(Class::FrameMismatch)
    );
    // A backfill read: any valid rev, the DID must match.
    let mut index = CarIndex::new(&only);
    assert!(check_commit(&mut index, FrameKind::Proof { did: DID }).is_ok());
    let mut index = CarIndex::new(&only);
    assert_eq!(
        check_commit(&mut index, FrameKind::Proof { did: "did:plc:x" }),
        Err(Class::FrameMismatch)
    );
}

#[test]
fn keys_no_key_unsupported_and_their_classes() {
    let a = &authors()[0];
    let keys = many_keys(5);
    let t = tree(&keys);
    let commit = sign(a, unsigned(DID, REV, &t.root));
    let bytes = commit_car(&commit, &t.blocks);
    let mut index = CarIndex::new(&bytes);
    let c = check_commit(&mut index, as_commit(&commit.0)).unwrap();
    assert_eq!(verify_with_key(&c, None), KeyCheck::NoKey);
    // A legacy uncompressed multibase and garbage are unsupported.
    for bad in ["zQ3notakey", "uAAAA", "", "z", "zabc0OIl"] {
        assert_eq!(
            verify_with_key(&c, Some(bad)),
            KeyCheck::UnsupportedKey,
            "{bad}"
        );
    }
    let k = &keys[0];
    let rkey = std::str::from_utf8(&k[COLL.len() + 1..])
        .unwrap()
        .to_owned();
    let cid = value_of(&keys, k);
    assert_eq!(
        class_of(
            &bytes,
            &commit.0,
            Action::Create,
            &rkey,
            Some(&cid),
            None,
            true
        ),
        Class::NoKey
    );
    assert_eq!(
        class_of(
            &bytes,
            &commit.0,
            Action::Create,
            &rkey,
            Some(&cid),
            Some("zQ3x"),
            true
        ),
        Class::UnsupportedKey
    );
    assert_eq!(
        class_of(
            &bytes,
            &commit.0,
            Action::Create,
            &rkey,
            Some(&cid),
            None,
            false
        ),
        Class::Pending
    );
    // No document at all at the consumer: pending.
    let r = Lookup::new().find(&mut index, &c.data, k);
    assert_eq!(
        classify(Action::Create, Some(&cid), &r.outcome, None, false),
        Class::Pending
    );
}

// ---------------------------------------------------------------------------
// The MST lookup
// ---------------------------------------------------------------------------

/// The lookup's mismatch cases: another CID at the key, a delete of a held
/// key, a create of an absent one.
#[test]
fn mismatches_are_mst_mismatch() {
    let a = &authors()[0];
    let keys = many_keys(40);
    let t = tree(&keys);
    let commit = sign(a, unsigned(DID, REV, &t.root));
    let bytes = commit_car(&commit, &t.blocks);
    let mb = a.multibase();
    let k = &keys[9];
    let rkey = std::str::from_utf8(&k[COLL.len() + 1..])
        .unwrap()
        .to_owned();
    let (other, _) = record(1_000);
    assert_eq!(
        class_of(
            &bytes,
            &commit.0,
            Action::Update,
            &rkey,
            Some(&other),
            Some(&mb),
            true
        ),
        Class::MstMismatch
    );
    assert_eq!(
        class_of(
            &bytes,
            &commit.0,
            Action::Delete,
            &rkey,
            None,
            Some(&mb),
            true
        ),
        Class::MstMismatch
    );
    assert_eq!(
        class_of(
            &bytes,
            &commit.0,
            Action::Create,
            "3kabsent",
            Some(&other),
            Some(&mb),
            true
        ),
        Class::MstMismatch
    );
    // Keyless: the same without any key.
    let mut index = CarIndex::new(&bytes);
    let c = check_commit(&mut index, as_commit(&commit.0)).unwrap();
    let r = Lookup::new().find(&mut index, &c.data, k);
    assert_eq!(
        classify(Action::Delete, None, &r.outcome, None, false),
        Class::MstMismatch
    );
}

/// : a delete with a valid absence lookup is verified; without a
/// node the lookup needs it is `mst_incomplete`, keylessly.
#[test]
fn an_absence_lookup_verifies_and_a_missing_node_is_mst_incomplete() {
    let keys = many_keys(300);
    let t = tree(&keys);
    for a in authors() {
        let commit = sign(&a, unsigned(DID, REV, &t.root));
        let bytes = commit_car(&commit, &t.blocks);
        // An absent key whose lookup goes below the root.
        let mut index = CarIndex::new(&bytes);
        let c = check_commit(&mut index, as_commit(&commit.0)).unwrap();
        let mut lookup = Lookup::new();
        let (rkey, r) = (0..1_000)
            .map(|i| format!("3m{i:05}"))
            .map(|rk| {
                let r = lookup.find(&mut index, &c.data, &key(&rk));
                (rk, r)
            })
            .find(|(_, r)| r.visited.len() >= 2)
            .unwrap();
        assert_eq!(r.outcome, Ok(Found::Absent));
        assert_eq!(r.as_column().as_deref(), Some("absent"));
        assert_eq!(
            class_of(
                &bytes,
                &commit.0,
                Action::Delete,
                &rkey,
                None,
                Some(&a.multibase()),
                false
            ),
            Class::Verified,
            "{}",
            a.name
        );

        // Drop the last node of that path from the CAR.
        let dropped = r.visited.last().unwrap().clone();
        let fewer: Vec<_> = t
            .blocks
            .iter()
            .filter(|(c, _)| *c != dropped)
            .cloned()
            .collect();
        let bytes = commit_car(&commit, &fewer);
        let mut index = CarIndex::new(&bytes);
        let c = check_commit(&mut index, as_commit(&commit.0)).unwrap();
        let r2 = Lookup::new().find(&mut index, &c.data, &key(&rkey));
        assert_eq!(r2.outcome, Err(LookupFail::Incomplete));
        assert_eq!(r2.as_column(), None, "never parked");
        assert_eq!(
            classify(Action::Delete, None, &r2.outcome, None, false),
            Class::MstIncomplete
        );
        assert_eq!(
            class_of(
                &bytes,
                &commit.0,
                Action::Delete,
                &rkey,
                None,
                Some(&a.multibase()),
                true
            ),
            Class::MstIncomplete
        );
    }
}

/// item 12b: a genuine tree whose lookup path crosses an empty
/// intermediate node verifies.
#[test]
fn a_path_through_an_empty_intermediate_node_verifies() {
    // A layer-2 key above a layer-0 key, nothing at layer 1 between them.
    let candidates: Vec<Vec<u8>> = (0..20_000).map(|i| key(&format!("3e{i:06}"))).collect();
    let high = candidates
        .iter()
        .find(|k| key_layer(k) == 2)
        .unwrap()
        .clone();
    // "3a…" sorts before every "3e…" key.
    let low = keys_at(0, 1, "a")[0].clone();
    assert!(low.as_slice() < high.as_slice());
    let keys = vec![low.clone(), high.clone()];
    let t = tree(&keys);
    for a in authors() {
        let commit = sign(&a, unsigned(DID, REV, &t.root));
        let bytes = commit_car(&commit, &t.blocks);
        let mut index = CarIndex::new(&bytes);
        let c = check_commit(&mut index, as_commit(&commit.0)).unwrap();
        let r = Lookup::new().find(&mut index, &c.data, &low);
        assert_eq!(r.visited.len(), 3, "root, the empty layer-1 node, the leaf");
        let mid = index.block(&r.visited[1]).unwrap();
        let LexValue::Map(m) = lex_cbor::decode(mid).unwrap() else {
            panic!()
        };
        assert_eq!(
            m["e"],
            LexValue::Array(vec![]),
            "an empty intermediate node"
        );
        let rkey = std::str::from_utf8(&low[COLL.len() + 1..])
            .unwrap()
            .to_owned();
        assert_eq!(
            class_of(
                &bytes,
                &commit.0,
                Action::Create,
                &rkey,
                Some(&value_of(&keys, &low)),
                Some(&a.multibase()),
                false
            ),
            Class::Verified,
            "{}",
            a.name
        );
    }
}

/// The empty repo: an empty root with a null `l` holds nothing; a create in
/// it is a mismatch, a delete verifies.
#[test]
fn the_empty_tree_holds_nothing() {
    let a = &authors()[0];
    let t = tree(&[]);
    let commit = sign(a, unsigned(DID, REV, &t.root));
    let bytes = commit_car(&commit, &t.blocks);
    let (cid, _) = record(1);
    assert_eq!(
        class_of(
            &bytes,
            &commit.0,
            Action::Delete,
            "3k",
            None,
            Some(&a.multibase()),
            true
        ),
        Class::Verified
    );
    assert_eq!(
        class_of(
            &bytes,
            &commit.0,
            Action::Create,
            "3k",
            Some(&cid),
            Some(&a.multibase()),
            true
        ),
        Class::MstMismatch
    );
}

/// Keys of the layers asked for, in order (for hand-built hostile nodes).
fn keys_at(layer: u32, n: usize, tag: &str) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = (0..200_000)
        .map(|i| key(&format!("3{tag}{i:06}")))
        .filter(|k| key_layer(k) == layer)
        .take(n)
        .collect();
    out.sort();
    out
}

/// A hostile tree: the root's blocks and the key a lookup asks for.
struct Hostile {
    name: &'static str,
    root: Cid,
    blocks: Vec<(Cid, Vec<u8>)>,
    target: Vec<u8>,
}

/// Builds a hostile tree into the blocks; returns its root and target key.
type HostileBuild<'a> = dyn Fn(&mut Vec<(Cid, Vec<u8>)>) -> (Cid, Vec<u8>) + 'a;

fn hostile_trees() -> Vec<Hostile> {
    let (v, _) = record(1);
    let l0 = keys_at(0, 6, "a");
    let l1 = keys_at(1, 4, "b");
    let mut out = Vec::new();
    let mut one = |name: &'static str, build: &HostileBuild<'_>| {
        let mut blocks = Vec::new();
        let (root, target) = build(&mut blocks);
        out.push(Hostile {
            name,
            root,
            blocks,
            target,
        });
    };

    one("a non-UTF-8 key suffix", &|b| {
        let mut k = l0[0].clone();
        k.push(0xff);
        let root = put(&node_value(None, vec![entry_value(0, &k, &v, None)]), b);
        (root, k)
    });
    one("p larger than the previous key", &|b| {
        let root = put(
            &node_value(
                None,
                vec![
                    entry_value(0, &l0[0], &v, None),
                    entry_value(l0[0].len() as i64 + 5, b"x", &v, None),
                ],
            ),
            b,
        );
        (root, l0[1].clone())
    });
    one("p > 0 on the first entry", &|b| {
        let root = put(&node_value(None, vec![entry_value(2, &l0[0], &v, None)]), b);
        (root, l0[0].clone())
    });
    one("unsorted keys", &|b| {
        let root = put(
            &node(
                None,
                &[
                    (l0[1].clone(), v.clone(), None),
                    (l0[0].clone(), v.clone(), None),
                ],
            ),
            b,
        );
        (root, l0[2].clone())
    });
    one("a duplicate key", &|b| {
        let root = put(
            &node(
                None,
                &[
                    (l0[0].clone(), v.clone(), None),
                    (l0[0].clone(), v.clone(), None),
                ],
            ),
            b,
        );
        (root, l0[0].clone())
    });
    one("a key at the wrong layer", &|b| {
        // A layer-1 root whose second key is layer 0.
        let mut ks = [l1[0].clone(), l0[0].clone()];
        ks.sort();
        let ents: Vec<_> = ks.iter().map(|k| (k.clone(), v.clone(), None)).collect();
        let root = put(&node(None, &ents), b);
        (root, ks[1].clone())
    });
    one("a key outside its parent's range", &|b| {
        // A layer-1 root [K1]; its l child (keys below K1 only) holds a
        // layer-0 key above K1 ("3z…" sorts after "3b…").
        let above = keys_at(0, 1, "z")[0].clone();
        assert!(above.as_slice() > l1[0].as_slice());
        let child = put(&node(None, &[(above, v.clone(), None)]), b);
        let root = put(&node(Some(&child), &[(l1[0].clone(), v.clone(), None)]), b);
        // "3a…" sorts before "3b…", so the lookup descends into l.
        assert!(l0[0].as_slice() < l1[0].as_slice());
        (root, l0[0].clone())
    });
    one("a malformed t", &|b| {
        let mut e = BTreeMap::new();
        e.insert("p".to_owned(), LexValue::Integer(0));
        e.insert("k".to_owned(), LexValue::Bytes(l1[0].clone()));
        e.insert("v".to_owned(), LexValue::Cid(v.clone()));
        e.insert("t".to_owned(), LexValue::Integer(7));
        let root = put(&node_value(None, vec![LexValue::Map(e)]), b);
        (root, l1[1].clone())
    });
    one("a t of the wrong CID form (r9 N5)", &|b| {
        let raw = Cid::for_raw(b"leaf");
        let root = put(&node(None, &[(l1[0].clone(), v.clone(), Some(raw))]), b);
        (root, l1[1].clone())
    });
    one("a v of the wrong CID form (r9 N5)", &|b| {
        let root = put(&node(None, &[(l0[0].clone(), Cid::for_raw(b"r"), None)]), b);
        (root, l0[0].clone())
    });
    one("a missing l", &|b| {
        let root = put(
            &LexValue::Map(BTreeMap::from([(
                "e".to_owned(),
                LexValue::Array(vec![entry_value(0, &l0[0], &v, None)]),
            )])),
            b,
        );
        (root, l0[0].clone())
    });
    one("a missing t", &|b| {
        let e = LexValue::Map(BTreeMap::from([
            ("p".to_owned(), LexValue::Integer(0)),
            ("k".to_owned(), LexValue::Bytes(l0[0].clone())),
            ("v".to_owned(), LexValue::Cid(v.clone())),
        ]));
        let root = put(&node_value(None, vec![e]), b);
        (root, l0[0].clone())
    });
    one("an extra node field", &|b| {
        let mut m = BTreeMap::from([
            ("l".to_owned(), LexValue::Null),
            (
                "e".to_owned(),
                LexValue::Array(vec![entry_value(0, &l0[0], &v, None)]),
            ),
        ]);
        m.insert("x".to_owned(), LexValue::Integer(1));
        let root = put(&LexValue::Map(m), b);
        (root, l0[0].clone())
    });
    one("a negative p", &|b| {
        let root = put(
            &node_value(None, vec![entry_value(-1, &l0[0], &v, None)]),
            b,
        );
        (root, l0[0].clone())
    });
    one("a layer-0 node with a t", &|b| {
        let leaf = put(&node(None, &[(l0[2].clone(), v.clone(), None)]), b);
        let root = put(&node(None, &[(l0[0].clone(), v.clone(), Some(leaf))]), b);
        (root, l0[1].clone())
    });
    one("a layer-0 node with an l", &|b| {
        let leaf = put(&node(None, &[(l0[0].clone(), v.clone(), None)]), b);
        let root = put(&node(Some(&leaf), &[(l0[3].clone(), v.clone(), None)]), b);
        (root, l0[1].clone())
    });
    one("an empty root holding only an l", &|b| {
        let leaf = put(&node(None, &[(l0[0].clone(), v.clone(), None)]), b);
        let root = put(&node(Some(&leaf), &[]), b);
        (root, l0[0].clone())
    });
    one("an empty non-root node without an l", &|b| {
        let empty = put(&node(None, &[]), b);
        let root = put(&node(Some(&empty), &[(l1[3].clone(), v.clone(), None)]), b);
        (
            root,
            l0.iter()
                .find(|k| k.as_slice() < l1[3].as_slice())
                .cloned()
                .unwrap(),
        )
    });
    one("an invalid repo path", &|b| {
        let k = b"no-slash-here".to_vec();
        let root = put(&node_value(None, vec![entry_value(0, &k, &v, None)]), b);
        (root, k)
    });
    one("a 33-node chain", &|b| {
        // A leaf under 32 empty intermediate nodes under a layer-2 root
        // ("3c…" sorts after the "3a…" leaf key, so the descent takes l).
        // A valid chain that deep would need a root key at layer 32 or
        // more (64 leading zero bits), which no search can find, so the
        // layer rule refuses this one (a layer-0 node with an l) before the
        // 32-node cap; the cap is the backstop.
        let mut child = put(&node(None, &[(l0[0].clone(), v.clone(), None)]), b);
        for _ in 0..32 {
            child = put(&node(Some(&child), &[]), b);
        }
        let top = keys_at(2, 1, "c")[0].clone();
        assert!(l0[0].as_slice() < top.as_slice());
        let root = put(&node(Some(&child), &[(top, v.clone(), None)]), b);
        (root, l0[0].clone())
    });
    one("a node that is not a map", &|b| {
        let root = put(&LexValue::Array(vec![]), b);
        (root, l0[0].clone())
    });
    out
}

/// items 12 and 12c: each hostile node signed by the author is
/// `mst_invalid` (no gap), with no panic; under a commit whose signature
/// does not verify it is `pending` at the consumer and `bad_signature`
/// once fetched, never `mst_invalid`.
#[test]
fn hostile_nodes_are_mst_invalid_only_after_the_signature() {
    for a in authors() {
        let mb = a.multibase();
        for h in hostile_trees() {
            let commit = sign(&a, unsigned(DID, REV, &h.root));
            let bytes = commit_car(&commit, &h.blocks);
            let mut index = CarIndex::new(&bytes);
            let c = check_commit(&mut index, as_commit(&commit.0)).unwrap();
            let r = Lookup::new().find(&mut index, &c.data, &h.target);
            assert_eq!(
                r.outcome,
                Err(LookupFail::Invalid),
                "{}: {}",
                a.name,
                h.name
            );
            assert_eq!(
                r.as_column().as_deref(),
                Some("mst_invalid"),
                "parked with its result"
            );
            let key = verify_with_key(&c, Some(&mb));
            assert!(matches!(key, KeyCheck::Verified { .. }), "{}", h.name);
            // Whatever the op claims, an invalid tree is the author's once
            // the signature verified.
            for (action, cid) in [(Action::Create, Some(record(1).0)), (Action::Delete, None)] {
                assert_eq!(
                    classify(action, cid.as_ref(), &r.outcome, Some(&key), false),
                    Class::MstInvalid,
                    "{}",
                    h.name
                );
                assert_eq!(
                    classify(action, cid.as_ref(), &r.outcome, Some(&key), true),
                    Class::MstInvalid
                );
                assert!(!Class::MstInvalid.gaps());
            }

            // 12c: a bad signature over the same tree.
            let mut sig = signature_of(&commit.1);
            sig[40] ^= 0x01;
            let forged = with_sig(&unsigned(DID, REV, &h.root), sig);
            let bytes = commit_car(&forged, &h.blocks);
            let mut index = CarIndex::new(&bytes);
            let c = check_commit(&mut index, as_commit(&forged.0)).unwrap();
            let r = Lookup::new().find(&mut index, &c.data, &h.target);
            assert_eq!(r.outcome, Err(LookupFail::Invalid));
            let key = verify_with_key(&c, Some(&mb));
            assert_eq!(key, KeyCheck::Failed, "{}", h.name);
            assert_eq!(
                classify(
                    Action::Create,
                    Some(&record(1).0),
                    &r.outcome,
                    Some(&key),
                    false
                ),
                Class::Pending
            );
            assert_eq!(
                classify(Action::Create, Some(&record(1).0), &r.outcome, None, false),
                Class::Pending
            );
            let settled = classify(
                Action::Create,
                Some(&record(1).0),
                &r.outcome,
                Some(&key),
                true,
            );
            assert_eq!(settled, Class::BadSignature, "{}", h.name);
            assert!(settled.gaps());
        }
    }
}

#[test]
fn layers_and_paths() {
    // Layer = leading zero bits of SHA-256(key) / 2.
    for k in many_keys(500) {
        let h = Sha256::digest(&k);
        let mut bits = 0;
        for b in h {
            if b == 0 {
                bits += 8;
            } else {
                bits += b.leading_zeros();
                break;
            }
        }
        assert_eq!(key_layer(&k), bits / 2);
    }
    assert!(is_valid_mst_key(b"app.bsky.feed.post/3k2a"));
    assert!(is_valid_mst_key(b"com.example.x/self:~_-."));
    let bad: [&[u8]; 7] = [
        b"noslash", b"/rkey", b"coll/", b"a/b/c", b"a/b c", b"a/\xff", b"",
    ];
    for bad in bad {
        assert!(!is_valid_mst_key(bad), "{bad:?}");
    }
    assert!(!is_valid_mst_key(&[b'a'; 1025]));
}

#[test]
fn classes_name_the_migration_domain() {
    let names: Vec<&str> = Class::ALL.iter().map(|c| c.as_str()).collect();
    assert_eq!(
        names,
        [
            "verified",
            "pending",
            "identity_unavailable",
            "no_key",
            "unsupported_key",
            "bad_signature",
            "commit_missing",
            "commit_invalid",
            "frame_mismatch",
            "mst_mismatch",
            "mst_incomplete",
            "mst_invalid",
            "deferred_cap",
            "unchecked",
            "not_checked"
        ]
    );
    for c in Class::ALL {
        assert_eq!(Class::parse(c.as_str()), Some(c));
    }
    assert_eq!(Class::parse("nope"), None);
    assert!(Tier::Verified > Tier::Unverified && Tier::Unverified > Tier::Refused);
    assert_eq!(Class::Pending.tier(), None);
    assert_eq!(Class::NotChecked.tier(), Some(Tier::Unverified));
    assert_eq!(Class::DeferredCap.tier(), Some(Tier::Refused));
    for c in [
        Class::BadSignature,
        Class::CommitMissing,
        Class::CommitInvalid,
        Class::FrameMismatch,
        Class::MstMismatch,
        Class::MstIncomplete,
        Class::DeferredCap,
    ] {
        assert!(c.gaps(), "{c}");
    }
    for c in [
        Class::Verified,
        Class::IdentityUnavailable,
        Class::NoKey,
        Class::UnsupportedKey,
        Class::MstInvalid,
        Class::Pending,
        Class::NotChecked,
    ] {
        assert!(!c.gaps(), "{c}");
    }
}

// ---------------------------------------------------------------------------
// Fuzzing
// ---------------------------------------------------------------------------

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

fn commit_frame_bytes(commit_cid: &Cid, ops: Vec<LexValue>, blocks: Vec<u8>) -> Vec<u8> {
    let body = LexValue::Map(BTreeMap::from([
        ("seq".to_owned(), LexValue::Integer(1)),
        ("repo".to_owned(), LexValue::String(DID.into())),
        ("rev".to_owned(), LexValue::String(REV.into())),
        ("since".to_owned(), LexValue::Null),
        ("commit".to_owned(), LexValue::Cid(commit_cid.clone())),
        ("ops".to_owned(), LexValue::Array(ops)),
        ("blocks".to_owned(), LexValue::Bytes(blocks)),
        (
            "time".to_owned(),
            LexValue::String("2026-11-02T00:00:00Z".into()),
        ),
    ]));
    encode_frame("#commit", &body)
}

fn op_value(action: &str, rkey: &[u8], cid: Option<&Cid>) -> LexValue {
    LexValue::Map(BTreeMap::from([
        ("action".to_owned(), LexValue::String(action.into())),
        (
            "path".to_owned(),
            LexValue::String(String::from_utf8_lossy(rkey).into_owned()),
        ),
        (
            "cid".to_owned(),
            cid.cloned().map_or(LexValue::Null, LexValue::Cid),
        ),
    ]))
}

/// A random data-model value of bounded depth, biased toward MST shapes.
fn random_value(rng: &mut Rng, depth: u32, cids: &[Cid]) -> LexValue {
    let pick = if depth == 0 {
        rng.below(6)
    } else {
        rng.below(9)
    };
    match pick {
        0 => LexValue::Null,
        1 => LexValue::Integer(rng.next() as i64 % 2_000 - 1_000),
        2 => LexValue::Bytes((0..rng.below(40)).map(|_| rng.byte()).collect()),
        3 => LexValue::String(
            (0..rng.below(20))
                .map(|_| char::from(b'a' + rng.below(26) as u8))
                .collect(),
        ),
        4 | 5 => match cids.get(rng.below(cids.len() + 1)) {
            Some(c) => LexValue::Cid(c.clone()),
            None => LexValue::Cid(Cid::for_raw(&[rng.byte()])),
        },
        6 => LexValue::Array(
            (0..rng.below(5))
                .map(|_| random_value(rng, depth - 1, cids))
                .collect(),
        ),
        _ => {
            let names = ["l", "e", "p", "k", "v", "t", "x"];
            LexValue::Map(
                (0..rng.below(5))
                    .map(|_| {
                        (
                            names[rng.below(names.len())].to_owned(),
                            random_value(rng, depth - 1, cids),
                        )
                    })
                    .collect(),
            )
        }
    }
}

/// : the frame decoder plus the verifier on random bytes, on
/// byte-level mutations of a genuine frame, and on random, correctly hashed
/// node blocks under an author-signed commit: every input returns.
/// (A panic would abort the test binary, failing QA.)
#[test]
fn fuzz_the_decoder_and_verifier_without_panicking() {
    let a = &authors()[0];
    let mb = a.multibase();
    let keys = many_keys(60);
    let t = tree(&keys);
    let commit = sign(a, unsigned(DID, REV, &t.root));
    let ops: Vec<LexValue> = keys
        .iter()
        .take(8)
        .map(|k| op_value("update", k, Some(&value_of(&keys, k))))
        .chain([op_value("delete", &key("3kabsent"), None)])
        .collect();
    let genuine = commit_frame_bytes(&commit.0, ops.clone(), commit_car(&commit, &t.blocks));
    let classes = fuzz_one(&genuine, Some(&mb));
    assert_eq!(classes.len(), 9);
    assert!(classes.iter().all(|c| *c == Class::Verified), "{classes:?}");

    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut reached: std::collections::HashSet<Class> = classes.into_iter().collect();

    // Random bytes.
    for _ in 0..3_000 {
        let n = rng.below(300);
        let bytes: Vec<u8> = (0..n).map(|_| rng.byte()).collect();
        for c in fuzz_one(&bytes, Some(&mb)) {
            reached.insert(c);
        }
    }
    // Byte-level mutations of the genuine frame: flips, overwrites,
    // insertions, deletions, truncations.
    for _ in 0..2_500 {
        let mut f = genuine.clone();
        for _ in 0..1 + rng.below(4) {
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
            if f.is_empty() {
                break;
            }
        }
        for c in fuzz_one(&f, Some(&mb)) {
            reached.insert(c);
        }
    }
    // Structured: random node blocks (hashed correctly, so the lookup gets
    // past the block index) under an author-signed commit.
    for _ in 0..1_500 {
        let mut blocks: Vec<(Cid, Vec<u8>)> = Vec::new();
        let mut cids: Vec<Cid> = vec![record(1).0];
        for _ in 0..1 + rng.below(6) {
            let v = if rng.below(3) == 0 {
                random_value(&mut rng, 3, &cids)
            } else {
                // A node-shaped value with random entries.
                let entries = (0..rng.below(5))
                    .map(|_| {
                        let k: Vec<u8> = match rng.below(3) {
                            0 => keys[rng.below(keys.len())].clone(),
                            1 => keys[rng.below(keys.len())][rng.below(10)..].to_vec(),
                            _ => (0..rng.below(30)).map(|_| rng.byte()).collect(),
                        };
                        let t = cids.get(rng.below(cids.len() * 2)).cloned();
                        let p = if rng.below(2) == 0 {
                            0
                        } else {
                            rng.below(40) as i64 - 2
                        };
                        entry_value(p, &k, &cids[rng.below(cids.len())], t.as_ref())
                    })
                    .collect();
                let l = cids.get(rng.below(cids.len() * 2)).cloned();
                node_value(l.as_ref(), entries)
            };
            let c = put(&v, &mut blocks);
            cids.push(c);
        }
        let root = cids.last().unwrap().clone();
        let commit = sign(a, unsigned(DID, REV, &root));
        let ops = (0..1 + rng.below(3))
            .map(|_| {
                let k = &keys[rng.below(keys.len())];
                if rng.below(2) == 0 {
                    op_value("create", k, Some(&cids[rng.below(cids.len())]))
                } else {
                    op_value("delete", k, None)
                }
            })
            .collect();
        let f = commit_frame_bytes(&commit.0, ops, commit_car(&commit, &blocks));
        for c in fuzz_one(&f, Some(&mb)) {
            reached.insert(c);
        }
    }
    // The harness explores more than the decoder's rejections.
    for c in [
        Class::Verified,
        Class::MstInvalid,
        Class::MstMismatch,
        Class::MstIncomplete,
        Class::CommitMissing,
    ] {
        assert!(reached.contains(&c), "fuzzing reached {c}: {reached:?}");
    }
}
