//! the signed-repo builder makes genuine frames for k256 and
//! p256 keys, and each tamper helper produces the class it targets through
//! `relay::verify`.

use super::*;

const COLL: &str = "app.bsky.feed.post";
const DID: &str = "did:plc:signedrepotestaaaaaaaaa";
const REV1: &str = "3l3qo2vutsw2b";
const REV2: &str = "3l3qo2vutsx2b";
const REV3: &str = "3l3qo2vutsy2b";

fn path(rkey: &str) -> String {
    format!("{COLL}/{rkey}")
}

fn repos() -> Vec<Repo> {
    vec![
        Repo::new(DID, AuthorKey::k256(1)),
        Repo::new(DID, AuthorKey::p256(2)),
    ]
}

/// A repo holding 300 records (a tree of several layers), then a commit
/// creating, updating and deleting three of them.
fn busy(repo: &Repo) -> (SignedCommit, Vec<String>) {
    let paths: Vec<String> = (0..300).map(|i| path(&format!("3k{i:05}"))).collect();
    let ops: Vec<_> = paths
        .iter()
        .enumerate()
        .map(|(i, p)| (Action::Create, p.clone(), Some(record(COLL, i as i64).0)))
        .collect();
    let blocks: Vec<_> = (0..300).map(|i| record(COLL, i)).collect();
    repo.commit(REV1, &ops, &blocks);
    let (new, new_block) = record(COLL, 1000);
    let (upd, upd_block) = record(COLL, 1001);
    let signed = repo.commit(
        REV2,
        &[
            (Action::Create, path("3knew"), Some(new)),
            (Action::Update, paths[17].clone(), Some(upd)),
            (Action::Delete, paths[42].clone(), None),
        ],
        &[
            (record(COLL, 1000).0, new_block),
            (record(COLL, 1001).0, upd_block),
        ],
    );
    (signed, paths)
}

fn classes(bytes: &[u8], key: &AuthorKey, fetched: bool) -> Vec<Class> {
    match check_frame(bytes, Some(&key.multibase()), fetched) {
        Verdict::Ops { classes, .. } => classes,
        Verdict::Refused(c) => vec![c],
        other => panic!("{other:?}"),
    }
}

#[test]
fn genuine_frames_verify_for_each_key_type() {
    for repo in repos() {
        let key = repo.key();
        let (signed, paths) = busy(&repo);
        let f = signed.frame(7);
        // The frame's shape.
        assert_eq!(f.commit.as_ref(), Some(&signed.cid));
        assert_eq!(f.roots, vec![signed.cid.clone()]);
        assert_eq!(f.blocks[0], (signed.cid.clone(), signed.block.clone()));
        assert_eq!(f.since.as_deref(), Some(REV1));
        assert!(f.prev_data.is_some() && f.prev_data != Some(signed.data.clone()));
        assert_eq!(f.ops[0].prev, None, "a create has no prev");
        assert_eq!(f.ops[1].prev, Some(record(COLL, 17).0));
        assert_eq!(f.ops[2].prev, Some(record(COLL, 42).0));
        let bytes = f.encode();
        assert_genuine(&bytes, &key.multibase());
        assert_eq!(
            check_frame(&bytes, Some(&key.multibase()), false),
            Verdict::Ops {
                key: KeyCheck::Verified {
                    key: key.multibase()
                },
                classes: vec![Class::Verified; 3]
            }
        );
        // The tree is several layers deep and every key looks up.
        let deep = paths
            .iter()
            .map(|p| signed.path_nodes(p).len())
            .max()
            .unwrap();
        assert!(deep >= 2, "{deep}");
        // The decoded frame carries what the consumer reads.
        let c = f.decoded();
        assert_eq!(c.commit.as_ref(), Some(&signed.cid));
        assert_eq!(c.ops[1].prev, Some(record(COLL, 17).0));
        // The other curve's key does not verify it.
        let other = match key.curve() {
            Curve::K256 => AuthorKey::p256(2),
            Curve::P256 => AuthorKey::k256(1),
        };
        assert!(!is_genuine(&bytes, &other.multibase()));

        // A #sync: the commit block only, as first root.
        let sync = repo.sync(REV3).sync_frame(9);
        assert_eq!(sync.blocks.len(), 1);
        assert_eq!(sync.roots, vec![sync.blocks[0].0.clone()]);
        assert_genuine(&sync.encode(), &key.multibase());
    }
}

#[test]
fn signing_is_deterministic_and_the_tree_is_the_records() {
    let a = Repo::for_did(DID);
    let b = Repo::for_did(DID);
    let ops = [(Action::Create, path("x"), Some(record(COLL, 1).0))];
    let (ca, cb) = (a.commit(REV1, &ops, &[]), b.commit(REV1, &ops, &[]));
    assert_eq!(ca.cid, cb.cid, "the same commit from the same state");
    // Order of writes does not matter: the tree is the record set.
    let c = Repo::for_did(DID);
    let d = Repo::for_did(DID);
    let p = |i: i64| {
        (
            Action::Create,
            path(&format!("k{i}")),
            Some(record(COLL, i).0),
        )
    };
    c.commit(REV1, &[p(1), p(2), p(3)], &[]);
    d.commit(REV1, &[p(3), p(1)], &[]);
    let (tc, td) = (c.tree(), d.commit(REV2, &[p(2)], &[]));
    assert_eq!(tc.root, td.data);
    // An empty repo is one empty node.
    let e = Repo::for_did(DID).sync(REV1);
    assert_eq!(e.nodes.len(), 1);
    assert_eq!(e.nodes[0].1, block_of(&node(None, &[])).1);
}

/// item 12b: the builder writes empty intermediate nodes, and a path
/// through one verifies.
#[test]
fn a_path_through_an_empty_intermediate_node_verifies() {
    let top = keys_at(COLL, 2, 1, "c").remove(0);
    let low = keys_at(COLL, 0, 1, "a").remove(0);
    assert!(low < top);
    let repo = Repo::for_did(DID);
    let ops = [
        (Action::Create, top.clone(), Some(record(COLL, 1).0)),
        (Action::Create, low.clone(), Some(record(COLL, 2).0)),
    ];
    let signed = repo.commit(REV1, &ops, &[]);
    let visited = signed.path_nodes(&low);
    assert_eq!(visited.len(), 3, "root, empty layer-1 node, leaf");
    let middle = signed.nodes.iter().find(|(c, _)| *c == visited[1]).unwrap();
    let LexValue::Map(m) = lex_cbor::decode(&middle.1).unwrap() else {
        panic!("a node")
    };
    assert!(matches!(&m["e"], LexValue::Array(a) if a.is_empty()));
    assert!(m["l"].as_cid().is_some());
    assert_genuine(&signed.frame(1).encode(), &repo.key().multibase());
}

/// : a delete's absence lookup verifies; without a node on its
/// path, `mst_incomplete`.
#[test]
fn a_delete_verifies_and_without_its_path_node_is_mst_incomplete() {
    let repo = Repo::for_did(DID);
    let (signed, paths) = busy(&repo);
    let deleted = &paths[42];
    let nodes = signed.path_nodes(deleted);
    assert!(!nodes.is_empty());
    let key = repo.key();
    assert_eq!(
        classes(&signed.frame(1).encode(), &key, true)[2],
        Class::Verified
    );
    for n in &nodes {
        let f = signed.frame(1).without_block(n).encode();
        assert_eq!(classes(&f, &key, true)[2], Class::MstIncomplete);
        let f = signed.frame(1).corrupt_block(n).encode();
        assert_eq!(classes(&f, &key, true)[2], Class::MstIncomplete);
    }
}

#[test]
fn field_block_and_cid_forgeries_get_their_classes() {
    for repo in repos() {
        let key = repo.key();
        let (signed, _) = busy(&repo);
        let g = || signed.frame(1);
        let refused = |f: CommitFrame| check_frame(&f.encode(), Some(&key.multibase()), true);

        // One field.
        assert_eq!(
            refused(g().with_repo("did:plc:someoneelse")),
            Verdict::Refused(Class::FrameMismatch)
        );
        assert_eq!(
            refused(g().with_rev(REV3)),
            Verdict::Refused(Class::FrameMismatch)
        );
        // A forged commit CID, or none.
        assert_eq!(
            refused(g().with_commit_field(Some(record(COLL, 5).0))),
            Verdict::Refused(Class::CommitMissing)
        );
        assert_eq!(
            refused(g().with_commit_field(None)),
            Verdict::Refused(Class::CommitMissing)
        );
        // The commit block omitted, or corrupt.
        assert_eq!(
            refused(g().without_block(&signed.cid)),
            Verdict::Refused(Class::CommitMissing)
        );
        assert_eq!(
            refused(g().corrupt_block(&signed.cid)),
            Verdict::Refused(Class::CommitMissing)
        );
        // A corrupt copy first: the good one is used.
        assert_eq!(
            classes(&g().corrupt_copy_first(&signed.cid).encode(), &key, true),
            vec![Class::Verified; 3]
        );
        // A forged record CID in the op.
        assert_eq!(
            classes(
                &g().with_op_cid(1, Some(record(COLL, 9999).0)).encode(),
                &key,
                true
            )[1],
            Class::MstMismatch
        );
        // The record blocks stripped: still verified (without content).
        let mut stripped = signed.clone();
        stripped.records.clear();
        assert_eq!(
            classes(&stripped.frame(1).encode(), &key, true),
            vec![Class::Verified; 3]
        );
        // A create's path node omitted.
        let create = &signed.ops[0].path;
        let first = signed.path_nodes(create)[0].clone();
        assert_eq!(
            classes(&g().without_block(&first).encode(), &key, true)[0],
            Class::MstIncomplete
        );
    }
}

#[test]
fn signature_forgeries_get_their_classes() {
    for repo in repos() {
        let key = repo.key();
        let (signed, _) = busy(&repo);
        let mb = key.multibase();
        let at = |s: SignedCommit, fetched: bool| classes(&s.frame(1).encode(), &key, fetched);

        // A flipped byte: pending at the consumer, bad_signature fetched.
        assert_eq!(
            at(signed.clone().flipped_sig(), false),
            vec![Class::Pending; 3]
        );
        assert_eq!(
            at(signed.clone().flipped_sig(), true),
            vec![Class::BadSignature; 3]
        );
        // High-S.
        let high = signed.clone().high_s();
        assert_ne!(high.sig, signed.sig);
        assert_eq!(at(high, true), vec![Class::BadSignature; 3]);
        // A wrong length: keyless bad_signature.
        for len in [63, 65, 0] {
            assert_eq!(
                check_frame(
                    &signed.clone().sig_len(len).frame(1).encode(),
                    Some(&mb),
                    false
                ),
                Verdict::Refused(Class::BadSignature),
                "{len}"
            );
        }
        // Another key.
        let other = AuthorKey::for_did(key.curve(), "did:plc:notthisauthor");
        let by_other = signed.clone().signed_by(&other);
        assert_eq!(at(by_other.clone(), true), vec![Class::BadSignature; 3]);
        assert!(is_genuine(&by_other.frame(1).encode(), &other.multibase()));
        // An unknown field signed over: verified.
        let extra = signed.clone().resigned(&key, |m| {
            m.insert("zzExtra".to_owned(), LexValue::String("x".into()));
        });
        assert_genuine(&extra.frame(1).encode(), &mb);
        // Another version, signed: commit_invalid.
        let v2 = signed.clone().resigned(&key, |m| {
            m.insert("version".to_owned(), LexValue::Integer(2));
        });
        assert_eq!(
            check_frame(&v2.frame(1).encode(), Some(&mb), true),
            Verdict::Refused(Class::CommitInvalid)
        );
        // No key in the document.
        assert_eq!(
            check_frame(&signed.frame(1).encode(), None, true),
            Verdict::Ops {
                key: KeyCheck::NoKey,
                classes: vec![Class::NoKey; 3]
            }
        );
    }
}

/// items 14c, 15d: far-future, non-TID and top-bit revs.
#[test]
fn rev_forgeries_get_their_classes() {
    for repo in repos() {
        let mb = repo.key().multibase();
        let op = [(Action::Create, path("r"), Some(record(COLL, 1).0))];
        let far = far_future_rev();
        assert!(verify::is_valid_tid(&far));
        assert_genuine(&repo.commit(&far, &op, &[]).frame(1).encode(), &mb);
        for bad in [NON_TID_REV.to_owned(), top_bit_rev()] {
            assert!(!verify::is_valid_tid(&bad));
            let f = repo.commit(&bad, &op, &[]).frame(1).encode();
            assert_eq!(
                check_frame(&f, Some(&mb), true),
                Verdict::Refused(Class::CommitInvalid),
                "{bad}"
            );
            let s = repo.sync(&bad).sync_frame(2).encode();
            assert_eq!(
                check_frame(&s, Some(&mb), true),
                Verdict::Refused(Class::CommitInvalid)
            );
        }
        assert!(top_bit_rev() > tid_at(chrono::Utc::now() + chrono::TimeDelta::days(3650)));
    }
}

/// items 12 and 12c: each hostile shape signed by the author is
/// `mst_invalid`; under a bad signature, `pending` then `bad_signature`.
#[test]
fn hostile_nodes_signed_by_the_author_are_mst_invalid() {
    let repo = Repo::for_did(DID);
    let key = repo.key();
    let (v, _) = record(COLL, 1);
    for shape in HostileNode::ALL {
        let (tree, target) = hostile(shape, COLL, &v);
        let signed = repo
            .commit(
                REV1,
                &[(Action::Update, target.clone(), Some(v.clone()))],
                &[],
            )
            .over_tree(tree);
        let bytes = signed.frame(1).encode();
        assert_eq!(
            classes(&bytes, &key, false),
            vec![Class::MstInvalid],
            "{shape:?}"
        );
        assert_eq!(
            classes(&bytes, &key, true),
            vec![Class::MstInvalid],
            "{shape:?}"
        );
        let forged = signed.flipped_sig().frame(1).encode();
        assert_eq!(
            classes(&forged, &key, false),
            vec![Class::Pending],
            "{shape:?}"
        );
        assert_eq!(
            classes(&forged, &key, true),
            vec![Class::BadSignature],
            "{shape:?}"
        );
    }
}

#[test]
fn a_rotated_key_signs_later_commits() {
    let repo = Repo::for_did(DID);
    let k1 = repo.key();
    let op = |n: i64| [(Action::Create, path("r"), Some(record(COLL, n).0))];
    let before = repo.commit(REV1, &op(1), &[]).frame(1).encode();
    let k2 = AuthorKey::p256(77);
    repo.rotate(k2.clone());
    let after = repo.commit(REV2, &op(2), &[]).frame(2).encode();
    assert!(is_genuine(&before, &k1.multibase()) && !is_genuine(&before, &k2.multibase()));
    assert!(is_genuine(&after, &k2.multibase()) && !is_genuine(&after, &k1.multibase()));
    let doc: crate::clients::did::DidDocument = serde_json::from_value(repo.document()).unwrap();
    assert_eq!(
        doc.verification_key("atproto"),
        Some(k2.multibase().as_str())
    );
    assert_eq!(doc.pds_endpoint().unwrap().as_str(), "https://pds.example/");
}
