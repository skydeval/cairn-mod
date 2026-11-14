//! Signed repos for the relay stubs: test builds and the `stubs` feature
//! only, never a release build.
//!
//! A [`Repo`] is one author's repo state: a DID, an [`AuthorKey`] (k256 or
//! p256) and the records it holds. [`Repo::commit`] applies a commit's ops
//! to the records, builds the repo spec's MST over them ([`mst`]: layers by
//! SHA-256 leading zeros, fanout 4, prefix-compressed keys, `l` and `t`
//! written as null when empty, empty intermediate nodes included), signs a
//! v3 commit over its root and returns the [`SignedCommit`]: the commit
//! block, every node of the tree (a superset of the nodes new in the
//! revision, which a diff must carry), the record blocks given, the frame
//! ops with `prev` for an update or delete, and `since`/`prevData` from the
//! previous commit. [`SignedCommit::frame`] renders a genuine `#commit` (the
//! `commit` CID is the signed commit, the CAR's first root, its first
//! block), [`SignedCommit::sync_frame`] a `#sync` (a CAR of the commit block
//! only).
//!
//! **Tampering.** Every field of [`CommitFrame`] and [`SyncFrame`] is
//! public, and both carry helpers for the usual forgeries (one field, one
//! block, a forged CID). [`SignedCommit`] has the signed ones: a flipped
//! signature byte, high-S, a wrong length, a re-sign under another key or
//! over an edited commit map, a commit over another tree (with [`hostile`]
//! for MST nodes the author signed). [`far_future_rev`], [`top_bit_rev`]
//! and [`NON_TID_REV`] are the rev forgeries. [`check_frame`] runs a frame
//! through [`super::verify`] as the consumer would, and [`assert_genuine`]
//! is the check every stub frame meant to be genuine goes through.
//!
//! **Keys and documents.** [`AuthorKey::for_did`] derives a stable key from
//! a DID; [`Repo::document`] is a DID document naming it as `#atproto`.
//! Getting that document into a consumer's resolver is the test harness's
//! (`crate::testing::identity`).
//!
//! Nothing here runs on untrusted input: it builds frames, and reads back
//! only what it built.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use proto_blue::crypto::{K256Keypair, Keypair, P256Keypair};
use proto_blue::lex_cbor;
use proto_blue::lex_data::{Cid, LexValue};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::car_index::CarIndex;
use super::frame::{self, Action, Frame, car, encode_frame};
use super::verify::{self, Class, FrameKind, KeyCheck, Lookup, key_layer};

/// secp256k1's group order, big-endian.
pub const K256_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

/// P-256's group order, big-endian.
pub const P256_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// A rev that is not a TID at all (`commit_invalid` once signed).
pub const NON_TID_REV: &str = "not-a-tid";

/// The default frame `time`.
pub const FRAME_TIME: &str = "2026-11-02T00:00:00Z";

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

/// A signing curve atproto allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Curve {
    /// secp256k1.
    K256,
    /// NIST P-256.
    P256,
}

impl Curve {
    /// The curve's group order, big-endian.
    pub const fn order(self) -> [u8; 32] {
        match self {
            Self::K256 => K256_ORDER,
            Self::P256 => P256_ORDER,
        }
    }

    /// The curve named `s` (`k256`, `p256`).
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "k256" | "secp256k1" => Some(Self::K256),
            "p256" | "P-256" => Some(Self::P256),
            _ => None,
        }
    }
}

/// An author's repo signing key. Held as its secret bytes so it is `Send`
/// and comparable; the keypair is rebuilt for each signature.
#[derive(Clone, PartialEq, Eq)]
pub struct AuthorKey {
    curve: Curve,
    secret: [u8; 32],
}

impl std::fmt::Debug for AuthorKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthorKey")
            .field("curve", &self.curve)
            .field("multibase", &self.multibase())
            .finish()
    }
}

impl AuthorKey {
    /// A key derived from `seed` on `curve` (SHA-256 of a tag, the curve and
    /// the seed: a valid scalar for any seed in practice).
    ///
    /// # Panics
    ///
    /// The derived bytes are not a valid secret (never seen in practice).
    pub fn from_seed(curve: Curve, seed: &[u8]) -> Self {
        let mut h = Sha256::new();
        h.update(b"cairn stub author key\0");
        h.update(match curve {
            Curve::K256 => b"k256",
            Curve::P256 => b"p256",
        });
        h.update(seed);
        let key = Self {
            curve,
            secret: h.finalize().into(),
        };
        // Fail here rather than at the first signature.
        let _ = key.keypair();
        key
    }

    /// The stable key the stubs use for `did` on `curve`.
    pub fn for_did(curve: Curve, did: &str) -> Self {
        Self::from_seed(curve, did.as_bytes())
    }

    /// A k256 key from a one-byte seed.
    pub fn k256(seed: u8) -> Self {
        Self::from_seed(Curve::K256, &[seed])
    }

    /// A p256 key from a one-byte seed.
    pub fn p256(seed: u8) -> Self {
        Self::from_seed(Curve::P256, &[seed])
    }

    /// The curve.
    pub fn curve(&self) -> Curve {
        self.curve
    }

    fn keypair(&self) -> Box<dyn Keypair> {
        match self.curve {
            Curve::K256 => {
                Box::new(K256Keypair::from_private_key(&self.secret).expect("a valid k256 secret"))
            }
            Curve::P256 => {
                Box::new(P256Keypair::from_private_key(&self.secret).expect("a valid p256 secret"))
            }
        }
    }

    /// The public key as a `did:key`.
    pub fn did_key(&self) -> String {
        self.keypair().did().to_string()
    }

    /// The public key's Multikey multibase (a DID document's
    /// `publicKeyMultibase`).
    pub fn multibase(&self) -> String {
        let did_key = self.did_key();
        did_key
            .strip_prefix("did:key:")
            .unwrap_or(&did_key)
            .to_owned()
    }

    /// Sign `bytes`: a 64-byte compact, low-S signature over their SHA-256.
    ///
    /// # Panics
    ///
    /// The signer fails (it does not for a valid key).
    pub fn sign(&self, bytes: &[u8]) -> Vec<u8> {
        self.keypair().sign(bytes).expect("signing succeeds")
    }
}

/// `order - s`, big-endian (the high-S twin of a low-S `s`).
pub fn negate(order: &[u8; 32], s: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    let mut borrow = 0i16;
    for (i, slot) in out.iter_mut().enumerate().rev() {
        let mut d = i16::from(order[i]) - i16::from(s.get(i).copied().unwrap_or(0)) - borrow;
        borrow = 0;
        if d < 0 {
            d += 256;
            borrow = 1;
        }
        *slot = u8::try_from(d).unwrap_or(0);
    }
    out
}

// ---------------------------------------------------------------------------
// Blocks and the MST
// ---------------------------------------------------------------------------

/// A block: its CID and its bytes.
pub type Block = (Cid, Vec<u8>);

/// Encode `v` as a block.
///
/// # Panics
///
/// `v` does not encode as DAG-CBOR (a float, say).
pub fn block_of(v: &LexValue) -> Block {
    let b = lex_cbor::encode(v).expect("a block encodes");
    (Cid::for_cbor(&b), b)
}

/// A record block `{ "$type": collection, "n": n }` (a stand-in record).
pub fn record(collection: &str, n: i64) -> Block {
    block_of(&LexValue::Map(BTreeMap::from([
        ("$type".to_owned(), LexValue::String(collection.to_owned())),
        ("n".to_owned(), LexValue::Integer(n)),
    ])))
}

/// One MST entry as written: `{p, k, v, t}`.
pub fn entry_value(p: i64, k: &[u8], v: &Cid, t: Option<&Cid>) -> LexValue {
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

/// An MST node as written: `{l, e}`, `l` null when empty.
pub fn node_value(left: Option<&Cid>, entries: Vec<LexValue>) -> LexValue {
    LexValue::Map(BTreeMap::from([
        (
            "l".to_owned(),
            left.cloned().map_or(LexValue::Null, LexValue::Cid),
        ),
        ("e".to_owned(), LexValue::Array(entries)),
    ]))
}

/// A node over `(key, value, subtree)` entries, keys prefix-compressed
/// against the entry before, as a conforming PDS writes it. The entries are
/// written in the order given (sorting is the caller's).
pub fn node(left: Option<&Cid>, entries: &[(Vec<u8>, Cid, Option<Cid>)]) -> LexValue {
    let mut prev: &[u8] = &[];
    let mut out = Vec::with_capacity(entries.len());
    for (k, v, t) in entries {
        let p = prev.iter().zip(k).take_while(|(a, b)| a == b).count();
        out.push(entry_value(
            i64::try_from(p).unwrap_or(0),
            k.get(p..).unwrap_or_default(),
            v,
            t.as_ref(),
        ));
        prev = k.as_slice();
    }
    node_value(left, out)
}

/// A tree: its root and every node block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tree {
    /// The root node's CID.
    pub root: Cid,
    /// Every node block, children before their parents.
    pub nodes: Vec<Block>,
}

impl Tree {
    /// Add `v` as a node block; its CID.
    pub fn put(&mut self, v: &LexValue) -> Cid {
        let b = block_of(v);
        let c = b.0.clone();
        self.nodes.push(b);
        c
    }

    /// A tree whose nodes are built by `f` (which returns the root).
    pub fn built(f: impl FnOnce(&mut Self) -> Cid) -> Self {
        let mut t = Self {
            root: Cid::for_cbor(b""),
            nodes: Vec::new(),
        };
        t.root = f(&mut t);
        t
    }
}

/// The MST over sorted keys at `layer`; `None` for no keys.
fn subtree(keys: &[(&Vec<u8>, &Cid)], layer: u32, tree: &mut Tree) -> Option<Cid> {
    if keys.is_empty() {
        return None;
    }
    // Split at this layer's keys: the groups between them go a layer down.
    let mut groups: Vec<Vec<(&Vec<u8>, &Cid)>> = vec![Vec::new()];
    let mut here: Vec<(&Vec<u8>, &Cid)> = Vec::new();
    for &(k, v) in keys {
        if key_layer(k) >= layer {
            here.push((k, v));
            groups.push(Vec::new());
        } else if let Some(g) = groups.last_mut() {
            g.push((k, v));
        }
    }
    let child = |g: &[(&Vec<u8>, &Cid)], tree: &mut Tree| match layer.checked_sub(1) {
        Some(down) => subtree(g, down, tree),
        None => None,
    };
    let left = child(groups.first().map(Vec::as_slice).unwrap_or_default(), tree);
    let mut entries = Vec::with_capacity(here.len());
    for (i, (k, v)) in here.iter().enumerate() {
        let g = groups.get(i + 1).map(Vec::as_slice).unwrap_or_default();
        entries.push(((*k).clone(), (*v).clone(), child(g, tree)));
    }
    Some(tree.put(&node(left.as_ref(), &entries)))
}

/// The repo spec's MST over `records` (key bytes → value CID): the root's
/// layer is the highest key layer, an empty repo is one empty node, and a
/// subtree with no key at its layer is an empty intermediate node pointing
/// further down.
pub fn mst(records: &BTreeMap<Vec<u8>, Cid>) -> Tree {
    let keys: Vec<(&Vec<u8>, &Cid)> = records.iter().collect();
    Tree::built(|t| {
        let top = keys.iter().map(|(k, _)| key_layer(k)).max();
        match top.and_then(|top| subtree(&keys, top, t)) {
            Some(root) => root,
            None => t.put(&node(None, &[])),
        }
    })
}

/// The repo path of a key's bytes (`<collection>/<rkey>`).
pub fn path_key(path: &str) -> Vec<u8> {
    path.as_bytes().to_vec()
}

/// The first `n` keys of `collection` at MST layer `layer`, sorted, with
/// rkeys `3<tag><number>` (a search over numbered rkeys).
pub fn keys_at(collection: &str, layer: u32, n: usize, tag: &str) -> Vec<String> {
    let mut out: Vec<String> = (0..2_000_000u32)
        .map(|i| format!("{collection}/3{tag}{i:06}"))
        .filter(|k| key_layer(k.as_bytes()) == layer)
        .take(n)
        .collect();
    out.sort();
    out
}

// ---------------------------------------------------------------------------
// Frames
// ---------------------------------------------------------------------------

/// One op of a `#commit` frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameOp {
    /// The action.
    pub action: Action,
    /// `<collection>/<rkey>`.
    pub path: String,
    /// The record CID (none for a delete).
    pub cid: Option<Cid>,
    /// The previous record CID (an update or delete of a held record).
    pub prev: Option<Cid>,
}

/// A `#commit` frame to encode. Every field is what goes on the wire, so a
/// test can forge any of them; [`SignedCommit::frame`] fills them
/// genuinely.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitFrame {
    /// Sequence number.
    pub seq: i64,
    /// `repo`.
    pub repo: String,
    /// `rev`.
    pub rev: String,
    /// `since` (unsigned).
    pub since: Option<String>,
    /// The `commit` field; omitted when `None`.
    pub commit: Option<Cid>,
    /// `prevData` (unsigned); omitted when `None`.
    pub prev_data: Option<Cid>,
    /// `ops` (unsigned).
    pub ops: Vec<FrameOp>,
    /// The CAR header's roots.
    pub roots: Vec<Cid>,
    /// The CAR's sections, in order, each under the CID given (which may be
    /// wrong on purpose).
    pub blocks: Vec<Block>,
    /// `time`; omitted when `None`.
    pub time: Option<String>,
}

/// Bytes that are not the block under `cid`'s bytes (they hash elsewhere).
fn corrupted(bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    match out.last_mut() {
        Some(b) => *b ^= 0x01,
        None => out.push(0),
    }
    out
}

impl CommitFrame {
    /// The frame bytes.
    pub fn encode(&self) -> Vec<u8> {
        let ops = self
            .ops
            .iter()
            .map(|o| {
                let mut m = BTreeMap::from([
                    (
                        "action".to_owned(),
                        LexValue::String(o.action.as_str().to_owned()),
                    ),
                    ("path".to_owned(), LexValue::String(o.path.clone())),
                    (
                        "cid".to_owned(),
                        o.cid.clone().map_or(LexValue::Null, LexValue::Cid),
                    ),
                ]);
                if let Some(p) = &o.prev {
                    m.insert("prev".to_owned(), LexValue::Cid(p.clone()));
                }
                LexValue::Map(m)
            })
            .collect();
        let mut body = BTreeMap::from([
            ("seq".to_owned(), LexValue::Integer(self.seq)),
            ("repo".to_owned(), LexValue::String(self.repo.clone())),
            ("rev".to_owned(), LexValue::String(self.rev.clone())),
            (
                "since".to_owned(),
                self.since.clone().map_or(LexValue::Null, LexValue::String),
            ),
            ("rebase".to_owned(), LexValue::Bool(false)),
            ("tooBig".to_owned(), LexValue::Bool(false)),
            ("ops".to_owned(), LexValue::Array(ops)),
            ("blobs".to_owned(), LexValue::Array(Vec::new())),
            (
                "blocks".to_owned(),
                LexValue::Bytes(car(&self.roots, &self.blocks)),
            ),
        ]);
        if let Some(c) = &self.commit {
            body.insert("commit".to_owned(), LexValue::Cid(c.clone()));
        }
        if let Some(c) = &self.prev_data {
            body.insert("prevData".to_owned(), LexValue::Cid(c.clone()));
        }
        if let Some(t) = &self.time {
            body.insert("time".to_owned(), LexValue::String(t.clone()));
        }
        encode_frame("#commit", &LexValue::Map(body))
    }

    /// The frame as the consumer decodes it.
    ///
    /// # Panics
    ///
    /// It does not decode as a `#commit` (an op forged past the decoder's
    /// own checks, say).
    pub fn decoded(&self) -> frame::Commit {
        match frame::decode(&self.encode()) {
            Ok(Frame::Commit(c)) => c,
            other => panic!("not a #commit: {other:?}"),
        }
    }

    /// With `repo` replaced (`frame_mismatch`).
    pub fn with_repo(mut self, repo: &str) -> Self {
        repo.clone_into(&mut self.repo);
        self
    }

    /// With `rev` replaced (`frame_mismatch`; the signed rev is unchanged).
    pub fn with_rev(mut self, rev: &str) -> Self {
        rev.clone_into(&mut self.rev);
        self
    }

    /// With the `commit` field replaced (a forged commit CID, or none:
    /// `commit_missing`).
    pub fn with_commit_field(mut self, commit: Option<Cid>) -> Self {
        self.commit = commit;
        self
    }

    /// With op `i`'s CID replaced (a forged record CID: `mst_mismatch`).
    pub fn with_op_cid(mut self, i: usize, cid: Option<Cid>) -> Self {
        if let Some(o) = self.ops.get_mut(i) {
            o.cid = cid;
        }
        self
    }

    /// Without any section under `cid` (the commit block: `commit_missing`;
    /// a node on an op's path: `mst_incomplete`; a record block: verified
    /// without content).
    pub fn without_block(mut self, cid: &Cid) -> Self {
        self.blocks.retain(|(c, _)| c != cid);
        self
    }

    /// With every section under `cid` replaced by bytes that do not hash to
    /// it (as [`CommitFrame::without_block`] for the verifier).
    pub fn corrupt_block(mut self, cid: &Cid) -> Self {
        for (c, b) in &mut self.blocks {
            if c == cid {
                *b = corrupted(b);
            }
        }
        self
    }

    /// With a corrupt copy of the block under `cid` placed before the good
    /// one (the good one is still used).
    pub fn corrupt_copy_first(mut self, cid: &Cid) -> Self {
        if let Some(i) = self.blocks.iter().position(|(c, _)| c == cid)
            && let Some((c, b)) = self.blocks.get(i).cloned()
        {
            self.blocks.insert(i, (c, corrupted(&b)));
        }
        self
    }
}

/// A `#sync` frame to encode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncFrame {
    /// Sequence number.
    pub seq: i64,
    /// `did`.
    pub did: String,
    /// `rev`.
    pub rev: String,
    /// The CAR header's roots (the first is the commit).
    pub roots: Vec<Cid>,
    /// The CAR's sections.
    pub blocks: Vec<Block>,
    /// `time`; omitted when `None`.
    pub time: Option<String>,
}

impl SyncFrame {
    /// The frame bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut body = BTreeMap::from([
            ("seq".to_owned(), LexValue::Integer(self.seq)),
            ("did".to_owned(), LexValue::String(self.did.clone())),
            ("rev".to_owned(), LexValue::String(self.rev.clone())),
            (
                "blocks".to_owned(),
                LexValue::Bytes(car(&self.roots, &self.blocks)),
            ),
        ]);
        if let Some(t) = &self.time {
            body.insert("time".to_owned(), LexValue::String(t.clone()));
        }
        encode_frame("#sync", &LexValue::Map(body))
    }
}

// ---------------------------------------------------------------------------
// Commits
// ---------------------------------------------------------------------------

/// A signed v3 commit and the blocks of its revision.
#[derive(Debug, Clone)]
pub struct SignedCommit {
    /// The key it was signed with.
    pub key: AuthorKey,
    /// The repo's DID (the frame's `repo`).
    pub did: String,
    /// The rev (the frame's `rev`).
    pub rev: String,
    /// The previous commit's rev, if any.
    pub since: Option<String>,
    /// The previous commit's `data`, if any.
    pub prev_data: Option<Cid>,
    /// The commit map as signed (without `sig`).
    pub unsigned: BTreeMap<String, LexValue>,
    /// The signature.
    pub sig: Vec<u8>,
    /// The commit block's CID.
    pub cid: Cid,
    /// The commit block.
    pub block: Vec<u8>,
    /// The MST root (`data`).
    pub data: Cid,
    /// Every node of the tree.
    pub nodes: Vec<Block>,
    /// The record blocks, as given.
    pub records: Vec<Block>,
    /// The frame ops.
    pub ops: Vec<FrameOp>,
}

/// The commit map to sign.
pub fn unsigned_commit(did: &str, rev: &str, data: &Cid) -> BTreeMap<String, LexValue> {
    BTreeMap::from([
        ("did".to_owned(), LexValue::String(did.to_owned())),
        (
            "version".to_owned(),
            LexValue::Integer(verify::COMMIT_VERSION),
        ),
        ("data".to_owned(), LexValue::Cid(data.clone())),
        ("rev".to_owned(), LexValue::String(rev.to_owned())),
        ("prev".to_owned(), LexValue::Null),
    ])
}

impl SignedCommit {
    /// A genuine `#commit`: `commit` is the signed commit, the CAR's only
    /// root and first block, then every node, then the record blocks.
    pub fn frame(&self, seq: i64) -> CommitFrame {
        let mut blocks = vec![(self.cid.clone(), self.block.clone())];
        blocks.extend(self.nodes.iter().cloned());
        blocks.extend(self.records.iter().cloned());
        CommitFrame {
            seq,
            repo: self.did.clone(),
            rev: self.rev.clone(),
            since: self.since.clone(),
            commit: Some(self.cid.clone()),
            prev_data: self.prev_data.clone(),
            ops: self.ops.clone(),
            roots: vec![self.cid.clone()],
            blocks,
            time: Some(FRAME_TIME.to_owned()),
        }
    }

    /// A genuine `#sync`: a CAR of the commit block only, as first root.
    pub fn sync_frame(&self, seq: i64) -> SyncFrame {
        SyncFrame {
            seq,
            did: self.did.clone(),
            rev: self.rev.clone(),
            roots: vec![self.cid.clone()],
            blocks: vec![(self.cid.clone(), self.block.clone())],
            time: Some(FRAME_TIME.to_owned()),
        }
    }

    fn reblock(mut self) -> Self {
        let mut m = self.unsigned.clone();
        m.insert("sig".to_owned(), LexValue::Bytes(self.sig.clone()));
        let (cid, block) = block_of(&LexValue::Map(m));
        self.cid = cid;
        self.block = block;
        self
    }

    /// The same commit map under `sig` (the block and its CID follow).
    pub fn with_sig(mut self, sig: Vec<u8>) -> Self {
        self.sig = sig;
        self.reblock()
    }

    /// One signature byte flipped (in `s`, so `r` and `s` stay in range: a
    /// failure against the key, `bad_signature` once fetched).
    pub fn flipped_sig(self) -> Self {
        let mut sig = self.sig.clone();
        if let Some(b) = sig.get_mut(40) {
            *b ^= 0x01;
        }
        self.with_sig(sig)
    }

    /// The high-S twin of the signature (`(r, n - s)`): verifies only
    /// malleably, so `bad_signature` once fetched.
    pub fn high_s(self) -> Self {
        let order = self.key.curve().order();
        let mut sig = self.sig.get(..32).unwrap_or_default().to_vec();
        sig.extend(negate(&order, self.sig.get(32..).unwrap_or_default()));
        self.with_sig(sig)
    }

    /// The signature cut or padded to `len` bytes (not 64: `bad_signature`
    /// keylessly).
    pub fn sig_len(self, len: usize) -> Self {
        let mut sig = self.sig.clone();
        sig.resize(len, 0x01);
        self.with_sig(sig)
    }

    /// Re-signed by `key` after `edit` changes the commit map (an unknown
    /// field, another version or did, a rev the frame does not carry).
    pub fn resigned(
        mut self,
        key: &AuthorKey,
        edit: impl FnOnce(&mut BTreeMap<String, LexValue>),
    ) -> Self {
        edit(&mut self.unsigned);
        if let Some(LexValue::Cid(d)) = self.unsigned.get("data") {
            self.data = d.clone();
        }
        if let Some(LexValue::String(r)) = self.unsigned.get("rev") {
            self.rev.clone_from(r);
        }
        let bytes = lex_cbor::encode(&LexValue::Map(self.unsigned.clone())).expect("encodes");
        self.sig = key.sign(&bytes);
        key.clone_into(&mut self.key);
        self.reblock()
    }

    /// The same commit signed by another key (`bad_signature` against the
    /// author's document once fetched).
    pub fn signed_by(self, key: &AuthorKey) -> Self {
        self.resigned(key, |_| {})
    }

    /// A commit over `tree` instead, signed by the same key: for MST nodes
    /// the author signed ([`hostile`]).
    pub fn over_tree(mut self, tree: Tree) -> Self {
        let key = self.key.clone();
        let root = tree.root.clone();
        self.nodes = tree.nodes;
        self.resigned(&key, |m| {
            m.insert("data".to_owned(), LexValue::Cid(root));
        })
    }

    /// The nodes a lookup of `path` visits in this commit's tree, root
    /// first (for omitting one: `mst_incomplete`).
    pub fn path_nodes(&self, path: &str) -> Vec<Cid> {
        let blocks: Vec<Block> = self.nodes.clone();
        let bytes = car(&[], &blocks);
        let mut index = CarIndex::new(&bytes);
        Lookup::new()
            .find(&mut index, &self.data, path.as_bytes())
            .visited
    }
}

// ---------------------------------------------------------------------------
// Repos
// ---------------------------------------------------------------------------

/// A repo's last commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    /// Its CID.
    pub cid: Cid,
    /// Its rev.
    pub rev: String,
    /// Its MST root.
    pub data: Cid,
}

#[derive(Debug)]
struct State {
    did: String,
    key: AuthorKey,
    records: BTreeMap<Vec<u8>, Cid>,
    head: Option<Head>,
}

/// One author's repo. Clones share the state.
#[derive(Debug, Clone)]
pub struct Repo {
    state: Arc<Mutex<State>>,
}

impl Repo {
    /// An empty repo for `did` signed with `key`.
    pub fn new(did: &str, key: AuthorKey) -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                did: did.to_owned(),
                key,
                records: BTreeMap::new(),
                head: None,
            })),
        }
    }

    /// An empty repo for `did` with its stable k256 key
    /// ([`AuthorKey::for_did`]).
    pub fn for_did(did: &str) -> Self {
        Self::new(did, AuthorKey::for_did(Curve::K256, did))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The DID.
    pub fn did(&self) -> String {
        self.lock().did.clone()
    }

    /// The current signing key.
    pub fn key(&self) -> AuthorKey {
        self.lock().key.clone()
    }

    /// Rotate to `key`: later commits are signed with it.
    pub fn rotate(&self, key: AuthorKey) {
        self.lock().key = key;
    }

    /// The last commit, if any.
    pub fn head(&self) -> Option<Head> {
        self.lock().head.clone()
    }

    /// The CID held at `path`, if any.
    pub fn get(&self, path: &str) -> Option<Cid> {
        self.lock().records.get(path.as_bytes()).cloned()
    }

    /// Hold `cid` at `path` without a commit (history before the stream).
    pub fn seed(&self, path: &str, cid: Cid) {
        self.lock().records.insert(path_key(path), cid);
    }

    /// The current tree.
    pub fn tree(&self) -> Tree {
        mst(&self.lock().records)
    }

    /// A DID document naming the current key as `#atproto` and `pds` as
    /// `#atproto_pds`.
    pub fn document_with_pds(&self, pds: &str) -> Value {
        let s = self.lock();
        document(&s.did, &s.key.multibase(), pds)
    }

    /// [`Repo::document_with_pds`] with `https://pds.example`.
    pub fn document(&self) -> Value {
        self.document_with_pds("https://pds.example")
    }

    /// Commit `ops` at `rev` (any string: a forged rev is signed as given):
    /// a create or update holds its CID at its path, a delete removes the
    /// path (a delete of an absent path proves absence). `records` are the
    /// record blocks the frame carries, as given (forged, duplicated or
    /// none). `since` and `prevData` come from the previous commit.
    pub fn commit(
        &self,
        rev: &str,
        ops: &[(Action, String, Option<Cid>)],
        records: &[Block],
    ) -> SignedCommit {
        let mut s = self.lock();
        let mut frame_ops = Vec::with_capacity(ops.len());
        for (action, path, cid) in ops {
            let key = path_key(path);
            let prev = s.records.get(&key).cloned();
            match (action, cid) {
                (Action::Delete, _) => {
                    s.records.remove(&key);
                }
                (Action::Create | Action::Update, Some(c)) => {
                    s.records.insert(key, c.clone());
                }
                (Action::Create | Action::Update, None) => {}
            }
            frame_ops.push(FrameOp {
                action: *action,
                path: path.clone(),
                cid: cid.clone(),
                prev: match action {
                    Action::Create => None,
                    Action::Update | Action::Delete => prev,
                },
            });
        }
        let tree = mst(&s.records);
        let unsigned = unsigned_commit(&s.did, rev, &tree.root);
        let bytes = lex_cbor::encode(&LexValue::Map(unsigned.clone())).expect("encodes");
        let sig = s.key.sign(&bytes);
        let (since, prev_data) = match &s.head {
            Some(h) => (Some(h.rev.clone()), Some(h.data.clone())),
            None => (None, None),
        };
        let commit = SignedCommit {
            key: s.key.clone(),
            did: s.did.clone(),
            rev: rev.to_owned(),
            since,
            prev_data,
            unsigned,
            sig,
            cid: tree.root.clone(),
            block: Vec::new(),
            data: tree.root.clone(),
            nodes: tree.nodes,
            records: records.to_vec(),
            ops: frame_ops,
        }
        .reblock();
        s.head = Some(Head {
            cid: commit.cid.clone(),
            rev: rev.to_owned(),
            data: commit.data.clone(),
        });
        commit
    }

    /// A commit with no ops at `rev` (a `#sync`'s commit:
    /// [`SignedCommit::sync_frame`]).
    pub fn sync(&self, rev: &str) -> SignedCommit {
        self.commit(rev, &[], &[])
    }
}

/// A DID document for `did` naming `multibase` as `#atproto` and `pds` as
/// `#atproto_pds`.
pub fn document(did: &str, multibase: &str, pds: &str) -> Value {
    json!({
        "id": did,
        "alsoKnownAs": [],
        "verificationMethod": [{
            "id": format!("{did}#atproto"),
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": multibase,
        }],
        "service": [{"id": "#atproto_pds", "type": "AtprotoPersonalDataServer", "serviceEndpoint": pds}],
    })
}

// ---------------------------------------------------------------------------
// Revs
// ---------------------------------------------------------------------------

/// A TID for `t`.
pub fn tid_at(t: chrono::DateTime<chrono::Utc>) -> String {
    super::chain::tid_at(t)
}

/// A valid TID a year ahead (author-signed, it verifies; it never raises
/// the mark).
pub fn far_future_rev() -> String {
    tid_at(chrono::Utc::now() + chrono::TimeDelta::days(365))
}

/// `d` plus the suffix of a current TID: the top bit set, so not a TID
/// (`commit_invalid`), though it sorts above every genuine rev.
pub fn top_bit_rev() -> String {
    let now = tid_at(chrono::Utc::now());
    format!("d{}", now.get(1..).unwrap_or_default())
}

// ---------------------------------------------------------------------------
// Hostile MST nodes
// ---------------------------------------------------------------------------

/// A hostile MST shape for [`hostile`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostileNode {
    /// A key suffix that is not UTF-8.
    NonUtf8Suffix,
    /// A `p` larger than the previous key.
    PrefixTooLong,
    /// Keys out of order.
    UnsortedKeys,
    /// A key at another layer than its node's.
    WrongLayer,
    /// A key outside its parent's range.
    OutsideRange,
    /// A `t` that is not a CID or null.
    MalformedT,
    /// A node without `l`.
    MissingL,
    /// A layer-0 node with a `t`.
    LayerZeroWithT,
    /// An empty root holding only an `l`.
    EmptyRootWithL,
    /// A leaf under 33 nodes.
    Chain33,
}

impl HostileNode {
    /// Every shape.
    pub const ALL: [Self; 10] = [
        Self::NonUtf8Suffix,
        Self::PrefixTooLong,
        Self::UnsortedKeys,
        Self::WrongLayer,
        Self::OutsideRange,
        Self::MalformedT,
        Self::MissingL,
        Self::LayerZeroWithT,
        Self::EmptyRootWithL,
        Self::Chain33,
    ];
}

/// A tree of `shape` under `collection`, and a path whose lookup visits the
/// hostile node (`mst_invalid` once the signature verifies). Its values are
/// `value`.
pub fn hostile(shape: HostileNode, collection: &str, value: &Cid) -> (Tree, String) {
    fn b(s: &str) -> Vec<u8> {
        s.as_bytes().to_vec()
    }
    fn first(k: &[String]) -> String {
        k.first().cloned().unwrap_or_default()
    }
    fn at(k: &[String], i: usize) -> String {
        k.get(i).cloned().unwrap_or_default()
    }
    let v = value;
    let l0 = keys_at(collection, 0, 4, "a");
    let l1 = keys_at(collection, 1, 2, "b");
    match shape {
        HostileNode::NonUtf8Suffix => {
            let mut k = b(&first(&l0));
            k.push(0xff);
            let t = Tree::built(|t| t.put(&node_value(None, vec![entry_value(0, &k, v, None)])));
            (t, first(&l0))
        }
        HostileNode::PrefixTooLong => {
            let k = b(&first(&l0));
            let p = i64::try_from(k.len()).unwrap_or(0) + 5;
            let t = Tree::built(|t| {
                t.put(&node_value(
                    None,
                    vec![entry_value(0, &k, v, None), entry_value(p, b"x", v, None)],
                ))
            });
            (t, at(&l0, 1))
        }
        HostileNode::UnsortedKeys => {
            let t = Tree::built(|t| {
                t.put(&node(
                    None,
                    &[
                        (b(&at(&l0, 1)), v.clone(), None),
                        (b(&first(&l0)), v.clone(), None),
                    ],
                ))
            });
            (t, at(&l0, 2))
        }
        HostileNode::WrongLayer => {
            let mut ks = [first(&l1), first(&l0)];
            ks.sort();
            let ents: Vec<_> = ks.iter().map(|k| (b(k), v.clone(), None)).collect();
            let t = Tree::built(|t| t.put(&node(None, &ents)));
            (t, ks[1].clone())
        }
        HostileNode::OutsideRange => {
            // A layer-1 root [K1]; its `l` child (keys below K1 only) holds
            // a layer-0 key above K1 ("3z…" sorts after "3b…").
            let above = first(&keys_at(collection, 0, 1, "z"));
            let t = Tree::built(|t| {
                let child = t.put(&node(None, &[(b(&above), v.clone(), None)]));
                t.put(&node(Some(&child), &[(b(&first(&l1)), v.clone(), None)]))
            });
            (t, first(&l0))
        }
        HostileNode::MalformedT => {
            let e = LexValue::Map(BTreeMap::from([
                ("p".to_owned(), LexValue::Integer(0)),
                ("k".to_owned(), LexValue::Bytes(b(&first(&l1)))),
                ("v".to_owned(), LexValue::Cid(v.clone())),
                ("t".to_owned(), LexValue::Integer(7)),
            ]));
            let t = Tree::built(|t| t.put(&node_value(None, vec![e])));
            (t, at(&l1, 1))
        }
        HostileNode::MissingL => {
            let e = entry_value(0, &b(&first(&l0)), v, None);
            let t = Tree::built(|t| {
                t.put(&LexValue::Map(BTreeMap::from([(
                    "e".to_owned(),
                    LexValue::Array(vec![e]),
                )])))
            });
            (t, first(&l0))
        }
        HostileNode::LayerZeroWithT => {
            let t = Tree::built(|t| {
                let leaf = t.put(&node(None, &[(b(&at(&l0, 2)), v.clone(), None)]));
                t.put(&node(None, &[(b(&first(&l0)), v.clone(), Some(leaf))]))
            });
            (t, at(&l0, 1))
        }
        HostileNode::EmptyRootWithL => {
            let t = Tree::built(|t| {
                let leaf = t.put(&node(None, &[(b(&first(&l0)), v.clone(), None)]));
                t.put(&node(Some(&leaf), &[]))
            });
            (t, first(&l0))
        }
        HostileNode::Chain33 => {
            let top = first(&keys_at(collection, 2, 1, "c"));
            let t = Tree::built(|t| {
                let mut child = t.put(&node(None, &[(b(&first(&l0)), v.clone(), None)]));
                for _ in 0..32 {
                    child = t.put(&node(Some(&child), &[]));
                }
                t.put(&node(Some(&child), &[(b(&top), v.clone(), None)]))
            });
            (t, first(&l0))
        }
    }
}

// ---------------------------------------------------------------------------
// Checking a frame
// ---------------------------------------------------------------------------

/// What the verifier makes of a frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The keyless commit-level steps refused it (`commit_missing`,
    /// `commit_invalid`, `frame_mismatch`, a keyless `bad_signature`).
    Refused(Class),
    /// A `#commit` past those steps: the key's answer and each op's class.
    Ops {
        /// The signature against the key given.
        key: KeyCheck,
        /// Each op's class, in order.
        classes: Vec<Class>,
    },
    /// A `#sync` past those steps: the key's answer.
    Sync(KeyCheck),
    /// Neither a `#commit` nor a `#sync`, or undecodable.
    Other,
}

/// Run `bytes` through [`super::verify`] against `multibase` (a document's
/// `#atproto` key; `None`: it has none). `fetched` as in
/// [`verify::classify`]: true for a fetched document (failures settle),
/// false for a current one at the consumer (failures are `pending`).
pub fn check_frame(bytes: &[u8], multibase: Option<&str>, fetched: bool) -> Verdict {
    match frame::decode(bytes) {
        Ok(Frame::Commit(c)) => {
            let mut index = CarIndex::new(&c.blocks);
            let kind = FrameKind::Commit {
                commit: c.commit.as_ref(),
                repo: &c.repo,
                rev: &c.rev,
            };
            let commit = match verify::check_commit(&mut index, kind) {
                Ok(commit) => commit,
                Err(class) => return Verdict::Refused(class),
            };
            let key = verify::verify_with_key(&commit, multibase);
            let mut lookup = Lookup::new();
            let classes = c
                .ops
                .iter()
                .map(|op| {
                    let r = lookup.find(
                        &mut index,
                        &commit.data,
                        &verify::op_key(&op.collection, &op.rkey),
                    );
                    verify::classify(op.action, op.cid.as_ref(), &r.outcome, Some(&key), fetched)
                })
                .collect();
            Verdict::Ops { key, classes }
        }
        Ok(Frame::Sync {
            did, rev, blocks, ..
        }) => {
            let mut index = CarIndex::new(&blocks);
            match verify::check_commit(
                &mut index,
                FrameKind::Sync {
                    did: &did,
                    rev: &rev,
                },
            ) {
                Ok(commit) => Verdict::Sync(verify::verify_with_key(&commit, multibase)),
                Err(class) => Verdict::Refused(class),
            }
        }
        _ => Verdict::Other,
    }
}

/// Whether `bytes` is a genuine frame under `multibase`: a `#commit` whose
/// signature verifies and whose every op is `verified`, or a `#sync` whose
/// signature verifies.
pub fn is_genuine(bytes: &[u8], multibase: &str) -> bool {
    match check_frame(bytes, Some(multibase), true) {
        Verdict::Ops { key, classes } => {
            matches!(key, KeyCheck::Verified { .. })
                && classes.iter().all(|c| *c == Class::Verified)
        }
        Verdict::Sync(key) => matches!(key, KeyCheck::Verified { .. }),
        Verdict::Refused(_) | Verdict::Other => false,
    }
}

/// Panic unless [`is_genuine`] (the check every stub frame meant to be
/// genuine passes).
///
/// # Panics
///
/// It is not.
pub fn assert_genuine(bytes: &[u8], multibase: &str) {
    assert!(
        is_genuine(bytes, multibase),
        "not a genuine frame: {:?}",
        check_frame(bytes, Some(multibase), true)
    );
}

#[cfg(test)]
mod tests;
