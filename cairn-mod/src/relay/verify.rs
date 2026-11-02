//! Relay commit verification: the pure, panic-free core (
//! "Commit verification"; relay-verification.md–,–,,
//!,).
//!
//! Three checks, each on a frame's own CAR through the hash-checked
//! [`CarIndex`]:
//!
//! - [`check_commit`]: the keyless commit-level steps: the CAR's first root
//!   is the frame's `commit` CID (for a `#sync`, the root is the commit
//!   CID), a block under it hashes to it, it decodes strictly as a v3
//!   commit with a valid TID `rev` and a well-formed `data` CID, its `did`
//!   and `rev` are the frame's, and its signature is 64 bytes with `r` and
//!   `s` in range for some supported curve;
//! - [`verify_with_key`]: the signature against a DID document's `#atproto`
//!   Multikey (k256 or p256), low-S, over the DAG-CBOR of the commit map with
//!   only `sig` removed (unknown fields kept as signed);
//! - [`Lookup::find`]: cairn's own MST lookup of a repo path from the
//!   commit's `data`, with the structure, key, layer and range checks of
//!   on every visited node, at most [`MAX_LOOKUP_NODES`] nodes.
//!
//! [`classify`] combines the three into the op's [`Class`].
//!
//! **No panics.** cairn builds with `panic = "abort"`, so a panic on hostile
//! input would end the process and replay the same frame after the
//! restart. This module denies indexing, unchecked arithmetic, `unwrap`,
//! `expect` and `panic`, and every length and offset is checked; the
//! [`fuzz_one`] entry point drives the frame decoder and these checks on
//! arbitrary bytes.
//!
//! No library MST or commit helper runs on untrusted input here; only the
//! strict DAG-CBOR decoder, `Cid`, and the signature primitive do.

#![deny(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable
)]

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use proto_blue::crypto::{parse_multikey, verify_signature};
use proto_blue::lex_cbor;
use proto_blue::lex_data::{Cid, LexValue};
use sha2::{Digest, Sha256};

use super::car_index::CarIndex;
use super::frame::Action;

/// The most MST nodes one lookup visits; more is `mst_invalid`.
pub const MAX_LOOKUP_NODES: usize = 32;

/// A commit signature's length: 64-byte compact ECDSA.
pub const SIG_LEN: usize = 64;

/// The commit schema version cairn accepts.
pub const COMMIT_VERSION: i64 = 3;

/// The CID codec every checked block has: dag-cbor.
const DAG_CBOR: u64 = 0x71;
/// The multihash every checked block has: sha2-256.
const SHA2_256: u64 = 0x12;

/// secp256k1's group order `n`, big-endian: the larger of the two supported
/// curves' orders, so a scalar at or above it is out of range for both
/// (r9 N6).
const K256_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

/// The base32-sortable alphabet of TIDs.
const TID_ALPHABET: &[u8; 32] = b"234567abcdefghijklmnopqrstuvwxyz";

/// A verification class, as recorded on
/// a hosting row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Class {
    /// All five steps hold.
    Verified,
    /// Waiting for a fetched document; a state, never final for a record op.
    Pending,
    /// No document could be fetched after the retries or the deadline.
    IdentityUnavailable,
    /// The fetched document has no `#atproto` key.
    NoKey,
    /// The key is not Multikey k256 or p256.
    UnsupportedKey,
    /// The signature fails against the fetched document, or can never
    /// verify (keyless).
    BadSignature,
    /// The CAR's first root is not the frame's `commit`, no block under it
    /// hashes to it, or a bad CID form there.
    CommitMissing,
    /// Not a strict v3 commit (a non-TID rev, a bad CID form in `data`).
    CommitInvalid,
    /// The commit's `did` or `rev` differs from the frame's.
    FrameMismatch,
    /// The signed tree holds another CID at the key, holds it for a delete,
    /// or lacks it for a create or update.
    MstMismatch,
    /// A node the lookup needs is absent.
    MstIncomplete,
    /// A visited node fails a structure, key, layer, range or CID-form check,
    /// and the signature verified.
    MstInvalid,
    /// A park bound is full.
    DeferredCap,
    /// `#sync` and no-tracked-op commits: no current document, or the
    /// signature fails against it.
    Unchecked,
    /// A row written before verification existed (the migration's class).
    NotChecked,
}

/// A final class's tier: the order rows are raised by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tier {
    /// Refused classes (`deferred_cap` included): nothing stored.
    Refused,
    /// Stored unverified: `identity_unavailable`, `no_key`,
    /// `unsupported_key`, `not_checked`.
    Unverified,
    /// `verified`.
    Verified,
}

impl Class {
    /// Every class.
    pub const ALL: [Self; 15] = [
        Self::Verified,
        Self::Pending,
        Self::IdentityUnavailable,
        Self::NoKey,
        Self::UnsupportedKey,
        Self::BadSignature,
        Self::CommitMissing,
        Self::CommitInvalid,
        Self::FrameMismatch,
        Self::MstMismatch,
        Self::MstIncomplete,
        Self::MstInvalid,
        Self::DeferredCap,
        Self::Unchecked,
        Self::NotChecked,
    ];

    /// The `hosting_event.verification` value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Pending => "pending",
            Self::IdentityUnavailable => "identity_unavailable",
            Self::NoKey => "no_key",
            Self::UnsupportedKey => "unsupported_key",
            Self::BadSignature => "bad_signature",
            Self::CommitMissing => "commit_missing",
            Self::CommitInvalid => "commit_invalid",
            Self::FrameMismatch => "frame_mismatch",
            Self::MstMismatch => "mst_mismatch",
            Self::MstIncomplete => "mst_incomplete",
            Self::MstInvalid => "mst_invalid",
            Self::DeferredCap => "deferred_cap",
            Self::Unchecked => "unchecked",
            Self::NotChecked => "not_checked",
        }
    }

    /// The class named `s`.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.as_str() == s)
    }

    /// The tier of a final class; `None` for `pending` (a state) and
    /// `unchecked` (no row to raise).
    pub const fn tier(self) -> Option<Tier> {
        match self {
            Self::Verified => Some(Tier::Verified),
            Self::IdentityUnavailable | Self::NoKey | Self::UnsupportedKey | Self::NotChecked => {
                Some(Tier::Unverified)
            }
            Self::BadSignature
            | Self::CommitMissing
            | Self::CommitInvalid
            | Self::FrameMismatch
            | Self::MstMismatch
            | Self::MstIncomplete
            | Self::MstInvalid
            | Self::DeferredCap => Some(Tier::Refused),
            Self::Pending | Self::Unchecked => None,
        }
    }

    /// Whether the op's block is refused (nothing stored).
    pub const fn refused(self) -> bool {
        matches!(self.tier(), Some(Tier::Refused))
    }

    /// Whether a record op of this class writes a DID gap on its relay's
    /// chain (the table's last column; `mst_invalid` is the author's and
    /// gaps nothing). `unchecked` depends on the frame and answers
    /// false here.
    pub const fn gaps(self) -> bool {
        self.refused() && !matches!(self, Self::MstInvalid)
    }

    /// Whether the class is decided without any key ( "Keyless checks
    /// run first"): settled at once, never parked.
    pub const fn keyless(self) -> bool {
        matches!(
            self,
            Self::CommitMissing
                | Self::CommitInvalid
                | Self::FrameMismatch
                | Self::MstMismatch
                | Self::MstIncomplete
                | Self::BadSignature
        )
    }
}

impl std::fmt::Display for Class {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

// ---------------------------------------------------------------------------
// Revs
// ---------------------------------------------------------------------------

fn tid_digit(c: u8) -> Option<u64> {
    TID_ALPHABET
        .iter()
        .position(|a| *a == c)
        .and_then(|i| u64::try_from(i).ok())
}

/// The 64-bit value of a valid TID: exactly 13 characters of the
/// base32-sortable alphabet, the first one of `234567ab` (top bit 0).
fn tid_value(rev: &str) -> Option<u64> {
    let bytes = rev.as_bytes();
    if bytes.len() != 13 {
        return None;
    }
    let mut v: u64 = 0;
    for (i, c) in bytes.iter().enumerate() {
        let d = tid_digit(*c)?;
        if i == 0 && d > 7 {
            return None;
        }
        v = v.checked_mul(32)?.checked_add(d)?;
    }
    Some(v)
}

/// Whether `rev` is a valid signed rev: 13 characters of the
/// base32-sortable alphabet with a first character in `234567ab`. The
/// spec's own pattern also admits `c`–`j` first, which set the top bit;
/// cairn refuses them.
pub fn is_valid_tid(rev: &str) -> bool {
    tid_value(rev).is_some()
}

/// A valid rev's timestamp in microseconds since the epoch: the value
/// shifted right by 10, with no mask, so string order and time order agree.
pub fn tid_micros(rev: &str) -> Option<u64> {
    tid_value(rev)?.checked_shr(10)
}

/// A valid rev's time (the author's clock).
pub fn tid_time(rev: &str) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp_micros(i64::try_from(tid_micros(rev)?).ok()?)
}

// ---------------------------------------------------------------------------
// CIDs and signatures
// ---------------------------------------------------------------------------

/// Whether a CID has the form every checked block has: CIDv1, dag-cbor,
/// sha2-256 (32 bytes, which `Cid` guarantees).
pub fn is_block_cid(cid: &Cid) -> bool {
    cid.version == 1 && cid.codec == DAG_CBOR && cid.hash_code == SHA2_256
}

/// `scalar` is zero or not below k256's group order: out of range for every
/// supported curve.
fn scalar_out_of_range(scalar: &[u8]) -> bool {
    scalar.iter().all(|b| *b == 0) || scalar >= K256_ORDER.as_slice()
}

/// Whether `sig` can never verify under any supported key:
/// not 64 bytes, or `r` or `s` zero or at or above k256's group order.
pub fn sig_never_verifies(sig: &[u8]) -> bool {
    if sig.len() != SIG_LEN {
        return true;
    }
    let (r, s) = sig.split_at(SIG_LEN.checked_div(2).unwrap_or(0));
    scalar_out_of_range(r) || scalar_out_of_range(s)
}

// ---------------------------------------------------------------------------
// The commit
// ---------------------------------------------------------------------------

/// A commit that passed the keyless commit-level steps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedCommit {
    /// The commit's CID (the CAR's first root).
    pub cid: Cid,
    /// The block as sent.
    pub block: Vec<u8>,
    /// The repo's DID.
    pub did: String,
    /// The signed rev (a valid TID).
    pub rev: String,
    /// The MST root.
    pub data: Cid,
    /// The signature (64 bytes, in range for some curve).
    pub sig: Vec<u8>,
    /// The signing bytes: the DAG-CBOR of the commit map without `sig`.
    pub signing_bytes: Vec<u8>,
}

/// Which frame the commit came from.
#[derive(Debug, Clone, Copy)]
pub enum FrameKind<'f> {
    /// A `#commit`: its `commit` CID, `repo` and `rev`.
    Commit {
        /// The frame's `commit` field (`None` when absent or not a CID).
        commit: Option<&'f Cid>,
        /// The frame's `repo`.
        repo: &'f str,
        /// The frame's `rev`.
        rev: &'f str,
    },
    /// A `#sync`: the CAR's first root is the commit CID.
    Sync {
        /// The frame's `did`.
        did: &'f str,
        /// The frame's `rev`.
        rev: &'f str,
    },
    /// A backfill read (`sync.getRecord`): the CAR's first root is the
    /// commit, its `did` must be `did`, and any valid signed rev is taken
    ///.
    Proof {
        /// The URI's DID.
        did: &'f str,
    },
}

fn commit_field<'m>(m: &'m BTreeMap<String, LexValue>, k: &str) -> Option<&'m LexValue> {
    m.get(k)
}

/// The keyless commit-level steps ( steps 1–2, the signature's length
/// and range): the [`CheckedCommit`], or the class that settles the frame
/// at once (`commit_missing`, `commit_invalid`, `frame_mismatch`,
/// `bad_signature`).
pub fn check_commit(
    index: &mut CarIndex<'_>,
    frame: FrameKind<'_>,
) -> Result<CheckedCommit, Class> {
    // Step 1: the root, its form, and a block that hashes to it.
    let root = index.first_root().cloned().ok_or(Class::CommitMissing)?;
    if let FrameKind::Commit { commit, .. } = frame
        && commit != Some(&root)
    {
        return Err(Class::CommitMissing);
    }
    if !is_block_cid(&root) {
        return Err(Class::CommitMissing);
    }
    let block = index.block(&root).ok_or(Class::CommitMissing)?;

    // Step 2: a strict v3 commit.
    let value = lex_cbor::decode(block).map_err(|_| Class::CommitInvalid)?;
    let LexValue::Map(mut map) = value else {
        return Err(Class::CommitInvalid);
    };
    let did = match commit_field(&map, "did") {
        Some(LexValue::String(s)) => s.clone(),
        _ => return Err(Class::CommitInvalid),
    };
    match commit_field(&map, "version") {
        Some(LexValue::Integer(COMMIT_VERSION)) => {}
        _ => return Err(Class::CommitInvalid),
    }
    let data = match commit_field(&map, "data") {
        Some(LexValue::Cid(c)) if is_block_cid(c) => c.clone(),
        _ => return Err(Class::CommitInvalid),
    };
    let rev = match commit_field(&map, "rev") {
        Some(LexValue::String(s)) if is_valid_tid(s) => s.clone(),
        _ => return Err(Class::CommitInvalid),
    };
    match commit_field(&map, "prev") {
        Some(LexValue::Null | LexValue::Cid(_)) => {}
        _ => return Err(Class::CommitInvalid),
    }
    let sig = match map.remove("sig") {
        Some(LexValue::Bytes(b)) => b,
        _ => return Err(Class::CommitInvalid),
    };

    // The frame's fields against the signed ones.
    let matches = match frame {
        FrameKind::Commit { repo, rev: r, .. } => did == repo && rev == r,
        FrameKind::Sync { did: d, rev: r } => did == d && rev == r,
        FrameKind::Proof { did: d } => did == d,
    };
    if !matches {
        return Err(Class::FrameMismatch);
    }

    if sig_never_verifies(&sig) {
        return Err(Class::BadSignature);
    }
    // The map as decoded, `sig` removed, unknown fields kept: canonical
    // input re-encodes to the bytes the author signed.
    let signing_bytes = lex_cbor::encode(&LexValue::Map(map)).map_err(|_| Class::CommitInvalid)?;
    Ok(CheckedCommit {
        cid: root,
        block: block.to_vec(),
        did,
        rev,
        data,
        sig,
        signing_bytes,
    })
}

/// A key's answer for a commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyCheck {
    /// The signature verifies under the key.
    Verified {
        /// The multibase key it verified under.
        key: String,
    },
    /// It does not (or the verifier returned an error).
    Failed,
    /// The document has no `#atproto` key.
    NoKey,
    /// The key is not Multikey k256 or p256.
    UnsupportedKey,
}

/// Check `commit`'s signature against `multibase`, the `#atproto`
/// `publicKeyMultibase` of a DID document (`None`: the document has none).
/// Strict: low-S, 64-byte compact; any verifier error is
/// [`KeyCheck::Failed`].
pub fn verify_with_key(commit: &CheckedCommit, multibase: Option<&str>) -> KeyCheck {
    let Some(multibase) = multibase else {
        return KeyCheck::NoKey;
    };
    if parse_multikey(multibase).is_err() {
        return KeyCheck::UnsupportedKey;
    }
    let did_key = format!("did:key:{multibase}");
    match verify_signature(&did_key, &commit.signing_bytes, &commit.sig, false) {
        Ok(true) => KeyCheck::Verified {
            key: multibase.to_owned(),
        },
        Ok(false) | Err(_) => KeyCheck::Failed,
    }
}

// ---------------------------------------------------------------------------
// The MST lookup
// ---------------------------------------------------------------------------

/// One decoded node entry.
#[derive(Debug)]
struct Entry {
    key: Vec<u8>,
    layer: u32,
    value: Cid,
    tree: Option<Cid>,
}

/// A decoded node that passed the path-independent checks (structure,
/// CID forms, key rebuild, key validity and order).
#[derive(Debug)]
struct Node {
    left: Option<Cid>,
    entries: Vec<Entry>,
}

/// Why a lookup could not answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookupFail {
    /// A node the lookup needs is not in the CAR (or none of its sections
    /// hashes to it): `mst_incomplete`.
    Incomplete,
    /// A visited node fails a check: `mst_invalid` once the signature
    /// verified.
    Invalid,
}

/// What the signed tree holds at a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    /// The key's value.
    Present(Cid),
    /// The key is absent.
    Absent,
}

/// A lookup's result and the nodes it visited (for the proof row and the
/// bundle).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LookupResult {
    /// The answer, or why there is none.
    pub outcome: Result<Found, LookupFail>,
    /// Every node block visited and found, in descent order.
    pub visited: Vec<Cid>,
}

impl LookupResult {
    /// The `relay_pending_verification.lookup` value (`found:<cid>`,
    /// `absent` or `mst_invalid`); `None` for `mst_incomplete`, which is
    /// settled keylessly and never parked.
    pub fn as_column(&self) -> Option<String> {
        match &self.outcome {
            Ok(Found::Present(c)) => Some(format!("found:{}", c.to_string_base32())),
            Ok(Found::Absent) => Some("absent".to_owned()),
            Err(LookupFail::Invalid) => Some("mst_invalid".to_owned()),
            Err(LookupFail::Incomplete) => None,
        }
    }
}

/// The layer of an MST key: leading zero bits of SHA-256(key), halved
/// (fanout 4).
pub fn key_layer(key: &[u8]) -> u32 {
    let hash = Sha256::digest(key);
    let mut zeros: u32 = 0;
    for b in hash {
        if b == 0 {
            zeros = zeros.saturating_add(8);
        } else {
            zeros = zeros.saturating_add(b.leading_zeros());
            break;
        }
    }
    zeros.checked_div(2).unwrap_or(0)
}

/// Whether `key` is a valid MST key: at most 1024 bytes, `<collection>/<rkey>`
/// with both parts non-empty and only `A-Za-z0-9_~-:.` besides the one `/`.
pub fn is_valid_mst_key(key: &[u8]) -> bool {
    if key.len() > 1024 {
        return false;
    }
    let mut slashes = key.split(|b| *b == b'/');
    let (Some(collection), Some(rkey), None) = (slashes.next(), slashes.next(), slashes.next())
    else {
        return false;
    };
    let ok = |part: &[u8]| {
        !part.is_empty()
            && part
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'~' | b'-' | b':' | b'.'))
    };
    ok(collection) && ok(rkey)
}

fn optional_block_cid(v: Option<&LexValue>) -> Result<Option<Cid>, LookupFail> {
    match v {
        Some(LexValue::Null) => Ok(None),
        Some(LexValue::Cid(c)) if is_block_cid(c) => Ok(Some(c.clone())),
        _ => Err(LookupFail::Invalid),
    }
}

/// Decode a node block and run the path-independent checks ( steps
/// 2–3).
fn decode_node(block: &[u8]) -> Result<Node, LookupFail> {
    let value = lex_cbor::decode(block).map_err(|_| LookupFail::Invalid)?;
    let LexValue::Map(map) = value else {
        return Err(LookupFail::Invalid);
    };
    if map.len() != 2 {
        return Err(LookupFail::Invalid);
    }
    let left = optional_block_cid(map.get("l"))?;
    let Some(LexValue::Array(raw)) = map.get("e") else {
        return Err(LookupFail::Invalid);
    };
    let mut entries: Vec<Entry> = Vec::with_capacity(raw.len());
    let mut prev: Vec<u8> = Vec::new();
    for (i, e) in raw.iter().enumerate() {
        let LexValue::Map(m) = e else {
            return Err(LookupFail::Invalid);
        };
        if m.len() != 4 {
            return Err(LookupFail::Invalid);
        }
        let p = match m.get("p") {
            Some(LexValue::Integer(p)) => usize::try_from(*p).map_err(|_| LookupFail::Invalid)?,
            _ => return Err(LookupFail::Invalid),
        };
        let Some(LexValue::Bytes(suffix)) = m.get("k") else {
            return Err(LookupFail::Invalid);
        };
        let value = match m.get("v") {
            Some(LexValue::Cid(c)) if is_block_cid(c) => c.clone(),
            _ => return Err(LookupFail::Invalid),
        };
        let tree = optional_block_cid(m.get("t"))?;
        if (i == 0 && p != 0) || p > prev.len() {
            return Err(LookupFail::Invalid);
        }
        let mut key = prev.get(..p).ok_or(LookupFail::Invalid)?.to_vec();
        key.extend_from_slice(suffix);
        if !is_valid_mst_key(&key) || (i > 0 && key <= prev) {
            return Err(LookupFail::Invalid);
        }
        prev.clone_from(&key);
        entries.push(Entry {
            layer: key_layer(&key),
            key,
            value,
            tree,
        });
    }
    Ok(Node { left, entries })
}

/// An open key interval: `None` bounds are unbounded.
#[derive(Debug, Clone, Default)]
struct Range {
    lower: Option<Vec<u8>>,
    upper: Option<Vec<u8>>,
}

impl Range {
    fn holds(&self, key: &[u8]) -> bool {
        self.lower.as_deref().is_none_or(|l| key > l)
            && self.upper.as_deref().is_none_or(|u| key < u)
    }
}

/// cairn's MST lookup over one frame's CAR. Decoded nodes are cached per
/// frame by CID; a node reached along two paths is checked against each
/// path's expected layer and range.
#[derive(Debug, Default)]
pub struct Lookup {
    nodes: HashMap<Cid, Result<Arc<Node>, LookupFail>>,
}

impl Lookup {
    /// A lookup with an empty cache.
    pub fn new() -> Self {
        Self::default()
    }

    fn node(&mut self, index: &mut CarIndex<'_>, cid: &Cid) -> Result<Arc<Node>, LookupFail> {
        if let Some(n) = self.nodes.get(cid) {
            return n.clone();
        }
        let decoded = match index.block(cid) {
            None => Err(LookupFail::Incomplete),
            Some(block) => decode_node(block).map(Arc::new),
        };
        self.nodes.insert(cid.clone(), decoded.clone());
        decoded
    }

    /// Look `key` up in the tree rooted at `root`, through `index`.
    pub fn find(&mut self, index: &mut CarIndex<'_>, root: &Cid, key: &[u8]) -> LookupResult {
        let mut visited = Vec::new();
        let outcome = self.descend(index, root, key, &mut visited);
        LookupResult { outcome, visited }
    }

    fn descend(
        &mut self,
        index: &mut CarIndex<'_>,
        root: &Cid,
        key: &[u8],
        visited: &mut Vec<Cid>,
    ) -> Result<Found, LookupFail> {
        let mut cid = root.clone();
        let mut range = Range::default();
        // The expected layer: `None` at the root (its first key's).
        let mut expected: Option<u32> = None;
        loop {
            if visited.len() >= MAX_LOOKUP_NODES {
                return Err(LookupFail::Invalid);
            }
            let node = self.node(index, &cid)?;
            visited.push(cid.clone());

            // Layer.
            let layer = match (expected, node.entries.first()) {
                (Some(l), _) => l,
                (None, Some(first)) => first.layer,
                // An empty root: valid only with a null `l` (an empty repo).
                (None, None) => {
                    return if node.left.is_none() {
                        Ok(Found::Absent)
                    } else {
                        Err(LookupFail::Invalid)
                    };
                }
            };
            if node.entries.iter().any(|e| e.layer != layer) {
                return Err(LookupFail::Invalid);
            }
            if expected.is_some() && node.entries.is_empty() && node.left.is_none() {
                // An empty intermediate node must point further down.
                return Err(LookupFail::Invalid);
            }
            if layer == 0 && (node.left.is_some() || node.entries.iter().any(|e| e.tree.is_some()))
            {
                return Err(LookupFail::Invalid);
            }
            // Range.
            if !node.entries.iter().all(|e| range.holds(&e.key)) {
                return Err(LookupFail::Invalid);
            }

            // The descent.
            let at = node.entries.iter().position(|e| e.key.as_slice() >= key);
            let (next, next_range) = match at {
                Some(i) => {
                    let Some(e) = node.entries.get(i) else {
                        return Err(LookupFail::Invalid);
                    };
                    if e.key.as_slice() == key {
                        return Ok(Found::Present(e.value.clone()));
                    }
                    match i.checked_sub(1).and_then(|j| node.entries.get(j)) {
                        None => (
                            node.left.clone(),
                            Range {
                                lower: range.lower.clone(),
                                upper: Some(e.key.clone()),
                            },
                        ),
                        Some(before) => (
                            before.tree.clone(),
                            Range {
                                lower: Some(before.key.clone()),
                                upper: Some(e.key.clone()),
                            },
                        ),
                    }
                }
                None => match node.entries.last() {
                    // An empty intermediate node passes its interval down.
                    None => (node.left.clone(), range.clone()),
                    Some(last) => (
                        last.tree.clone(),
                        Range {
                            lower: Some(last.key.clone()),
                            upper: range.upper.clone(),
                        },
                    ),
                },
            };
            let Some(next) = next else {
                return Ok(Found::Absent);
            };
            // Layer 0 has no pointers (checked above), so this is defined.
            expected = Some(layer.checked_sub(1).ok_or(LookupFail::Invalid)?);
            range = next_range;
            cid = next;
        }
    }
}

// ---------------------------------------------------------------------------
// Classes
// ---------------------------------------------------------------------------

/// The op's class from its lookup and, when one was available, a key's
/// answer. `key` is `None` when no usable document was
/// checked (the consumer had no current one): the op is then `pending`
/// unless a keyless check already settles it. A current document's
/// [`KeyCheck::Failed`], `NoKey` or `UnsupportedKey` is also `pending` at
/// the consumer (`fetched = false`); from a fetched document (`fetched =
/// true`) they settle `bad_signature`, `no_key` and `unsupported_key`.
pub fn classify(
    action: Action,
    op_cid: Option<&Cid>,
    lookup: &Result<Found, LookupFail>,
    key: Option<&KeyCheck>,
    fetched: bool,
) -> Class {
    // Keyless lookup outcomes first.
    let lookup_ok = match lookup {
        Err(LookupFail::Incomplete) => return Class::MstIncomplete,
        Err(LookupFail::Invalid) => None,
        Ok(found) => {
            let holds = match (action, found) {
                (Action::Delete, Found::Absent) => true,
                (Action::Create | Action::Update, Found::Present(c)) => Some(c) == op_cid,
                _ => false,
            };
            if !holds {
                return Class::MstMismatch;
            }
            Some(())
        }
    };
    match (key, fetched) {
        (Some(KeyCheck::Verified { .. }), _) => {
            if lookup_ok.is_some() {
                Class::Verified
            } else {
                Class::MstInvalid
            }
        }
        (Some(KeyCheck::Failed), true) => Class::BadSignature,
        (Some(KeyCheck::NoKey), true) => Class::NoKey,
        (Some(KeyCheck::UnsupportedKey), true) => Class::UnsupportedKey,
        _ => Class::Pending,
    }
}

/// The repo path of an op: `<collection>/<rkey>` as bytes.
pub fn op_key(collection: &str, rkey: &str) -> Vec<u8> {
    let mut k = Vec::with_capacity(
        collection
            .len()
            .saturating_add(rkey.len())
            .saturating_add(1),
    );
    k.extend_from_slice(collection.as_bytes());
    k.push(b'/');
    k.extend_from_slice(rkey.as_bytes());
    k
}

// ---------------------------------------------------------------------------
// Fuzzing
// ---------------------------------------------------------------------------

/// Run the frame decoder and every check of this module on `bytes`, as the
/// consumer would for a tracked DID, against `multibase` (relay-verification
/// ). Returns the classes reached, for the harness to look at;
/// the point is that it returns at all.
#[doc(hidden)]
pub fn fuzz_one(bytes: &[u8], multibase: Option<&str>) -> Vec<Class> {
    let mut classes = Vec::new();
    match super::frame::decode(bytes) {
        Ok(super::frame::Frame::Commit(c)) => {
            let mut index = CarIndex::new(&c.blocks);
            let frame = FrameKind::Commit {
                commit: c.commit.as_ref(),
                repo: &c.repo,
                rev: &c.rev,
            };
            match check_commit(&mut index, frame) {
                Err(class) => classes.push(class),
                Ok(commit) => {
                    let key = verify_with_key(&commit, multibase);
                    let mut lookup = Lookup::new();
                    for op in &c.ops {
                        let r = lookup.find(
                            &mut index,
                            &commit.data,
                            &op_key(&op.collection, &op.rkey),
                        );
                        let _ = r.as_column();
                        classes.push(classify(
                            op.action,
                            op.cid.as_ref(),
                            &r.outcome,
                            Some(&key),
                            false,
                        ));
                    }
                }
            }
        }
        Ok(super::frame::Frame::Sync {
            did, rev, blocks, ..
        }) => {
            let mut index = CarIndex::new(&blocks);
            match check_commit(
                &mut index,
                FrameKind::Sync {
                    did: &did,
                    rev: &rev,
                },
            ) {
                Err(class) => classes.push(class),
                Ok(commit) => {
                    let _ = verify_with_key(&commit, multibase);
                    classes.push(Class::Unchecked);
                }
            }
        }
        _ => {}
    }
    classes
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]
mod tests;
