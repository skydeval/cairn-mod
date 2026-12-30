//! `com.atproto.sync.subscribeRepos` frames: the header, and
//! for a `#commit` its op list, decoded; nothing else.
//!
//! A frame is two DAG-CBOR values back to back: a header `{op, t}` and a
//! body. `op = 1` is a message of type `t` (`#commit`, `#account`,
//! `#identity`, `#sync`, `#info`); `op = -1` is an error frame. A commit's
//! `blocks` is a CAR file; it is kept as bytes and only searched for the
//! block an op names (the hash-checked [`super::car_index::CarIndex`];
//! the unhashed [`find_block`] stays for its own uses), which the consumer
//! CID-checks and stores as published. Record content is never decoded
//! here.
//!
//! For relay verification a `#commit` also keeps
//! its `commit` CID, `prevData`, each op's `prev` and `tooBig`, and a
//! `#sync` its `blocks`. These were not read before verification, so one that is
//! absent or malformed is `None` (or false, or empty) rather than making
//! the frame undecodable.
//!
//! A frame that cannot be decoded is [`FrameError::Undecodable`], carrying
//! the DID when the body still names one (the gap rules tell the two
//! apart).
//!
//! The encoders ([`encode_frame`], [`car`]) build frames for the relay
//! stubs; `#commit` and `#sync` frames with signed commits and real MSTs
//! come from `super::signed_repo` (test builds and the `stubs` feature).

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use proto_blue::lex_cbor;
use proto_blue::lex_data::{Cid, LexValue};

/// The largest frame accepted.
pub const MAX_FRAME_BYTES: usize = 5 * 1024 * 1024;

/// A record op's action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// `create`.
    Create,
    /// `update`.
    Update,
    /// `delete`.
    Delete,
}

impl Action {
    /// The `hosting_event.op` value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Update => "update",
            Self::Delete => "delete",
        }
    }

    /// The action named `s` (`create`, `update`, `delete`).
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "create" => Some(Self::Create),
            "update" => Some(Self::Update),
            "delete" => Some(Self::Delete),
            _ => None,
        }
    }
}

/// One op of a commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Op {
    /// The action.
    pub action: Action,
    /// The collection NSID.
    pub collection: String,
    /// The record key.
    pub rkey: String,
    /// The record CID (none for a delete).
    pub cid: Option<Cid>,
    /// The record's previous CID (`prev`, Sync 1.1, for an update or
    /// delete); `None` when absent or not a CID.
    pub prev: Option<Cid>,
}

impl Op {
    /// The record's AT-URI in `did`'s repo.
    pub fn uri(&self, did: &str) -> String {
        format!("at://{did}/{}/{}", self.collection, self.rkey)
    }
}

/// A `#commit`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commit {
    /// The relay's sequence number.
    pub seq: i64,
    /// The repo's DID.
    pub repo: String,
    /// The commit's revision (a TID).
    pub rev: String,
    /// The previous commit's revision, when given.
    pub since: Option<String>,
    /// The frame's own time.
    pub time: Option<DateTime<Utc>>,
    /// The ops.
    pub ops: Vec<Op>,
    /// The CAR of blocks, as sent (never decoded beyond its framing).
    pub blocks: Vec<u8>,
    /// The frame's `commit` CID (the signed commit); `None` when absent or
    /// not a CID.
    pub commit: Option<Cid>,
    /// `prevData`: the previous commit's `data` (Sync 1.1); `None` when
    /// absent or not a CID.
    pub prev_data: Option<Cid>,
    /// `tooBig` (deprecated); false when absent or not a boolean.
    pub too_big: bool,
}

/// A decoded frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// `#commit`.
    Commit(Commit),
    /// `#account`.
    Account {
        /// Sequence number.
        seq: i64,
        /// The DID.
        did: String,
        /// The frame's time.
        time: Option<DateTime<Utc>>,
        /// Whether the account is active.
        active: bool,
        /// Why not, when not.
        status: Option<String>,
    },
    /// `#identity`.
    Identity {
        /// Sequence number.
        seq: i64,
        /// The DID.
        did: String,
        /// The frame's time.
        time: Option<DateTime<Utc>>,
        /// The handle, when given.
        handle: Option<String>,
    },
    /// `#sync` (a repo reset).
    Sync {
        /// Sequence number.
        seq: i64,
        /// The DID.
        did: String,
        /// The repo's revision after the reset.
        rev: String,
        /// The frame's time.
        time: Option<DateTime<Utc>>,
        /// The CAR holding the commit block (first root), as sent; empty
        /// when absent or not bytes.
        blocks: Vec<u8>,
    },
    /// `#info` (`OutdatedCursor`, …).
    Info {
        /// The info name.
        name: String,
    },
    /// An error frame (`op = -1`).
    Error {
        /// The error name (`FutureCursor`, `ConsumerTooSlow`, …).
        error: String,
    },
    /// Another message type, ignored.
    Other {
        /// Its sequence number, when it has one.
        seq: Option<i64>,
    },
}

impl Frame {
    /// The frame's sequence number, if it has one.
    pub fn seq(&self) -> Option<i64> {
        match self {
            Self::Commit(c) => Some(c.seq),
            Self::Account { seq, .. } | Self::Identity { seq, .. } | Self::Sync { seq, .. } => {
                Some(*seq)
            }
            Self::Other { seq } => *seq,
            Self::Info { .. } | Self::Error { .. } => None,
        }
    }

    /// The DID the frame is about, if any.
    pub fn did(&self) -> Option<&str> {
        match self {
            Self::Commit(c) => Some(&c.repo),
            Self::Account { did, .. } | Self::Identity { did, .. } | Self::Sync { did, .. } => {
                Some(did)
            }
            _ => None,
        }
    }
}

/// A frame that could not be used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    /// Over [`MAX_FRAME_BYTES`].
    #[error("frame over the cap")]
    TooLarge,
    /// Not decodable; the DID when one could still be read.
    #[error("frame not decodable")]
    Undecodable {
        /// The DID the body names, if readable.
        did: Option<String>,
    },
}

/// The length of the first CBOR item in `b` (definite lengths only), or
/// `None` if it is malformed or truncated.
fn cbor_item_len(b: &[u8], depth: u32) -> Option<usize> {
    if depth > 64 {
        return None;
    }
    let first = *b.first()?;
    let major = first >> 5;
    let info = first & 0x1f;
    let (arg, head) = match info {
        0..=23 => (u64::from(info), 1usize),
        24 => (u64::from(*b.get(1)?), 2),
        25 => (
            u64::from(u16::from_be_bytes(b.get(1..3)?.try_into().ok()?)),
            3,
        ),
        26 => (
            u64::from(u32::from_be_bytes(b.get(1..5)?.try_into().ok()?)),
            5,
        ),
        27 => (u64::from_be_bytes(b.get(1..9)?.try_into().ok()?), 9),
        _ => return None,
    };
    let arg = usize::try_from(arg).ok()?;
    match major {
        0 | 1 | 7 => Some(head),
        2 | 3 => {
            let end = head.checked_add(arg)?;
            (end <= b.len()).then_some(end)
        }
        4 | 5 => {
            let items = if major == 5 { arg.checked_mul(2)? } else { arg };
            let mut pos = head;
            for _ in 0..items {
                pos = pos.checked_add(cbor_item_len(b.get(pos..)?, depth + 1)?)?;
            }
            Some(pos)
        }
        6 => head.checked_add(cbor_item_len(b.get(head..)?, depth + 1)?),
        _ => None,
    }
}

fn get<'a>(m: &'a BTreeMap<String, LexValue>, k: &str) -> Option<&'a LexValue> {
    m.get(k).filter(|v| !v.is_null())
}

fn string(m: &BTreeMap<String, LexValue>, k: &str) -> Option<String> {
    get(m, k).and_then(LexValue::as_str).map(str::to_owned)
}

fn time(m: &BTreeMap<String, LexValue>) -> Option<DateTime<Utc>> {
    string(m, "time")
        .and_then(|s| DateTime::parse_from_rfc3339(&s).ok())
        .map(|d| d.with_timezone(&Utc))
}

fn op_of(v: &LexValue) -> Option<Op> {
    let m = v.as_map()?;
    let action = Action::parse(get(m, "action")?.as_str()?)?;
    let path = get(m, "path")?.as_str()?;
    let (collection, rkey) = path.split_once('/')?;
    // The op path is an NSID and a record key, so every row keyed by the
    // record's URI is within its bound.
    if proto_blue::syntax::Nsid::new(collection).is_err()
        || proto_blue::syntax::RecordKey::new(rkey).is_err()
    {
        return None;
    }
    let cid = match get(m, "cid") {
        Some(v) => Some(v.as_cid().filter(|c| canonical(c))?.clone()),
        None => None,
    };
    if action != Action::Delete && cid.is_none() {
        return None;
    }
    Some(Op {
        action,
        collection: collection.to_owned(),
        rkey: rkey.to_owned(),
        cid,
        prev: cid_field(m, "prev"),
    })
}

/// An optional CID field: `None` when absent, null or not a CID (the
/// verifier treats a missing commit CID as `commit_missing`; decoding before
/// verification never needed these, so a bad one does not make the frame undecodable).
fn cid_field(m: &BTreeMap<String, LexValue>, k: &str) -> Option<Cid> {
    get(m, k)
        .and_then(LexValue::as_cid)
        .filter(|c| canonical(c))
        .cloned()
}

/// A CID as atproto repos carry them: a CIDv1 over a sha2-256 digest
/// (stored in its canonical base32 form).
fn canonical(c: &Cid) -> bool {
    c.version == 1 && c.hash_code == proto_blue::lex_data::SHA2_256
}

/// The longest `rev` a frame may carry: a TID's 13 characters. A shorter
/// rev that is not a TID still decodes, for the verifier to class as
/// `commit_invalid`; a longer one is a malformed frame, so every key
/// holding a rev stays within its bound.
const MAX_REV_BYTES: usize = 13;

/// A commit's `rev` or `since`, printable ASCII of at most
/// [`MAX_REV_BYTES`].
fn tid(m: &BTreeMap<String, LexValue>, k: &str) -> Option<String> {
    string(m, k).filter(|r| {
        !r.is_empty() && r.len() <= MAX_REV_BYTES && r.bytes().all(|b| b.is_ascii_graphic())
    })
}

/// The longest account status, handle, error or info name read from a
/// frame, in bytes (a handle is at most 253).
const MAX_NAME_BYTES: usize = 512;

/// A short text field: `None` when absent, longer than [`MAX_NAME_BYTES`]
/// or holding U+0000 (which the database cannot store).
fn short(m: &BTreeMap<String, LexValue>, k: &str) -> Option<String> {
    string(m, k).filter(|s| s.len() <= MAX_NAME_BYTES && !s.contains('\0'))
}

/// A frame's header and body as data-model values (for frames other than
/// `subscribeRepos`', such as a `subscribeLabels` stream read by a stub).
pub fn decode_parts(bytes: &[u8]) -> Option<(LexValue, LexValue)> {
    let n = cbor_item_len(bytes, 0)?;
    Some((
        lex_cbor::decode_lenient(&bytes[..n]).ok()?,
        lex_cbor::decode_lenient(&bytes[n..]).ok()?,
    ))
}

/// Decode one frame.
///
/// # Errors
///
/// [`FrameError`].
pub fn decode(bytes: &[u8]) -> Result<Frame, FrameError> {
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(FrameError::TooLarge);
    }
    let bad = |did: Option<String>| FrameError::Undecodable { did };
    let n = cbor_item_len(bytes, 0).ok_or(bad(None))?;
    let header = lex_cbor::decode_lenient(&bytes[..n]).map_err(|_| bad(None))?;
    let body = lex_cbor::decode_lenient(&bytes[n..]).map_err(|_| bad(None))?;
    let header = header.as_map().ok_or(bad(None))?;
    let body = body.as_map().ok_or(bad(None))?;
    let did_hint = string(body, "repo").or_else(|| string(body, "did"));
    let bad_here = || bad(did_hint.clone());
    let op = get(header, "op")
        .and_then(LexValue::as_integer)
        .ok_or_else(bad_here)?;
    if op == -1 {
        return Ok(Frame::Error {
            error: short(body, "error").unwrap_or_default(),
        });
    }
    if op != 1 {
        return Err(bad_here());
    }
    let t = string(header, "t").ok_or_else(bad_here)?;
    let seq = get(body, "seq").and_then(LexValue::as_integer);
    let did = || string(body, "did").ok_or_else(bad_here);
    let seq_req = || seq.ok_or_else(bad_here);
    Ok(match t.as_str() {
        "#commit" => {
            let repo = string(body, "repo").ok_or_else(bad_here)?;
            let rev = tid(body, "rev").ok_or_else(bad_here)?;
            let ops = get(body, "ops")
                .and_then(LexValue::as_array)
                .ok_or_else(bad_here)?
                .iter()
                .map(op_of)
                .collect::<Option<Vec<_>>>()
                .ok_or_else(bad_here)?;
            let blocks = get(body, "blocks")
                .and_then(LexValue::as_bytes)
                .map(<[u8]>::to_vec)
                .unwrap_or_default();
            Frame::Commit(Commit {
                seq: seq_req()?,
                repo,
                rev,
                // One that is no rev reads as absent: the chain step then
                // gaps the DID.
                since: tid(body, "since"),
                time: time(body),
                ops,
                blocks,
                commit: cid_field(body, "commit"),
                prev_data: cid_field(body, "prevData"),
                too_big: get(body, "tooBig")
                    .and_then(LexValue::as_bool)
                    .unwrap_or(false),
            })
        }
        "#account" => Frame::Account {
            seq: seq_req()?,
            did: did()?,
            time: time(body),
            active: get(body, "active")
                .and_then(LexValue::as_bool)
                .ok_or_else(bad_here)?,
            status: short(body, "status"),
        },
        "#identity" => Frame::Identity {
            seq: seq_req()?,
            did: did()?,
            time: time(body),
            handle: short(body, "handle"),
        },
        "#sync" => Frame::Sync {
            seq: seq_req()?,
            did: did()?,
            rev: tid(body, "rev").ok_or_else(bad_here)?,
            time: time(body),
            blocks: get(body, "blocks")
                .and_then(LexValue::as_bytes)
                .map(<[u8]>::to_vec)
                .unwrap_or_default(),
        },
        "#info" => Frame::Info {
            name: short(body, "name").unwrap_or_default(),
        },
        _ => Frame::Other { seq },
    })
}

fn read_varint(b: &[u8], pos: &mut usize) -> Option<u64> {
    let mut out = 0u64;
    for i in 0..10 {
        let byte = *b.get(*pos)?;
        *pos += 1;
        out |= u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Some(out);
        }
    }
    None
}

/// The block for `cid` in a CARv1, or `None` when the CAR does not carry it
/// (or is malformed). The block bytes are returned as sent.
pub fn find_block<'a>(car: &'a [u8], cid: &Cid) -> Option<&'a [u8]> {
    let mut pos = 0usize;
    let header_len = usize::try_from(read_varint(car, &mut pos)?).ok()?;
    pos = pos.checked_add(header_len)?;
    while pos < car.len() {
        let len = usize::try_from(read_varint(car, &mut pos)?).ok()?;
        let end = pos.checked_add(len)?;
        let section = car.get(pos..end)?;
        // A CIDv1: version, codec, multihash (code, length, digest).
        let mut p = 0usize;
        for _ in 0..3 {
            read_varint(section, &mut p)?;
        }
        let digest_len = usize::try_from(read_varint(section, &mut p)?).ok()?;
        let cid_end = p.checked_add(digest_len)?;
        let this = Cid::from_bytes(section.get(..cid_end)?).ok()?;
        if &this == cid {
            return section.get(cid_end..);
        }
        pos = end;
    }
    None
}

fn varint(mut n: u64, out: &mut Vec<u8>) {
    loop {
        let byte = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

/// A CARv1 with `blocks` (each under the CID given, which may be wrong on
/// purpose in a stub).
pub fn car(roots: &[Cid], blocks: &[(Cid, Vec<u8>)]) -> Vec<u8> {
    let header = LexValue::Map(BTreeMap::from([
        ("version".to_owned(), LexValue::Integer(1)),
        (
            "roots".to_owned(),
            LexValue::Array(roots.iter().cloned().map(LexValue::Cid).collect()),
        ),
    ]));
    let h = lex_cbor::encode(&header).expect("a CAR header encodes");
    let mut out = Vec::new();
    varint(h.len() as u64, &mut out);
    out.extend_from_slice(&h);
    for (cid, block) in blocks {
        let c = cid.to_bytes();
        varint((c.len() + block.len()) as u64, &mut out);
        out.extend_from_slice(&c);
        out.extend_from_slice(block);
    }
    out
}

/// A frame of message type `t` with `body`.
pub fn encode_frame(t: &str, body: &LexValue) -> Vec<u8> {
    let header = LexValue::Map(BTreeMap::from([
        ("op".to_owned(), LexValue::Integer(1)),
        ("t".to_owned(), LexValue::String(t.to_owned())),
    ]));
    let mut out = lex_cbor::encode(&header).expect("a header encodes");
    out.extend(lex_cbor::encode(body).expect("a body encodes"));
    out
}

/// An error frame.
pub fn encode_error_frame(error: &str, message: &str) -> Vec<u8> {
    let header = LexValue::Map(BTreeMap::from([("op".to_owned(), LexValue::Integer(-1))]));
    let body = LexValue::Map(BTreeMap::from([
        ("error".to_owned(), LexValue::String(error.to_owned())),
        ("message".to_owned(), LexValue::String(message.to_owned())),
    ]));
    let mut out = lex_cbor::encode(&header).expect("a header encodes");
    out.extend(lex_cbor::encode(&body).expect("a body encodes"));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(text: &str) -> (Cid, Vec<u8>) {
        let v = LexValue::Map(BTreeMap::from([
            (
                "$type".to_owned(),
                LexValue::String("app.bsky.feed.post".into()),
            ),
            ("text".to_owned(), LexValue::String(text.into())),
        ]));
        let b = lex_cbor::encode(&v).unwrap();
        (Cid::for_cbor(&b), b)
    }

    #[test]
    fn a_rev_and_a_name_are_bounded_and_storable() {
        let m = |v: &str| BTreeMap::from([("k".to_owned(), LexValue::String(v.to_owned()))]);
        assert_eq!(
            tid(&m("3kaaaaaaaaaa2"), "k").as_deref(),
            Some("3kaaaaaaaaaa2")
        );
        for bad in ["", "3kaaaaaaaaaa22", "3k\0", "3k aa"] {
            assert_eq!(tid(&m(bad), "k"), None, "{bad:?}");
        }
        assert_eq!(
            short(&m("deactivated"), "k").as_deref(),
            Some("deactivated")
        );
        assert_eq!(short(&m("a\0"), "k"), None);
        assert_eq!(short(&m(&"a".repeat(MAX_NAME_BYTES + 1)), "k"), None);
    }

    #[test]
    fn a_commit_round_trips_header_and_ops_only() {
        use crate::relay::signed_repo::{Repo, assert_genuine};

        let (cid, bytes) = block("hello");
        let repo = Repo::for_did("did:plc:azaaaaaaaaaaaaaaaaaaaaaa");
        repo.sync("3kaaaaaaaaaa1");
        let signed = repo.commit(
            "3kaaaaaaaaaa2",
            &[
                (
                    Action::Create,
                    "app.bsky.feed.post/3kp".into(),
                    Some(cid.clone()),
                ),
                (Action::Delete, "app.bsky.feed.post/3kq".into(), None),
            ],
            &[(cid.clone(), bytes.clone())],
        );
        let frame = signed.frame(42).encode();
        assert_genuine(&frame, &repo.key().multibase());
        let Frame::Commit(c) = decode(&frame).unwrap() else {
            panic!("a commit");
        };
        assert_eq!(c.seq, 42);
        assert_eq!(c.repo, "did:plc:azaaaaaaaaaaaaaaaaaaaaaa");
        assert_eq!(c.since.as_deref(), Some("3kaaaaaaaaaa1"));
        assert_eq!(c.commit.as_ref(), Some(&signed.cid));
        assert!(c.prev_data.is_some());
        assert_eq!(c.prev_data, signed.prev_data);
        assert_eq!(c.ops.len(), 2);
        assert_eq!(
            c.ops[0].uri("did:plc:azaaaaaaaaaaaaaaaaaaaaaa"),
            "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/3kp"
        );
        assert_eq!(c.ops[1].action, Action::Delete);
        assert_eq!(c.ops[1].cid, None);
        assert_eq!(find_block(&c.blocks, &cid), Some(bytes.as_slice()));
        let (other, _) = block("other");
        assert_eq!(find_block(&c.blocks, &other), None);
    }

    #[test]
    fn account_identity_sync_info_and_error_frames() {
        let m = |pairs: Vec<(&str, LexValue)>| {
            LexValue::Map(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
        };
        let s = |v: &str| LexValue::String(v.to_owned());
        let f = encode_frame(
            "#account",
            &m(vec![
                ("seq", LexValue::Integer(1)),
                ("did", s("did:plc:azaaaaaaaaaaaaaaaaaaaaaa")),
                ("active", LexValue::Bool(false)),
                ("status", s("deleted")),
                ("time", s("2026-11-02T00:00:00Z")),
            ]),
        );
        assert!(matches!(
            decode(&f).unwrap(),
            Frame::Account { active: false, status: Some(ref st), .. } if st == "deleted"
        ));
        let f = encode_frame(
            "#identity",
            &m(vec![
                ("seq", LexValue::Integer(2)),
                ("did", s("did:plc:azaaaaaaaaaaaaaaaaaaaaaa")),
                ("handle", s("a.example")),
            ]),
        );
        assert!(
            matches!(decode(&f).unwrap(), Frame::Identity { handle: Some(ref h), .. } if h == "a.example")
        );
        let f = encode_frame(
            "#sync",
            &m(vec![
                ("seq", LexValue::Integer(3)),
                ("did", s("did:plc:azaaaaaaaaaaaaaaaaaaaaaa")),
                ("rev", s("3kzz")),
                ("blocks", LexValue::Bytes(vec![])),
            ]),
        );
        assert_eq!(decode(&f).unwrap().seq(), Some(3));
        let f = encode_frame("#info", &m(vec![("name", s("OutdatedCursor"))]));
        assert_eq!(
            decode(&f).unwrap(),
            Frame::Info {
                name: "OutdatedCursor".into()
            }
        );
        assert_eq!(
            decode(&encode_error_frame("FutureCursor", "x")).unwrap(),
            Frame::Error {
                error: "FutureCursor".into()
            }
        );
        let f = encode_frame("#handle", &m(vec![("seq", LexValue::Integer(9))]));
        assert_eq!(decode(&f).unwrap(), Frame::Other { seq: Some(9) });
    }

    /// Each verification field present, absent and malformed.
    #[test]
    fn the_verification_fields_are_kept_absent_or_malformed_as_none() {
        let (c1, _) = block("commit");
        let (c2, _) = block("prevdata");
        let (c3, _) = block("prev");
        let op = |prev: Option<LexValue>| {
            let mut m = BTreeMap::from([
                ("action".to_owned(), LexValue::String("update".into())),
                (
                    "path".to_owned(),
                    LexValue::String("app.bsky.feed.post/1".into()),
                ),
                ("cid".to_owned(), LexValue::Cid(c1.clone())),
            ]);
            if let Some(p) = prev {
                m.insert("prev".to_owned(), p);
            }
            LexValue::Map(m)
        };
        let body = |extra: Vec<(&str, LexValue)>, prev: Option<LexValue>| {
            let mut m = BTreeMap::from([
                ("seq".to_owned(), LexValue::Integer(1)),
                (
                    "repo".to_owned(),
                    LexValue::String("did:plc:azaaaaaaaaaaaaaaaaaaaaaa".into()),
                ),
                ("rev".to_owned(), LexValue::String("3kaaaaaaaaaa2".into())),
                ("ops".to_owned(), LexValue::Array(vec![op(prev)])),
            ]);
            for (k, v) in extra {
                m.insert(k.to_owned(), v);
            }
            LexValue::Map(m)
        };
        let commit_of = |b: LexValue| match decode(&encode_frame("#commit", &b)).unwrap() {
            Frame::Commit(c) => c,
            other => panic!("{other:?}"),
        };

        // Present.
        let c = commit_of(body(
            vec![
                ("commit", LexValue::Cid(c1.clone())),
                ("prevData", LexValue::Cid(c2.clone())),
                ("tooBig", LexValue::Bool(true)),
            ],
            Some(LexValue::Cid(c3.clone())),
        ));
        assert_eq!(c.commit.as_ref(), Some(&c1));
        assert_eq!(c.prev_data.as_ref(), Some(&c2));
        assert!(c.too_big);
        assert_eq!(c.ops[0].prev.as_ref(), Some(&c3));

        // Absent (and null).
        let c = commit_of(body(vec![("prevData", LexValue::Null)], None));
        assert_eq!((c.commit, c.prev_data, c.too_big), (None, None, false));
        assert_eq!(c.ops[0].prev, None);

        // Malformed: the frame still decodes, the field is None / false.
        let c = commit_of(body(
            vec![
                ("commit", LexValue::String("bafynotacid".into())),
                ("prevData", LexValue::Integer(7)),
                ("tooBig", LexValue::String("yes".into())),
            ],
            Some(LexValue::Bytes(vec![1, 2, 3])),
        ));
        assert_eq!((c.commit, c.prev_data, c.too_big), (None, None, false));
        assert_eq!(c.ops[0].prev, None);
        assert_eq!(c.ops.len(), 1, "the op itself is kept");

        // #sync blocks: present, absent, malformed.
        let sync = |blocks: Option<LexValue>| {
            let mut m = BTreeMap::from([
                ("seq".to_owned(), LexValue::Integer(3)),
                (
                    "did".to_owned(),
                    LexValue::String("did:plc:azaaaaaaaaaaaaaaaaaaaaaa".into()),
                ),
                ("rev".to_owned(), LexValue::String("3kaaaaaaaaaa2".into())),
            ]);
            if let Some(b) = blocks {
                m.insert("blocks".to_owned(), b);
            }
            match decode(&encode_frame("#sync", &LexValue::Map(m))).unwrap() {
                Frame::Sync { blocks, .. } => blocks,
                other => panic!("{other:?}"),
            }
        };
        let car_bytes = car(std::slice::from_ref(&c1), &[]);
        assert_eq!(sync(Some(LexValue::Bytes(car_bytes.clone()))), car_bytes);
        assert!(sync(None).is_empty());
        assert!(sync(Some(LexValue::String("x".into()))).is_empty());
    }

    #[test]
    fn undecodable_frames_say_whether_a_did_was_readable() {
        assert_eq!(
            decode(b"\xff\x00garbage"),
            Err(FrameError::Undecodable { did: None })
        );
        // A commit body naming its repo but missing its rev.
        let body = LexValue::Map(BTreeMap::from([
            ("seq".to_owned(), LexValue::Integer(1)),
            (
                "repo".to_owned(),
                LexValue::String("did:plc:azaaaaaaaaaaaaaaaaaaaaaa".into()),
            ),
            ("ops".to_owned(), LexValue::Array(vec![])),
        ]));
        assert_eq!(
            decode(&encode_frame("#commit", &body)),
            Err(FrameError::Undecodable {
                did: Some("did:plc:azaaaaaaaaaaaaaaaaaaaaaa".into())
            })
        );
        // A rev longer than a TID, an op path that is not an NSID and a
        // record key, and an op CID that is not sha2-256 each take the
        // malformed-frame path.
        let (cid, _) = block("x");
        let mut other_hash = cid.clone();
        other_hash.hash_code = 0x13;
        let commit = |rev: &str, path: &str, c: &Cid| {
            encode_frame(
                "#commit",
                &LexValue::Map(BTreeMap::from([
                    ("seq".to_owned(), LexValue::Integer(1)),
                    (
                        "repo".to_owned(),
                        LexValue::String("did:plc:azaaaaaaaaaaaaaaaaaaaaaa".into()),
                    ),
                    ("rev".to_owned(), LexValue::String(rev.into())),
                    (
                        "ops".to_owned(),
                        LexValue::Array(vec![LexValue::Map(BTreeMap::from([
                            ("action".to_owned(), LexValue::String("create".into())),
                            ("path".to_owned(), LexValue::String(path.into())),
                            ("cid".to_owned(), LexValue::Cid(c.clone())),
                        ]))]),
                    ),
                ])),
            )
        };
        assert!(decode(&commit("3kaaaaaaaaaa2", "app.bsky.feed.post/3k", &cid)).is_ok());
        for bad in [
            commit("3kaaaaaaaaaa22", "app.bsky.feed.post/3k", &cid),
            commit("3kaaaaaaaaaa2", "not_an_nsid/3k", &cid),
            commit(
                "3kaaaaaaaaaa2",
                &format!("app.bsky.feed.post/{}", "a".repeat(513)),
                &cid,
            ),
            commit("3kaaaaaaaaaa2", "app.bsky.feed.post/a b", &cid),
            commit("3kaaaaaaaaaa2", "app.bsky.feed.post/3k", &other_hash),
        ] {
            assert!(
                matches!(decode(&bad), Err(FrameError::Undecodable { did: Some(_) })),
                "{:?}",
                decode(&bad)
            );
        }
        let big = vec![0u8; MAX_FRAME_BYTES + 1];
        assert_eq!(decode(&big), Err(FrameError::TooLarge));
        // Deeply nested input does not overflow the stack.
        let mut nested = vec![0x81u8; 10_000];
        nested.push(0x00);
        assert!(decode(&nested).is_err());
    }
}
