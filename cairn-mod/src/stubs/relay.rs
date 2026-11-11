//! The relay stub: `com.atproto.sync.subscribeRepos` from a scripted frame
//! list.
//!
//! State:
//!
//! ```json
//! {"lagMs": 0, "outdatedCursor": false, "replayWithoutCursor": true,
//!  "frames": [
//!    {"seq": 1, "commit": {"repo": "did:…", "rev": "…", "since": null,
//!       "ops": [{"action": "update", "path": "app.bsky.feed.post/3k",
//!                "value": {…}, "cid": "…"}],
//!       "stripBlocks": false}},
//!    {"seq": 2, "sync": {"did": "did:…", "rev": "…"}},
//!    {"seq": 3, "account": {"did": "did:…", "active": false, "status": "deleted"}},
//!    {"seq": 4, "identity": {"did": "did:…", "handle": "a.example"}}]}
//! ```
//!
//! A `#sync`, `#account` or `#identity` frame is sent with its own `"time"`
//! when it has one (two relay stubs can then deliver one event with one
//! time), else with the stub's clock.
//!
//! An op's block is its `value` encoded as DAG-CBOR; its CID is the
//! block's own unless `cid` is given (a forged CID: the block is then
//! placed under the CID given, which does not hash to it).
//! `stripBlocks` sends the commit without its CAR blocks. Frames after the
//! client's cursor are sent in `seq` order, each after `lagMs`, and frames
//! added later reach open connections. With `outdatedCursor`, a client
//! that sends a cursor first gets `#info OutdatedCursor`.
//!
//! **Signed mode**: each DID's
//! frames are built, in `seq` order, from a real repo
//! ([`crate::relay::signed_repo`]): every `#commit` is a v3 commit signed
//! over a real MST, the frame's `commit` CID and the CAR's first root, with
//! `since`, `prevData` and op `prev` from the repo (a `since` given in the
//! frame replaces the repo's), and every `#sync` a signed commit at its rev
//! in a CAR of that block only. A DID's key is the stable one derived from
//! the DID, on the curve `keys` names (`{"keys": {"did:…": "p256"}}`;
//! `k256` by default); `GET /_stub/authors` lists each DID's
//! `publicKeyMultibase` and a DID document naming it, for the PLC stub's
//! `docs`. In this mode `stripBlocks` drops only the record blocks (the
//! commit still verifies), a forged `cid` puts the forged CID in the tree
//! (verifies, the block does not hash), and these tamper flags apply to a
//! commit:
//!
//! - `badSig`: a signature byte flipped (`bad_signature` against the key);
//! - `sigLen: n`: the signature cut or padded to `n` bytes, e.g. 63
//!   (`bad_signature` keylessly, r9 N6);
//! - `zeroS`: a 64-byte signature whose `s` is zero (`bad_signature`
//!   keylessly, r9 N6);
//! - `rawData`: re-signed with `data` a raw-codec CID (`commit_invalid`,
//!   r9 N5);
//! - `rawNodeT`: re-signed over the tree with the root node's last entry's
//!   `t` (an empty root's `l`) a raw-codec CID, the node re-hashed
//!   (`mst_invalid` once the signature verifies, r9 N5);
//! - `omitNodes`: no MST nodes (`mst_incomplete`);
//! - `forgeCommit`: the frame's `commit` field names another CID
//!   (`commit_missing`);
//! - `noSince`: the frame sent with no `since` (a `"since": null` keeps the
//!   repo's).
//!
//! The re-signing flags apply first, then the signature ones.
//!
//! **Likes.** A frame may name a like or an
//! unlike instead of spelling out its commit:
//!
//! ```json
//! {"seq": 5, "like": {"repo": "did:…", "rkey": "3l…", "subject": {"uri": "at://…", "cid": "…"},
//!                     "createdAt": "…", "rev": "…", "forged": false}}
//! {"seq": 6, "unlike": {"repo": "did:…", "rkey": "3l…", "rev": "…"}}
//! ```
//!
//! A like is a `#commit` creating `app.bsky.feed.like/<rkey>` with the
//! record `{$type, subject, createdAt}`; an unlike is one deleting that
//! path. `rev` defaults to a TID made from the `seq`. Both are built like
//! any commit, in either mode. A **forged** like is one the liker's PDS does
//! not serve: send the frame and leave the like out of the PDS stub's
//! `records` (a genuine like is put in both). With `forged: true` the commit
//! is also signed, in signed mode, with a key the DID's document does not
//! name (a relay inventing a user's commit).
//!
//! [`push`] adds a frame after the last (the PDS stub's `#identity` after a
//! `submitPlcOperation`); open connections receive it.

use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use axum::Json;
use axum::Router;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{RawQuery, State};
use axum::http::HeaderMap;
use axum::response::Response;
use axum::routing::get;
use proto_blue::lex_cbor;
use proto_blue::lex_data::{Cid, LexValue};
use serde_json::{Value, json};

use super::{Ctl, control, param, params};
use crate::model::record::{encode_block, value_from_json};
use crate::relay::frame::{Action, car, encode_frame};
use crate::relay::signed_repo::{
    AuthorKey, CommitFrame, Curve, FrameOp, Repo, SignedCommit, Tree, block_of, document,
};

/// A starting state.
pub fn initial() -> Value {
    json!({"lagMs": 0, "outdatedCursor": false, "replayWithoutCursor": true, "signed": false,
           "keys": {}, "frames": []})
}

/// The like collection.
pub const LIKE: &str = "app.bsky.feed.like";

/// A TID rev for `seq` (2026-01-01 plus `seq` seconds): increasing with
/// the `seq`.
pub fn rev_for_seq(seq: i64) -> String {
    let t = chrono::DateTime::from_timestamp(1_767_225_600 + seq, 0).unwrap_or_default();
    crate::relay::signed_repo::tid_at(t)
}

/// A frame with its `like` or `unlike` spelled out as a `commit`; any
/// other frame as it is.
pub fn expand(f: &Value) -> Value {
    let seq = f["seq"].as_i64().unwrap_or_default();
    let (l, create) = match (f.get("like"), f.get("unlike")) {
        (Some(l), _) => (l, true),
        (None, Some(u)) => (u, false),
        (None, None) => return f.clone(),
    };
    let path = format!("{LIKE}/{}", l["rkey"].as_str().unwrap_or_default());
    let op = if create {
        json!({"action": "create", "path": path,
               "value": {"$type": LIKE, "subject": l["subject"],
                         "createdAt": l["createdAt"].as_str().unwrap_or("2026-11-11T00:00:00.000Z")}})
    } else {
        json!({"action": "delete", "path": path})
    };
    let rev = l["rev"]
        .as_str()
        .map_or_else(|| rev_for_seq(seq), str::to_owned);
    let mut commit = json!({"repo": l["repo"], "rev": rev, "ops": [op]});
    if l["forged"].as_bool().unwrap_or(false) {
        commit["forged"] = json!(true);
    }
    let mut out = json!({"seq": seq, "commit": commit});
    if let Some(t) = f.get("time") {
        out["time"] = t.clone();
    }
    out
}

/// The scripted frames, expanded ([`expand`]), with a `seq` each, in `seq`
/// order.
fn frames_of(st: &Value) -> Vec<Value> {
    let mut frames: Vec<Value> = st["frames"]
        .as_array()
        .map(|f| {
            f.iter()
                .filter(|x| x["seq"].as_i64().is_some())
                .map(expand)
                .collect()
        })
        .unwrap_or_default();
    frames.sort_by_key(|x| x["seq"].as_i64());
    frames
}

/// Add `frame` (without its `seq`) after the stub's last frame; returns the
/// `seq` given.
pub fn push(ctl: &Ctl, mut frame: Value) -> i64 {
    let mut seq = 0;
    ctl.update(|s| {
        if !s["frames"].is_array() {
            s["frames"] = json!([]);
        }
        seq = s["frames"]
            .as_array()
            .and_then(|f| f.iter().filter_map(|x| x["seq"].as_i64()).max())
            .unwrap_or(0)
            + 1;
        frame["seq"] = json!(seq);
        if let Some(f) = s["frames"].as_array_mut() {
            f.push(frame);
        }
    });
    seq
}

/// An op's `(action, path, cid)` and its record block, as scripted.
type ScriptedOp = ((Action, String, Option<Cid>), Option<(Cid, Vec<u8>)>);

fn scripted_ops(c: &Value) -> Option<Vec<ScriptedOp>> {
    let mut out = Vec::new();
    for op in c["ops"].as_array()? {
        let a = action(op["action"].as_str()?)?;
        let block = match &op["value"] {
            Value::Null => None,
            v => Some(encode_block(&value_from_json(v).ok()?).ok()?),
        };
        let cid = match op["cid"].as_str() {
            Some(s) => Some(s.parse::<Cid>().ok()?),
            None => block.as_ref().map(|b| Cid::for_cbor(b)),
        };
        let carried = match (block, &cid) {
            (Some(b), Some(c)) => Some((c.clone(), b)),
            _ => None,
        };
        out.push(((a, op["path"].as_str()?.to_owned(), cid), carried));
    }
    Some(out)
}

/// The curve `keys` names for `did` (k256 by default).
fn curve_of(st: &Value, did: &str) -> Curve {
    st["keys"][did]
        .as_str()
        .and_then(Curve::parse)
        .unwrap_or(Curve::K256)
}

/// Every DID a frame names, with its key: `{did: {curve,
/// publicKeyMultibase, document}}`.
pub fn authors(st: &Value) -> Value {
    let mut out = serde_json::Map::new();
    for f in &frames_of(st) {
        let did = f["commit"]["repo"].as_str().or(f["sync"]["did"].as_str());
        if let Some(did) = did {
            let curve = curve_of(st, did);
            let name = match curve {
                Curve::K256 => "k256",
                Curve::P256 => "p256",
            };
            let mb = AuthorKey::for_did(curve, did).multibase();
            out.insert(
                did.to_owned(),
                json!({"curve": name, "publicKeyMultibase": mb,
                       "document": document(did, &mb, "https://pds.example")}),
            );
        }
    }
    Value::Object(out)
}

/// Every scripted frame, built in signed mode: `(seq, bytes)` in `seq`
/// order (`None` for a frame that does not build).
pub fn build_signed(st: &Value) -> Vec<(i64, Option<Vec<u8>>)> {
    let frames = frames_of(st);
    let mut repos: HashMap<String, Repo> = HashMap::new();
    let mut repo = |did: &str| {
        repos
            .entry(did.to_owned())
            .or_insert_with(|| Repo::new(did, AuthorKey::for_did(curve_of(st, did), did)))
            .clone()
    };
    frames
        .iter()
        .map(|f| {
            let seq = f["seq"].as_i64().unwrap_or_default();
            let bytes = if let Some(c) = f.get("commit") {
                signed_commit(c, seq, &mut repo)
            } else if let Some(s) = f.get("sync") {
                s["did"].as_str().zip(s["rev"].as_str()).map(|(did, rev)| {
                    let mut sync = repo(did).sync(rev).sync_frame(seq);
                    sync.time = Some(chrono::Utc::now().to_rfc3339());
                    sync.encode()
                })
            } else {
                build(f)
            };
            (seq, bytes)
        })
        .collect()
}

fn signed_commit(c: &Value, seq: i64, repo: &mut impl FnMut(&str) -> Repo) -> Option<Vec<u8>> {
    let did = c["repo"].as_str()?;
    let rev = c["rev"].as_str()?;
    let scripted = scripted_ops(c)?;
    let ops: Vec<_> = scripted.iter().map(|(o, _)| o.clone()).collect();
    let mut records: Vec<_> = scripted.into_iter().filter_map(|(_, b)| b).collect();
    if c["stripBlocks"].as_bool().unwrap_or(false) {
        records.clear();
    }
    let flag = |k: &str| c[k].as_bool().unwrap_or(false);
    let mut signed = repo(did).commit(rev, &ops, &records);
    if flag("rawData") {
        let key = signed.key.clone();
        signed = signed.resigned(&key, |m| {
            m.insert("data".to_owned(), LexValue::Cid(Cid::for_raw(b"data")));
        });
    }
    if flag("rawNodeT") {
        signed = raw_node_t(signed)?;
    }
    if flag("forged") {
        // A forged like: signed by a key the DID's document does not name.
        let other = AuthorKey::for_did(signed.key.curve(), &format!("{did}#forged"));
        signed = signed.signed_by(&other);
    }
    if flag("badSig") {
        signed = signed.flipped_sig();
    }
    if flag("zeroS") {
        let mut sig = signed.sig.clone();
        sig.iter_mut().skip(32).for_each(|b| *b = 0);
        signed = signed.with_sig(sig);
    }
    if let Some(len) = c["sigLen"]
        .as_u64()
        .and_then(|n| usize::try_from(n).ok())
        .filter(|n| *n <= 1024)
    {
        signed = signed.sig_len(len);
    }
    if flag("omitNodes") {
        signed.nodes.clear();
    }
    let mut f = signed.frame(seq);
    if let Some(since) = c["since"].as_str() {
        f.since = Some(since.to_owned());
    }
    if flag("noSince") {
        f.since = None;
    }
    if flag("forgeCommit") {
        f.commit = Some(Cid::for_cbor(&car(&[], &[])));
    }
    f.time = Some(chrono::Utc::now().to_rfc3339());
    Some(f.encode())
}

/// `signed` re-signed over its tree with the root node's last entry's `t`
/// (an empty root's `l`) a raw-codec CID and the root re-hashed: a bad CID
/// form inside a hash-checked node (r9 N5). The root is on every lookup's
/// path, and the form is checked when a node is decoded.
fn raw_node_t(signed: SignedCommit) -> Option<SignedCommit> {
    let raw = LexValue::Cid(Cid::for_raw(b"t"));
    let pos = signed.nodes.iter().position(|(c, _)| *c == signed.data)?;
    let LexValue::Map(mut root) = lex_cbor::decode(&signed.nodes.get(pos)?.1).ok()? else {
        return None;
    };
    match root.get_mut("e") {
        Some(LexValue::Array(entries)) if !entries.is_empty() => {
            let Some(LexValue::Map(last)) = entries.last_mut() else {
                return None;
            };
            last.insert("t".to_owned(), raw);
        }
        _ => {
            root.insert("l".to_owned(), raw);
        }
    }
    let block = block_of(&LexValue::Map(root));
    let new_root = block.0.clone();
    let mut nodes = signed.nodes.clone();
    *nodes.get_mut(pos)? = block;
    Some(signed.over_tree(Tree {
        root: new_root,
        nodes,
    }))
}

/// Every scripted frame as the current mode builds it, in `seq` order.
pub fn build_all(st: &Value) -> Vec<(i64, Option<Vec<u8>>)> {
    if st["signed"].as_bool().unwrap_or(false) {
        return build_signed(st);
    }
    frames_of(st)
        .iter()
        .map(|f| (f["seq"].as_i64().unwrap_or_default(), build(f)))
        .collect()
}

fn action(s: &str) -> Option<Action> {
    match s {
        "create" => Some(Action::Create),
        "update" => Some(Action::Update),
        "delete" => Some(Action::Delete),
        _ => None,
    }
}

fn text(v: &Value) -> LexValue {
    LexValue::String(v.as_str().unwrap_or_default().to_owned())
}

/// The bytes of one scripted frame.
pub fn build(f: &Value) -> Option<Vec<u8>> {
    let expanded = expand(f);
    let f = &expanded;
    let seq = f["seq"].as_i64()?;
    if let Some(c) = f.get("commit") {
        // Unsigned mode: no signed commit, and a `commit` CID that names
        // nothing in the CAR (every op `commit_missing` to a verifier).
        let scripted = scripted_ops(c)?;
        let mut blocks: Vec<_> = scripted.iter().filter_map(|(_, b)| b.clone()).collect();
        if c["stripBlocks"].as_bool().unwrap_or(false) {
            blocks.clear();
        }
        let rev = c["rev"].as_str()?.to_owned();
        let unsigned = Cid::for_cbor(rev.as_bytes());
        return Some(
            CommitFrame {
                seq,
                repo: c["repo"].as_str()?.to_owned(),
                rev,
                since: c["since"].as_str().map(str::to_owned),
                commit: Some(unsigned.clone()),
                prev_data: None,
                ops: scripted
                    .into_iter()
                    .map(|((action, path, cid), _)| FrameOp {
                        action,
                        path,
                        cid,
                        prev: None,
                    })
                    .collect(),
                roots: vec![unsigned],
                blocks,
                time: Some(chrono::Utc::now().to_rfc3339()),
            }
            .encode(),
        );
    }
    let (t, body) = if let Some(s) = f.get("sync") {
        (
            "#sync",
            BTreeMap::from([
                ("did".to_owned(), text(&s["did"])),
                ("rev".to_owned(), text(&s["rev"])),
                ("blocks".to_owned(), LexValue::Bytes(Vec::new())),
            ]),
        )
    } else if let Some(a) = f.get("account") {
        let mut m = BTreeMap::from([
            ("did".to_owned(), text(&a["did"])),
            (
                "active".to_owned(),
                LexValue::Bool(a["active"].as_bool().unwrap_or(true)),
            ),
        ]);
        if a["status"].is_string() {
            m.insert("status".to_owned(), text(&a["status"]));
        }
        ("#account", m)
    } else if let Some(i) = f.get("identity") {
        let mut m = BTreeMap::from([("did".to_owned(), text(&i["did"]))]);
        if i["handle"].is_string() {
            m.insert("handle".to_owned(), text(&i["handle"]));
        }
        ("#identity", m)
    } else {
        return None;
    };
    let mut body = body;
    body.insert("seq".to_owned(), LexValue::Integer(seq));
    // A frame's own `time` is sent as given, so two relays can deliver one
    // event with one time, as real relays forward the PDS's.
    let time = f
        .get("time")
        .and_then(Value::as_str)
        .map_or_else(|| chrono::Utc::now().to_rfc3339(), str::to_owned);
    body.insert("time".to_owned(), LexValue::String(time));
    Some(encode_frame(t, &LexValue::Map(body)))
}

async fn subscribe(
    ws: WebSocketUpgrade,
    State(c): State<Ctl>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    c.record(
        "GET",
        "/xrpc/com.atproto.sync.subscribeRepos",
        q.as_deref(),
        &headers,
    );
    let cursor = param(&params(q.as_deref()), "cursor").and_then(|v| v.parse::<i64>().ok());
    ws.on_upgrade(move |socket| stream(c, socket, cursor))
}

async fn stream(c: Ctl, mut socket: WebSocket, cursor: Option<i64>) {
    let st = c.state();
    if cursor.is_some() && st["outdatedCursor"].as_bool().unwrap_or(false) {
        let info = encode_frame(
            "#info",
            &LexValue::Map(BTreeMap::from([(
                "name".to_owned(),
                LexValue::String("OutdatedCursor".into()),
            )])),
        );
        if socket.send(Message::Binary(info.into())).await.is_err() {
            return;
        }
    }
    let mut last = match cursor {
        Some(c) => c,
        None if st["replayWithoutCursor"].as_bool().unwrap_or(true) => i64::MIN,
        None => st["frames"]
            .as_array()
            .and_then(|f| f.iter().filter_map(|x| x["seq"].as_i64()).max())
            .unwrap_or(i64::MIN),
    };
    loop {
        let st = c.state();
        let lag = st["lagMs"].as_u64().unwrap_or(0);
        let any_due = st["frames"].as_array().is_some_and(|f| {
            f.iter()
                .any(|x| x["seq"].as_i64().is_some_and(|s| s > last))
        });
        // Signed mode builds every frame (each DID's repo from its first
        // frame); only those after `last` are sent.
        let due: Vec<(i64, Option<Vec<u8>>)> = if any_due {
            build_all(&st)
                .into_iter()
                .filter(|(s, _)| *s > last)
                .collect()
        } else {
            Vec::new()
        };
        for (seq, bytes) in due {
            if lag > 0 {
                tokio::time::sleep(Duration::from_millis(lag)).await;
            }
            last = seq;
            let Some(bytes) = bytes else {
                continue;
            };
            if socket.send(Message::Binary(bytes.into())).await.is_err() {
                return;
            }
        }
        tokio::select! {
            msg = socket.recv() => {
                if matches!(msg, None | Some(Err(_)) | Some(Ok(Message::Close(_)))) {
                    return;
                }
            }
            () = tokio::time::sleep(Duration::from_millis(100)) => {}
        }
    }
}

async fn get_authors(State(c): State<Ctl>) -> Json<Value> {
    Json(authors(&c.state()))
}

/// The relay stub's routes.
pub fn router(ctl: Ctl) -> Router {
    Router::new()
        .route("/xrpc/com.atproto.sync.subscribeRepos", get(subscribe))
        .route("/_stub/authors", get(get_authors))
        .merge(control())
        .with_state(ctl)
}
