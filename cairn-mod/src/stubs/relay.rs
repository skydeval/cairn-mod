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
//! An op's block is its `value` encoded as DAG-CBOR; its CID is the
//! block's own unless `cid` is given (a forged CID: the block is then
//! placed under the CID given, which does not hash to it).
//! `stripBlocks` sends the commit without its CAR blocks. Frames after the
//! client's cursor are sent in `seq` order, each after `lagMs`, and frames
//! added later reach open connections. With `outdatedCursor`, a client
//! that sends a cursor first gets `#info OutdatedCursor`.

use std::collections::BTreeMap;
use std::time::Duration;

use axum::Router;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{RawQuery, State};
use axum::http::HeaderMap;
use axum::response::Response;
use axum::routing::get;
use proto_blue::lex_data::{Cid, LexValue};
use serde_json::{Value, json};

use super::{Ctl, control, param, params};
use crate::model::record::{encode_block, value_from_json};
use crate::relay::frame::{Action, CommitFrame, encode_frame};

/// A starting state.
pub fn initial() -> Value {
    json!({"lagMs": 0, "outdatedCursor": false, "replayWithoutCursor": true, "frames": []})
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
    let seq = f["seq"].as_i64()?;
    if let Some(c) = f.get("commit") {
        let mut ops = Vec::new();
        let mut blocks = Vec::new();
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
            if let (Some(b), Some(c)) = (block, &cid) {
                blocks.push((c.clone(), b));
            }
            ops.push((a, op["path"].as_str()?.to_owned(), cid));
        }
        if c["stripBlocks"].as_bool().unwrap_or(false) {
            blocks.clear();
        }
        return Some(
            CommitFrame {
                seq,
                repo: c["repo"].as_str()?.to_owned(),
                rev: c["rev"].as_str()?.to_owned(),
                since: c["since"].as_str().map(str::to_owned),
                ops,
                blocks,
                time: chrono::Utc::now().to_rfc3339(),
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
    body.insert(
        "time".to_owned(),
        LexValue::String(chrono::Utc::now().to_rfc3339()),
    );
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
        let mut due: Vec<&Value> = st["frames"]
            .as_array()
            .map(|f| {
                f.iter()
                    .filter(|x| x["seq"].as_i64().is_some_and(|s| s > last))
                    .collect()
            })
            .unwrap_or_default();
        due.sort_by_key(|x| x["seq"].as_i64());
        for f in due {
            if lag > 0 {
                tokio::time::sleep(Duration::from_millis(lag)).await;
            }
            last = f["seq"].as_i64().unwrap_or(last);
            let Some(bytes) = build(f) else {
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

/// The relay stub's routes.
pub fn router(ctl: Ctl) -> Router {
    Router::new()
        .route("/xrpc/com.atproto.sync.subscribeRepos", get(subscribe))
        .merge(control())
        .with_state(ctl)
}
