//! The test labeler, for prism's ingest and source binding: a
//! labeler that emits whatever signed labels its state scripts, misrouted
//! ones included, so the label-consumer stub ([`super::labels`]) can show
//! that prism's source binding drops them. cairn never emits such a label;
//! this stub exists so the binding can be seen working.
//!
//! State:
//!
//! ```json
//! {"publicDid": "did:web:mod.example", "kryphocronDid": "did:web:kryphocron.mod.example",
//!  "publicKeyHex": "…", "kryphocronKeyHex": "…", "publicKey": "z…", "kryphocronKey": "z…",
//!  "labels": [{"stream": "public", "src": "public", "uri": "at://…", "val": "!hide"},
//!             {"stream": "kryphocron", "src": "kryphocron", "uri": "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "val": "!hide",
//!              "neg": false, "cid": null}]}
//! ```
//!
//! - Two streams, `GET /xrpc/com.atproto.label.subscribeLabels` (`public`) and
//!   `GET /kryphocron/xrpc/com.atproto.label.subscribeLabels` (`kryphocron`, the
//!   kryphocron twin's); each
//!   sends, as one `#labels` frame per label, the labels whose `stream` is its
//!   own, numbered `1, 2, …` in that stream's order, those above `cursor`
//!   only, then any added later.
//! - `src` `"public"` or `"kryphocron"` is that labeler's DID, signed with its
//!   key (`publicKeyHex` / `kryphocronKeyHex`, fresh at start; `publicKey` /
//!   `kryphocronKey` are their multikeys); any other `src` is sent as given,
//!   signed with the stream's key.
//! - No auth is checked; each connect is logged with its bearer token's
//!   claims, so the consumer's kryphocron-stream token can be read back.

use std::collections::BTreeMap;
use std::time::Duration;

use axum::Router;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{RawQuery, State};
use axum::http::HeaderMap;
use axum::response::Response;
use axum::routing::get;
use proto_blue::lex_data::LexValue;
use serde_json::{Value, json};

use super::{Ctl, control, param, params};
use crate::auth::key::SigningKey;
use crate::model::labels::{Label, sign_label, wire_value};
use crate::relay::frame::encode_frame;
use crate::xrpc::label::SUBSCRIBE_LABELS;

/// A starting state with two fresh keys and no labels.
pub fn initial() -> Value {
    let key = || hex::encode(proto_blue::crypto::random_bytes(32));
    let (public, kryphocron) = (key(), key());
    json!({"publicDid": null, "kryphocronDid": null,
           "publicKey": key_of(&public).map(|k| k.public_multibase()),
           "kryphocronKey": key_of(&kryphocron).map(|k| k.public_multibase()),
           "publicKeyHex": public, "kryphocronKeyHex": kryphocron, "labels": []})
}

fn key_of(hex_key: &str) -> Option<SigningKey> {
    let bytes: [u8; 32] = hex::decode(hex_key).ok()?.try_into().ok()?;
    proto_blue::crypto::K256Keypair::from_private_key(&bytes).ok()?;
    Some(SigningKey::from_bytes(bytes))
}

/// The signed `#labels` frames of `stream`, as `(seq, bytes)`.
pub fn frames(st: &Value, stream: &str) -> Vec<(i64, Vec<u8>)> {
    let key = key_of(st[format!("{stream}KeyHex")].as_str().unwrap_or_default());
    let Some(key) = key else {
        return Vec::new();
    };
    let mine = st["labels"]
        .as_array()
        .map(|l| {
            l.iter()
                .filter(|x| x["stream"].as_str() == Some(stream))
                .cloned()
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let mut out = Vec::new();
    for (seq, l) in (1i64..).zip(mine) {
        let src = match l["src"].as_str().unwrap_or(stream) {
            s @ ("public" | "kryphocron") => st[format!("{s}Did")]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            other => other.to_owned(),
        };
        let mut label = Label {
            ver: 1,
            src,
            uri: l["uri"].as_str().unwrap_or_default().to_owned(),
            cid: l["cid"].as_str().map(str::to_owned),
            val: l["val"].as_str().unwrap_or_default().to_owned(),
            neg: l["neg"].as_bool().unwrap_or(false),
            cts: chrono::Utc::now()
                .format("%Y-%m-%dT%H:%M:%S%.3fZ")
                .to_string(),
            exp: None,
            sig: None,
        };
        let Ok(sig) = sign_label(&key, &label) else {
            continue;
        };
        label.sig = Some(sig);
        let Ok(wire) = wire_value(&label) else {
            continue;
        };
        let body = LexValue::Map(BTreeMap::from([
            ("seq".to_owned(), LexValue::Integer(seq)),
            ("labels".to_owned(), LexValue::Array(vec![wire])),
        ]));
        out.push((seq, encode_frame("#labels", &body)));
    }
    out
}

async fn subscribe(
    c: Ctl,
    stream: &'static str,
    ws: WebSocketUpgrade,
    headers: &HeaderMap,
    q: Option<&str>,
) -> Response {
    let path = match stream {
        "kryphocron" => format!("/kryphocron/xrpc/{SUBSCRIBE_LABELS}"),
        _ => format!("/xrpc/{SUBSCRIBE_LABELS}"),
    };
    c.record_with("GET", &path, q, headers, json!({}));
    let cursor = param(&params(q), "cursor")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    ws.on_upgrade(move |socket| send(c, stream, socket, cursor))
}

async fn public(
    State(c): State<Ctl>,
    ws: WebSocketUpgrade,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    subscribe(c, "public", ws, &headers, q.as_deref()).await
}

async fn kryphocron(
    State(c): State<Ctl>,
    ws: WebSocketUpgrade,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    subscribe(c, "kryphocron", ws, &headers, q.as_deref()).await
}

async fn send(c: Ctl, stream: &'static str, mut socket: WebSocket, cursor: i64) {
    let mut last = cursor;
    loop {
        for (seq, bytes) in frames(&c.state(), stream) {
            if seq <= last {
                continue;
            }
            if socket.send(Message::Binary(bytes.into())).await.is_err() {
                return;
            }
            last = seq;
        }
        tokio::select! {
            msg = socket.recv() => {
                if matches!(msg, None | Some(Err(_)) | Some(Ok(Message::Close(_)))) {
                    return;
                }
            }
            () = tokio::time::sleep(Duration::from_millis(200)) => {}
        }
    }
}

/// The test labeler's routes.
pub fn router(ctl: Ctl) -> Router {
    Router::new()
        .route(&format!("/xrpc/{SUBSCRIBE_LABELS}"), get(public))
        .route(
            &format!("/kryphocron/xrpc/{SUBSCRIBE_LABELS}"),
            get(kryphocron),
        )
        .merge(control())
        .with_state(ctl)
}
