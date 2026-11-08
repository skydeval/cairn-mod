//! The label-consumer stub: what prism does with cairn's labels (design
//! E2), so verification can watch enforcement without prism.
//!
//! It subscribes to `cairn` (cairn's `subscribeLabels` WebSocket URL) from
//! cursor 0 and keeps, per subject, `{"hidden", "removed", "restore"}` in
//! its state's `subjects`:
//!
//! - `!takedown`: hidden, and removed when `removeOnTakedown` (prism's
//!    onwards); `!suspend` and `!hide`: hidden only;
//! - a negation: no longer hidden; a removed subject is restored by reading
//!   the author's PDS (`pds`, the PDS stub or a real one) per prism's retry
//!   table: the record or an active account → `restored`; a takedown answer
//!   (`RepoTakendown`, `AccountTakedown`, status `takendown`/`suspended`) →
//!   retried every `restoreRetryMs` until `restoreWaitMs`, then `gave_up`;
//!   `RecordNotFound` → retried until `notFoundWaitMs`, then `deleted`;
//!   deactivated or repo not found → `stopped`.
//!
//! State: `{"cairn": "ws://…", "pds": "http://…", "removeOnTakedown":
//! false, "restoreRetryMs": 1000, "restoreWaitMs": 86400000,
//! "notFoundWaitMs": 3600000, "subjects": {}, "received": 0}`.
//!
//! **Two labelers.** It subscribes to both, as prism
//! does, one cursor per labeler:
//!
//! - `cairn`: the public labeler's stream, no auth;
//! - `cairnPrivate` (with `privateHost`, the `Host` to send, since the stub
//!   reaches cairn's loopback address): the private labeler's stream, with
//!   `Authorization: Bearer <token>` shaped as prism sends it: `iss` =
//!   `prismDid` (bare), ES256K low-S with the stub's own `#atproto` key
//!   (`prismKey`, the multikey to publish in prism's DID document at the
//!   PLC stub), `aud` = `privateDid` (bare), `lxm` =
//!   `com.atproto.label.subscribeLabels`, `exp = iat + 60 s`, a random
//!   `jti`, fresh for every connect; never in the query string. A refused
//!   connect (`401`) counts in `authRefused` and is retried after 1 s with
//!   a new token.
//! - **Source binding**, with `publicDid` and `privateDid`: a public-DID
//!   label on a `tools.kryphocron.*` URI, a private-DID label on any other
//!   URI and any private-DID account label are dropped and counted in
//!   `dropped`.

use std::time::Duration;

use axum::Router;
use futures_util::StreamExt;
use proto_blue::lex_data::LexValue;
use serde_json::{Value, json};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::Message;

use super::{Ctl, control};
use crate::auth::jwt::{Claims, Header, assemble};
use crate::auth::key::SigningKey;
use crate::model::labels::LabelerKind;
use crate::model::labels::identity::kind_for_uri;
use crate::relay::frame::decode_parts;
use crate::xrpc::label::SUBSCRIBE_LABELS;

/// A starting state, with a fresh prism-stub key.
pub fn initial() -> Value {
    let key_hex = hex::encode(proto_blue::crypto::random_bytes(32));
    let multikey = prism_key(&key_hex).map(|k| k.public_multibase());
    json!({"cairn": null, "pds": null, "removeOnTakedown": false, "restoreRetryMs": 1000,
           "restoreWaitMs": 86_400_000u64, "notFoundWaitMs": 3_600_000u64,
           "subjects": {}, "received": 0,
           "cairnPrivate": null, "privateHost": null,
           "publicDid": null, "privateDid": null,
           "prismDid": "did:plc:prismstub", "prismKeyHex": key_hex, "prismKey": multikey,
           "dropped": 0, "authRefused": 0})
}

/// The prism stub's signing key from its hex (`None` if unusable).
fn prism_key(hex_key: &str) -> Option<SigningKey> {
    let bytes: [u8; 32] = hex::decode(hex_key).ok()?.try_into().ok()?;
    proto_blue::crypto::K256Keypair::from_private_key(&bytes).ok()?;
    Some(SigningKey::from_bytes(bytes))
}

/// The private stream's subscribe token, shaped as prism sends it:
/// `None` while `prismDid`, `privateDid` or the key is missing.
pub fn prism_token(state: &Value) -> Option<String> {
    let key = prism_key(state["prismKeyHex"].as_str()?)?;
    let now = chrono::Utc::now().timestamp();
    let claims = Claims {
        iss: state["prismDid"].as_str()?.to_owned(),
        aud: state["privateDid"].as_str()?.to_owned(),
        exp: now + 60,
        iat: now,
        jti: hex::encode(proto_blue::crypto::random_bytes(16)),
        lxm: SUBSCRIBE_LABELS.to_owned(),
    };
    let header = Header {
        alg: "ES256K".into(),
        typ: Some("JWT".into()),
    };
    Some(assemble(&header, &claims, |input| key.sign(input).to_vec()))
}

/// Whether a label breaks prism's source binding: a public-DID
/// label on a `tools.kryphocron.*` URI, or a private-DID label on anything
/// else (an account included). A label from neither DID is not judged.
pub fn misrouted(src: &str, uri: &str, public_did: &str, private_did: &str) -> bool {
    if src.is_empty() {
        return false;
    }
    let private_uri = kind_for_uri(uri) == LabelerKind::Private;
    (src == public_did && private_uri) || (src == private_did && !private_uri)
}

/// The stub's control routes (the consumer itself is [`run`]).
pub fn router(ctl: Ctl) -> Router {
    control().with_state(ctl)
}

fn set(c: &Ctl, uri: &str, f: impl FnOnce(&mut Value)) {
    c.update(|s| {
        let e = &mut s["subjects"][uri];
        if e.is_null() {
            *e = json!({"hidden": false, "removed": false, "restore": "none"});
        }
        f(e);
    });
}

/// One label (`uri`, `val`, `neg`).
pub fn apply(c: &Ctl, uri: &str, val: &str, neg: bool) -> Option<JoinHandle<()>> {
    let remove = c.state()["removeOnTakedown"].as_bool().unwrap_or(false);
    match (val, neg) {
        ("!takedown", false) => set(c, uri, |e| {
            e["hidden"] = json!(true);
            if remove {
                e["removed"] = json!(true);
                e["restore"] = json!("none");
            }
        }),
        ("!suspend" | "!hide", false) => set(c, uri, |e| e["hidden"] = json!(true)),
        ("!takedown" | "!suspend" | "!hide", true) => {
            let mut removed = false;
            set(c, uri, |e| {
                e["hidden"] = json!(false);
                removed = val == "!takedown" && e["removed"].as_bool().unwrap_or(false);
                if removed {
                    e["restore"] = json!("pending");
                }
            });
            if removed {
                return Some(tokio::spawn(restore(c.clone(), uri.to_owned())));
            }
        }
        _ => {}
    }
    None
}

/// What one PDS read says about a subject being restored.
async fn read_pds(pds: &str, uri: &str) -> &'static str {
    let client = reqwest::Client::new();
    let (url, account) = match uri.strip_prefix("at://") {
        Some(rest) => {
            let mut p = rest.splitn(3, '/');
            let (Some(d), Some(c), Some(r)) = (p.next(), p.next(), p.next()) else {
                return "stopped";
            };
            (
                format!("{pds}/xrpc/com.atproto.repo.getRecord?repo={d}&collection={c}&rkey={r}"),
                false,
            )
        }
        None => (
            format!("{pds}/xrpc/com.atproto.sync.getRepoStatus?did={uri}"),
            true,
        ),
    };
    let Ok(resp) = client.get(url).send().await else {
        return "retry";
    };
    let status = resp.status().as_u16();
    let body: Value = resp.json().await.unwrap_or(Value::Null);
    if status == 200 {
        if !account {
            return "restored";
        }
        return match (body["active"].as_bool(), body["status"].as_str()) {
            (Some(true), _) => "restored",
            (_, Some("takendown" | "suspended")) => "takedown",
            _ => "stopped",
        };
    }
    match body["error"].as_str() {
        Some("RepoTakendown" | "AccountTakedown") => "takedown",
        Some("RecordNotFound") => "not_found",
        Some("RepoDeactivated" | "RepoNotFound") => "stopped",
        _ => "retry",
    }
}

async fn restore(c: Ctl, uri: String) {
    let started = Instant::now();
    loop {
        let st = c.state();
        let pds = st["pds"].as_str().unwrap_or_default().to_owned();
        let retry = Duration::from_millis(st["restoreRetryMs"].as_u64().unwrap_or(1000));
        let wait = Duration::from_millis(st["restoreWaitMs"].as_u64().unwrap_or(86_400_000));
        let not_found = Duration::from_millis(st["notFoundWaitMs"].as_u64().unwrap_or(3_600_000));
        let outcome = match read_pds(&pds, &uri).await {
            "restored" => Some("restored"),
            "stopped" => Some("stopped"),
            "takedown" if started.elapsed() >= wait => Some("gave_up"),
            "not_found" if started.elapsed() >= not_found => Some("deleted"),
            _ => None,
        };
        if let Some(o) = outcome {
            set(&c, &uri, |e| {
                e["restore"] = json!(o);
                if o == "restored" {
                    e["removed"] = json!(false);
                }
            });
            return;
        }
        tokio::time::sleep(retry).await;
    }
}

/// The `(src, uri, val, neg)` of each label in a `#labels` frame (`src`
/// empty when absent).
pub fn labels_of(bytes: &[u8]) -> Vec<(String, String, String, bool)> {
    let Some((header, body)) = decode_parts(bytes) else {
        return Vec::new();
    };
    let t = header
        .as_map()
        .and_then(|m| m.get("t"))
        .and_then(LexValue::as_str);
    if t != Some("#labels") {
        return Vec::new();
    }
    body.as_map()
        .and_then(|m| m.get("labels"))
        .and_then(LexValue::as_array)
        .unwrap_or_default()
        .iter()
        .filter_map(|l| {
            let m = l.as_map()?;
            Some((
                m.get("src")
                    .and_then(LexValue::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                m.get("uri")?.as_str()?.to_owned(),
                m.get("val")?.as_str()?.to_owned(),
                m.get("neg").and_then(LexValue::as_bool).unwrap_or(false),
            ))
        })
        .collect()
}

fn bump(c: &Ctl, key: &str) {
    c.update(|s| s[key] = json!(s[key].as_u64().unwrap_or(0) + 1));
}

/// One `#labels` frame from either stream: binding check, then apply.
pub fn take_frame(c: &Ctl, b: &[u8]) {
    let st = c.state();
    let public = st["publicDid"].as_str().unwrap_or_default().to_owned();
    let private = st["privateDid"].as_str().unwrap_or_default().to_owned();
    for (src, uri, val, neg) in labels_of(b) {
        bump(c, "received");
        if misrouted(&src, &uri, &public, &private) {
            bump(c, "dropped");
            continue;
        }
        apply(c, &uri, &val, neg);
    }
}

/// Whether a frame body is the `FutureCursor` error.
pub fn future_cursor(body: &LexValue) -> bool {
    body.as_map()
        .and_then(|m| m.get("error"))
        .and_then(LexValue::as_str)
        == Some("FutureCursor")
}

/// The connect request of one stream: the public one as is; the private one
/// with prism's Bearer token and, when set, `privateHost` as `Host`.
fn request(
    st: &Value,
    private: bool,
    cursor: i64,
) -> Option<tokio_tungstenite::tungstenite::handshake::client::Request> {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let base = st[if private { "cairnPrivate" } else { "cairn" }].as_str()?;
    let mut req = format!("{base}?cursor={cursor}")
        .into_client_request()
        .ok()?;
    if private {
        let token = prism_token(st)?;
        let h = req.headers_mut();
        h.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {token}").parse().ok()?,
        );
        if let Some(host) = st["privateHost"].as_str() {
            h.insert(axum::http::header::HOST, host.parse().ok()?);
        }
    }
    Some(req)
}

/// Consume one labeler's stream for the life of the task: reconnects every
/// second (a fresh token each time on the private one), resuming after the
/// last `seq` that labeler sent, or from 0 after a `FutureCursor` answer
/// (counted in `futureCursor`), as prism replays a restored labeler. prism
/// also drops what the new generation does not re-issue; the stub keeps
/// each subject's last state instead.
async fn consume(c: Ctl, private: bool) {
    let mut cursor = 0i64;
    loop {
        let Some(req) = request(&c.state(), private, cursor) else {
            tokio::time::sleep(Duration::from_secs(1)).await;
            continue;
        };
        match tokio_tungstenite::connect_async(req).await {
            Ok((mut ws, _)) => {
                while let Some(Ok(msg)) = ws.next().await {
                    let Message::Binary(b) = msg else {
                        continue;
                    };
                    if let Some((_, body)) = decode_parts(&b) {
                        if let Some(seq) = body
                            .as_map()
                            .and_then(|m| m.get("seq"))
                            .and_then(LexValue::as_integer)
                        {
                            cursor = cursor.max(seq);
                        }
                        // prism's answer to `FutureCursor` (cairn restored
                        // from a backup,, E2): replay this labeler
                        // from 0 as a new generation.
                        if future_cursor(&body) {
                            cursor = 0;
                            bump(&c, "futureCursor");
                        }
                    }
                    take_frame(&c, &b);
                }
            }
            Err(tokio_tungstenite::tungstenite::Error::Http(resp))
                if resp.status().as_u16() == 401 =>
            {
                bump(&c, "authRefused");
            }
            Err(_) => {}
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Consume both labelers' labels for the life of the task.
pub async fn run(c: Ctl) {
    tokio::join!(consume(c.clone(), false), consume(c, true));
}
