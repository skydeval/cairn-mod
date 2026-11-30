//! The label-consumer stub: what prism does with cairn's labels, so a
//! tester can watch enforcement without prism.
//!
//! It subscribes to `cairn` (cairn's `subscribeLabels` WebSocket URL) from
//! cursor 0 and keeps, per subject, `{"hidden", "removed", "restore"}` in
//! its state's `subjects`:
//!
//! - `!takedown`: hidden, and removed when `removeOnTakedown`; `!suspend` and `!hide`: hidden only;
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
//! - `cairnKryphocron` (with `kryphocronHost`, the `Host` to send, since the stub
//!   reaches cairn's loopback address): the kryphocron twin's stream, with
//!   `Authorization: Bearer <token>` shaped as prism sends it: `iss` =
//!   `prismDid` (bare), ES256K low-S with the stub's own `#atproto` key
//!   (`prismKey`, the multikey to publish in prism's DID document at the
//!   PLC stub), `aud` = `kryphocronDid` (bare), `lxm` =
//!   `com.atproto.label.subscribeLabels`, `exp = iat + 60 s`, a random
//!   `jti`, fresh for every connect; never in the query string. A refused
//!   connect (`401`) counts in `authRefused` and is retried after 1 s with
//!   a new token.
//! - **Source binding**, with `publicDid` and `kryphocronDid`: a public-DID
//!   label on a `tools.kryphocron.*` URI, a kryphocron-twin-DID label on any
//!   other URI and any kryphocron-twin-DID account label are dropped and
//!   counted in `dropped`.
//!
//! **Signatures and replay generations.**
//!
//! - `labelKeys` (`{"<labeler DID>": "z…"}`, the `#atproto_label`
//!   multikey its document names): every label from a listed DID is
//!   verified ([`crate::model::labels::verify_label`]) and counted in
//!   `verified` or `badSig`; a failing one is never applied, as prism never
//!   applies a label that fails, and the first 100 are kept in `badSigs`
//!   (`{stream, seq, src, uri, val}`). A label from an unlisted DID counts
//!   in `unverifiable` and is applied.
//! - `endAtTip: true`: each connect from cursor 0 (the first, and the replay
//!   after `FutureCursor`) starts a **generation** in `generations`
//!   (`{stream, startedAt, endedAt, lastSeq, labels, verified, badSig,
//!   unverifiable, dropped}`). It ends at cairn's tip: when a frame reaches
//!   `tipSeq.public` / `tipSeq.kryphocron` (set them to the identity's
//!   `max(seq)`), or else once no frame has come for `tipIdleMs` (default
//!   2000). As prism does, a subject this stream had labeled that the new
//!   generation did not re-issue is then dropped (no longer hidden),
//!   counted in the generation's `dropped` and in `droppedAtTip`. So a
//!   replay that "verifies every row" is one whose generation ends with
//!   `badSig` 0 and `labels` equal to the rows replayed.

use std::collections::HashSet;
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
use crate::model::labels::identity::kind_for_uri;
use crate::model::labels::{Label, LabelerKind, verify_label};
use crate::relay::frame::decode_parts;
use crate::xrpc::label::SUBSCRIBE_LABELS;

/// A starting state, with a fresh prism-stub key.
pub fn initial() -> Value {
    let key_hex = hex::encode(proto_blue::crypto::random_bytes(32));
    let multikey = prism_key(&key_hex).map(|k| k.public_multibase());
    json!({"cairn": null, "pds": null, "removeOnTakedown": false, "restoreRetryMs": 1000,
           "restoreWaitMs": 86_400_000u64, "notFoundWaitMs": 3_600_000u64,
           "subjects": {}, "received": 0,
           "cairnKryphocron": null, "kryphocronHost": null,
           "publicDid": null, "kryphocronDid": null,
           "prismDid": "did:plc:prismstubzaaaaaaaaaaaaaa", "prismKeyHex": key_hex, "prismKey": multikey,
           "dropped": 0, "authRefused": 0,
           "labelKeys": {}, "verified": 0, "badSig": 0, "unverifiable": 0, "badSigs": [],
           "endAtTip": false, "tipIdleMs": 2000, "tipSeq": {"public": null, "kryphocron": null},
           "generations": [], "droppedAtTip": 0})
}

/// The prism stub's signing key from its hex (`None` if unusable).
fn prism_key(hex_key: &str) -> Option<SigningKey> {
    let bytes: [u8; 32] = hex::decode(hex_key).ok()?.try_into().ok()?;
    proto_blue::crypto::K256Keypair::from_private_key(&bytes).ok()?;
    Some(SigningKey::from_bytes(bytes))
}

/// The kryphocron stream's subscribe token, shaped as prism sends it:
/// `None` while `prismDid`, `kryphocronDid` or the key is missing.
pub fn prism_token(state: &Value) -> Option<String> {
    let key = prism_key(state["prismKeyHex"].as_str()?)?;
    let now = chrono::Utc::now().timestamp();
    let claims = Claims {
        iss: state["prismDid"].as_str()?.to_owned(),
        aud: state["kryphocronDid"].as_str()?.to_owned(),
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
/// label on a `tools.kryphocron.*` URI, or a kryphocron-twin-DID label on
/// anything else (an account included), or either DID's label on a URI no identity
/// serves. A label from neither DID is not judged.
pub fn misrouted(src: &str, uri: &str, public_did: &str, kryphocron_did: &str) -> bool {
    if src.is_empty() {
        return false;
    }
    match kind_for_uri(uri) {
        Ok(LabelerKind::Kryphocron) => src == public_did,
        Ok(LabelerKind::Public) => src == kryphocron_did,
        Err(_) => src == public_did || src == kryphocron_did,
    }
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

/// Every label in a `#labels` frame, with its signature, and the frame's
/// `seq`.
pub fn full_labels_of(bytes: &[u8]) -> (Option<i64>, Vec<Label>) {
    let Some((header, body)) = decode_parts(bytes) else {
        return (None, Vec::new());
    };
    let t = header
        .as_map()
        .and_then(|m| m.get("t"))
        .and_then(LexValue::as_str);
    let Some(m) = body.as_map().filter(|_| t == Some("#labels")) else {
        return (None, Vec::new());
    };
    let seq = m.get("seq").and_then(LexValue::as_integer);
    let labels = m
        .get("labels")
        .and_then(LexValue::as_array)
        .unwrap_or_default()
        .iter()
        .filter_map(|l| {
            let m = l.as_map()?;
            let s = |k: &str| m.get(k).and_then(LexValue::as_str).map(str::to_owned);
            Some(Label {
                ver: m.get("ver").and_then(LexValue::as_integer).unwrap_or(1),
                src: s("src").unwrap_or_default(),
                uri: s("uri")?,
                cid: s("cid"),
                val: s("val")?,
                neg: m.get("neg").and_then(LexValue::as_bool).unwrap_or(false),
                cts: s("cts").unwrap_or_default(),
                exp: s("exp"),
                sig: m
                    .get("sig")
                    .and_then(LexValue::as_bytes)
                    .and_then(|b| <[u8; 64]>::try_from(b).ok()),
            })
        })
        .collect();
    (seq, labels)
}

fn bump(c: &Ctl, key: &str) {
    c.update(|s| s[key] = json!(s[key].as_u64().unwrap_or(0) + 1));
}

/// What became of one label a stream sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Taken {
    /// The subject.
    pub uri: String,
    /// `verified`, `badSig`, `unverifiable` or `misrouted`.
    pub verdict: &'static str,
}

/// One `#labels` frame from either stream: binding check, then apply.
pub fn take_frame(c: &Ctl, b: &[u8]) {
    let _ = take_frame_from(c, b, "public");
}

/// [`take_frame`], from `stream` (`public` or `kryphocron`): each label's
/// fate. A label whose signature fails against `labelKeys` is not applied.
pub fn take_frame_from(c: &Ctl, b: &[u8], stream: &str) -> Vec<Taken> {
    let st = c.state();
    let public = st["publicDid"].as_str().unwrap_or_default().to_owned();
    let kryphocron = st["kryphocronDid"].as_str().unwrap_or_default().to_owned();
    let (seq, labels) = full_labels_of(b);
    let mut out = Vec::new();
    for l in labels {
        bump(c, "received");
        if misrouted(&l.src, &l.uri, &public, &kryphocron) {
            bump(c, "dropped");
            out.push(Taken {
                uri: l.uri,
                verdict: "misrouted",
            });
            continue;
        }
        let verdict = match st["labelKeys"][l.src.as_str()].as_str() {
            Some(key) if verify_label(key, &l).is_ok() => "verified",
            Some(_) => "badSig",
            None => "unverifiable",
        };
        bump(c, verdict);
        if verdict == "badSig" {
            c.update(|s| {
                if !s["badSigs"].is_array() {
                    s["badSigs"] = json!([]);
                }
                if let Some(a) = s["badSigs"].as_array_mut()
                    && a.len() < 100
                {
                    a.push(json!({"stream": stream, "seq": seq, "src": l.src,
                                  "uri": l.uri, "val": l.val}));
                }
            });
        } else {
            apply(c, &l.uri, &l.val, l.neg);
        }
        out.push(Taken {
            uri: l.uri,
            verdict,
        });
    }
    out
}

/// A replay generation in progress on one stream (`endAtTip`).
#[derive(Debug)]
pub struct Generation {
    idx: usize,
    seen: HashSet<String>,
}

/// Start a generation on `stream` (its entry in `generations`).
pub fn start_generation(c: &Ctl, stream: &str) -> Generation {
    let mut idx = 0;
    c.update(|s| {
        if !s["generations"].is_array() {
            s["generations"] = json!([]);
        }
        if let Some(g) = s["generations"].as_array_mut() {
            g.push(
                json!({"stream": stream, "startedAt": chrono::Utc::now().to_rfc3339(),
                          "endedAt": null, "lastSeq": null, "labels": 0, "verified": 0,
                          "badSig": 0, "unverifiable": 0, "dropped": 0}),
            );
            idx = g.len() - 1;
        }
    });
    Generation {
        idx,
        seen: HashSet::new(),
    }
}

/// Count one frame's labels in the generation; those applied are
/// re-issued.
pub fn count_generation(c: &Ctl, g: &mut Generation, taken: &[Taken]) {
    c.update(|s| {
        let e = &mut s["generations"][g.idx];
        for t in taken {
            if t.verdict == "misrouted" {
                continue;
            }
            e["labels"] = json!(e["labels"].as_u64().unwrap_or(0) + 1);
            e[t.verdict] = json!(e[t.verdict].as_u64().unwrap_or(0) + 1);
        }
    });
    for t in taken {
        if t.verdict != "misrouted" && t.verdict != "badSig" {
            g.seen.insert(t.uri.clone());
        }
    }
}

/// End a generation at the tip (`last_seq`): what this stream had labeled
/// (`held`) and the generation did not re-issue is dropped.
pub fn end_generation(c: &Ctl, g: Generation, held: &HashSet<String>, last_seq: i64) {
    let dropped: Vec<&String> = held.iter().filter(|u| !g.seen.contains(*u)).collect();
    c.update(|s| {
        for u in &dropped {
            if s["subjects"][u.as_str()].is_object() {
                s["subjects"][u.as_str()]["hidden"] = json!(false);
            }
        }
        let n = dropped.len() as u64;
        s["droppedAtTip"] = json!(s["droppedAtTip"].as_u64().unwrap_or(0) + n);
        let e = &mut s["generations"][g.idx];
        e["endedAt"] = json!(chrono::Utc::now().to_rfc3339());
        e["lastSeq"] = json!(last_seq);
        e["dropped"] = json!(n);
    });
}

/// Whether a frame body is the `FutureCursor` error.
pub fn future_cursor(body: &LexValue) -> bool {
    body.as_map()
        .and_then(|m| m.get("error"))
        .and_then(LexValue::as_str)
        == Some("FutureCursor")
}

/// The connect request of one stream: the public one as is; the kryphocron one
/// with prism's Bearer token and, when set, `kryphocronHost` as `Host`.
fn request(
    st: &Value,
    kryphocron: bool,
    cursor: i64,
) -> Option<tokio_tungstenite::tungstenite::handshake::client::Request> {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let base = st[if kryphocron {
        "cairnKryphocron"
    } else {
        "cairn"
    }]
    .as_str()?;
    let mut req = format!("{base}?cursor={cursor}")
        .into_client_request()
        .ok()?;
    if kryphocron {
        let token = prism_token(st)?;
        let h = req.headers_mut();
        h.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {token}").parse().ok()?,
        );
        if let Some(host) = st["kryphocronHost"].as_str() {
            h.insert(axum::http::header::HOST, host.parse().ok()?);
        }
    }
    Some(req)
}

/// Consume one labeler's stream for the life of the task: reconnects every
/// second (a fresh token each time on the kryphocron one), resuming after the
/// last `seq` that labeler sent, or from 0 after a `FutureCursor` answer
/// (counted in `futureCursor`), as prism replays a restored labeler. prism
/// also drops what the new generation does not re-issue: with `endAtTip`
/// the stub does too; without it the stub keeps each subject's last state.
async fn consume(c: Ctl, kryphocron: bool) {
    let mut cursor = 0i64;
    let stream = if kryphocron { "kryphocron" } else { "public" };
    // What this stream has labeled, and the generation being replayed.
    let mut held: HashSet<String> = HashSet::new();
    let mut generation: Option<Generation> = None;
    loop {
        let Some(req) = request(&c.state(), kryphocron, cursor) else {
            tokio::time::sleep(Duration::from_secs(1)).await;
            continue;
        };
        match tokio_tungstenite::connect_async(req).await {
            Ok((mut ws, _)) => {
                if cursor == 0 && c.state()["endAtTip"].as_bool().unwrap_or(false) {
                    if let Some(g) = generation.take() {
                        end_generation(&c, g, &HashSet::new(), cursor);
                    }
                    generation = Some(start_generation(&c, stream));
                }
                loop {
                    let next = if generation.is_some() {
                        let idle = c.state()["tipIdleMs"].as_u64().unwrap_or(2000);
                        match tokio::time::timeout(Duration::from_millis(idle), ws.next()).await {
                            Ok(n) => n,
                            Err(_) => {
                                // No frame for `tipIdleMs`: the tip.
                                if let Some(g) = generation.take() {
                                    end_generation(&c, g, &held, cursor);
                                }
                                continue;
                            }
                        }
                    } else {
                        ws.next().await
                    };
                    let Some(Ok(msg)) = next else {
                        break;
                    };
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
                        // from a backup): replay this labeler
                        // from 0 as a new generation.
                        if future_cursor(&body) {
                            cursor = 0;
                            bump(&c, "futureCursor");
                        }
                    }
                    let taken = take_frame_from(&c, &b, stream);
                    if let Some(g) = generation.as_mut() {
                        count_generation(&c, g, &taken);
                        let tip = c.state()["tipSeq"][stream].as_i64();
                        if tip.is_some_and(|t| cursor >= t)
                            && let Some(g) = generation.take()
                        {
                            end_generation(&c, g, &held, cursor);
                        }
                    }
                    for t in taken {
                        if t.verdict != "misrouted" && t.verdict != "badSig" {
                            held.insert(t.uri);
                        }
                    }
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
