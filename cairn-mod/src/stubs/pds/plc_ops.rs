//! The PDS stub's PLC calls under an OAuth session with `identity:*`
//!:
//! `com.atproto.identity.requestPlcOperationSignature`,
//! `signPlcOperation` and `submitPlcOperation`, with the PLC stub (its
//! [`crate::stubs::Ctl`]) as the directory and the relay stubs as where the
//! PDS's `#identity` events go.
//!
//! - `requestPlcOperationSignature`: the PDS "emails" a code: it is kept in
//!   `plcCodes[<did>]` and appended to `plcEmails` (`{did, code, at}`), where
//!   a test reads it. `plcOps.code` fixes the code (default: random).
//! - `signPlcOperation {token, rotationKeys?, verificationMethods?,
//!   services?, alsoKnownAs?}`: refuses a wrong or used code (`400
//!   InvalidToken`) and a request that would change `alsoKnownAs` (`400
//!   InvalidRequest`); otherwise builds a `plc_operation` from the DID's
//!   current PLC data at the PLC stub with the given fields replaced and
//!   `prev` the log's last CID, signs it with the stub PDS's rotation key
//!   (`plcOps.rotationKey`) and answers `{operation}`. **`plcOps.signTamper`**
//!   (e.g. `{"alsoKnownAs": ["at://other.example"]}`) is merged into the
//!   operation before signing: a PDS returning an operation that changes
//!   more than was asked, which cairn must refuse to submit.
//! - `submitPlcOperation {operation}`: recorded in `plcSubmits` (`{did, cid,
//!   mode, at, forwarded, forwardedAt}`, `cid` the operation's DAG-CBOR
//!   CID), then by `plcOps.submit.mode`:
//!   - `ok` (default): forwarded to the PLC stub at once, `200`;
//!   - `refuse`: `400 InvalidRequest` (an XRPC error body), never forwarded;
//!   - `gateway`: `504` with a non-XRPC body (`submit.status` changes it),
//!     and forwarded `submit.forwardAfterMs` later when that is set (30000,
//!     300000 and 900000 for ), else never;
//!   - `drop`: forwarded (after `forwardAfterMs`, default at once), and the
//!     answer is held `submit.dropHoldMs` (default 120000) before a `504`:
//!     a client sees no answer.
//!
//!   A forward applies the operation at the PLC stub
//!   ([`crate::stubs::plc::apply_operation`]) and, unless
//!   `plcOps.emitIdentity` is false, adds an `#identity` frame for the DID
//!   (its handle from `alsoKnownAs`) to every linked relay stub; each one is
//!   counted in `plcIdentityFrames`.

use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};

use crate::model::record::check_version;
use crate::relay::signed_repo::{AuthorKey, Curve};
use crate::stubs::oauth::{resource, rs_answer};
use crate::stubs::{Ctl, plc, relay, xrpc_error};

/// `com.atproto.identity.requestPlcOperationSignature`.
pub const REQUEST: &str = "/xrpc/com.atproto.identity.requestPlcOperationSignature";
/// `com.atproto.identity.signPlcOperation`.
pub const SIGN: &str = "/xrpc/com.atproto.identity.signPlcOperation";
/// `com.atproto.identity.submitPlcOperation`.
pub const SUBMIT: &str = "/xrpc/com.atproto.identity.submitPlcOperation";
/// The scope the PLC calls need.
pub const IDENTITY: &str = "identity:*";

fn rotation_key() -> AuthorKey {
    AuthorKey::for_did(Curve::K256, "cairn stub pds rotation key")
}

/// The `plcOps` controls' starting values.
pub fn initial() -> Value {
    json!({"code": null, "signTamper": null, "emitIdentity": true,
           "rotationKey": rotation_key().did_key(),
           "submit": {"mode": "ok", "status": 504, "forwardAfterMs": null, "dropHoldMs": 120_000}})
}

/// The PDS stub with what its PLC calls reach.
#[derive(Debug, Clone)]
struct Linked {
    pds: Ctl,
    plc: Option<Ctl>,
    relays: Vec<Ctl>,
}

fn push(c: &Ctl, key: &str, entry: Value) {
    c.update(|s| {
        if !s[key].is_array() {
            s[key] = json!([]);
        }
        if let Some(a) = s[key].as_array_mut() {
            a.push(entry);
        }
    });
}

fn input_of(c: &Ctl, path: &str, body: &[u8]) -> Value {
    let input = serde_json::from_slice::<Value>(body).unwrap_or(Value::Null);
    // The code is not logged.
    let mut logged = input.clone();
    if logged.get("token").is_some() {
        logged["token"] = json!("<code>");
    }
    c.note(json!({"method": "POST", "path": path, "query": null, "lxm": null, "body": logged}));
    input
}

fn new_code() -> String {
    const ALPHABET: &[u8] = b"234567ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let bytes = proto_blue::crypto::random_bytes(10);
    let chars: String = bytes
        .iter()
        .map(|b| char::from(ALPHABET[usize::from(*b) % ALPHABET.len()]))
        .collect();
    format!("{}-{}", &chars[..5], &chars[5..])
}

async fn request_signature(State(l): State<Linked>, headers: HeaderMap, body: Bytes) -> Response {
    let c = &l.pds;
    let _ = input_of(c, REQUEST, &body);
    let grant = match resource(c, &headers, "POST", REQUEST, IDENTITY) {
        Ok(g) => g,
        Err(r) => return *r,
    };
    let did = grant["sub"].as_str().unwrap_or_default().to_owned();
    let code = c.state()["plcOps"]["code"]
        .as_str()
        .map_or_else(new_code, str::to_owned);
    c.update(|s| s["plcCodes"][&did] = json!(code));
    push(
        c,
        "plcEmails",
        json!({"did": did, "code": code, "at": chrono::Utc::now().to_rfc3339()}),
    );
    rs_answer(c, StatusCode::OK.into_response())
}

async fn sign(State(l): State<Linked>, headers: HeaderMap, body: Bytes) -> Response {
    let c = &l.pds;
    let input = input_of(c, SIGN, &body);
    let grant = match resource(c, &headers, "POST", SIGN, IDENTITY) {
        Ok(g) => g,
        Err(r) => return *r,
    };
    let did = grant["sub"].as_str().unwrap_or_default().to_owned();
    let st = c.state();
    let code = st["plcCodes"][&did].as_str();
    if code.is_none() || input["token"].as_str() != code {
        return rs_answer(c, xrpc_error(400, "InvalidToken"));
    }
    let Some(plc) = &l.plc else {
        return rs_answer(c, xrpc_error(500, "StubNotLinked"));
    };
    let plc_st = plc.state();
    let Some(current) = plc::current_data(&plc_st, &did) else {
        return rs_answer(c, xrpc_error(400, "InvalidRequest"));
    };
    if input
        .get("alsoKnownAs")
        .is_some_and(|a| !a.is_null() && *a != current["alsoKnownAs"])
    {
        return rs_answer(c, xrpc_error(400, "InvalidRequest"));
    }
    let field = |k: &str| match input.get(k) {
        Some(v) if !v.is_null() => v.clone(),
        _ => current[k].clone(),
    };
    let mut op = json!({
        "type": "plc_operation",
        "rotationKeys": field("rotationKeys"),
        "verificationMethods": field("verificationMethods"),
        "alsoKnownAs": current["alsoKnownAs"],
        "services": field("services"),
        "prev": plc::last_cid(&plc_st, &did),
    });
    if let Some(t) = st["plcOps"]["signTamper"].as_object() {
        for (k, v) in t {
            op[k] = v.clone();
        }
    }
    let Ok(unsigned) = check_version(&op, None) else {
        return rs_answer(c, xrpc_error(400, "InvalidRequest"));
    };
    op["sig"] = json!(URL_SAFE_NO_PAD.encode(rotation_key().sign(&unsigned.block)));
    c.update(|s| {
        if let Some(m) = s["plcCodes"].as_object_mut() {
            m.remove(&did);
        }
    });
    rs_answer(c, axum::Json(json!({"operation": op})).into_response())
}

/// Forward `op` to the PLC stub and announce it on the relays.
fn forward(l: &Linked, did: &str, op: &Value, cid: &str) {
    let Some(plc) = &l.plc else {
        l.pds
            .note(json!({"event": "plc_forward_unlinked", "did": did, "cid": cid}));
        return;
    };
    plc::apply_operation(plc, did, op, cid);
    l.pds.update(|s| {
        for e in s["plcSubmits"].as_array_mut().into_iter().flatten() {
            if e["cid"].as_str() == Some(cid) {
                e["forwarded"] = json!(true);
                e["forwardedAt"] = json!(chrono::Utc::now().to_rfc3339());
            }
        }
    });
    if !l.pds.state()["plcOps"]["emitIdentity"]
        .as_bool()
        .unwrap_or(true)
    {
        return;
    }
    let handle = op["alsoKnownAs"]
        .as_array()
        .into_iter()
        .flatten()
        .find_map(|a| a.as_str().and_then(|s| s.strip_prefix("at://")))
        .map(str::to_owned);
    for r in &l.relays {
        let mut frame = json!({"identity": {"did": did}});
        if let Some(h) = &handle {
            frame["identity"]["handle"] = json!(h);
        }
        relay::push(r, frame);
        l.pds.update(|s| {
            s["plcIdentityFrames"] = json!(s["plcIdentityFrames"].as_u64().unwrap_or(0) + 1);
        });
    }
}

fn forward_later(l: &Linked, did: &str, op: &Value, cid: &str, ms: u64) {
    let (l, did, op, cid) = (l.clone(), did.to_owned(), op.clone(), cid.to_owned());
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(ms)).await;
        forward(&l, &did, &op, &cid);
    });
}

async fn submit(State(l): State<Linked>, headers: HeaderMap, body: Bytes) -> Response {
    let c = &l.pds;
    let input = input_of(c, SUBMIT, &body);
    let grant = match resource(c, &headers, "POST", SUBMIT, IDENTITY) {
        Ok(g) => g,
        Err(r) => return *r,
    };
    let did = grant["sub"].as_str().unwrap_or_default().to_owned();
    let op = input["operation"].clone();
    let Some(cid) = plc::op_cid(&op).filter(|_| op["type"].is_string()) else {
        return rs_answer(c, xrpc_error(400, "InvalidRequest"));
    };
    let ctl = c.state()["plcOps"]["submit"].clone();
    let mode = ctl["mode"].as_str().unwrap_or("ok").to_owned();
    push(
        c,
        "plcSubmits",
        json!({"did": did, "cid": cid, "mode": mode, "at": chrono::Utc::now().to_rfc3339(),
               "forwarded": false, "forwardedAt": null}),
    );
    let after = ctl["forwardAfterMs"].as_u64();
    let gateway = || {
        let status = ctl["status"]
            .as_u64()
            .and_then(|s| u16::try_from(s).ok())
            .and_then(|s| StatusCode::from_u16(s).ok())
            .unwrap_or(StatusCode::GATEWAY_TIMEOUT);
        rs_answer(c, (status, "gateway timeout").into_response())
    };
    match mode.as_str() {
        "refuse" => rs_answer(c, xrpc_error(400, "InvalidRequest")),
        "gateway" => {
            if let Some(ms) = after {
                forward_later(&l, &did, &op, &cid, ms);
            }
            gateway()
        }
        "drop" => {
            match after {
                Some(ms) if ms > 0 => forward_later(&l, &did, &op, &cid, ms),
                _ => forward(&l, &did, &op, &cid),
            }
            let hold = ctl["dropHoldMs"].as_u64().unwrap_or(120_000);
            tokio::time::sleep(Duration::from_millis(hold)).await;
            gateway()
        }
        _ => {
            forward(&l, &did, &op, &cid);
            rs_answer(c, StatusCode::OK.into_response())
        }
    }
}

/// The PLC-call routes, reaching `plc` and `relays`.
pub fn router(pds: Ctl, plc: Option<Ctl>, relays: Vec<Ctl>) -> Router {
    Router::new()
        .route(REQUEST, post(request_signature))
        .route(SIGN, post(sign))
        .route(SUBMIT, post(submit))
        .with_state(Linked { pds, plc, relays })
}
