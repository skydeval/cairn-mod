//! The PDS stub's record writes under an OAuth session:
//! `com.atproto.repo.putRecord`, `createRecord` and
//! `deleteRecord` (an unpublish), each checked
//! by [`crate::stubs::oauth::resource`] (a DPoP-bound token whose `sub` is
//! the `repo` and whose scope covers `repo:<collection>`), or under a
//! password session (`Bearer` with an access token `createSession` issued
//! for the `repo`, as an app-password client writes).
//!
//! - `putRecord` with `swapRecord`: the write happens only if the record's
//!   CID is that one (`swapRecord: null`: only if there is none); otherwise
//!   `400 InvalidSwap`, and nothing changes. A concurrent change at the PDS
//!   is a `PATCH` of the stub's `records` between the read and the write.
//! - `createRecord`: `400 InvalidRequest` (`Record already exists`) when
//!   the path holds a record.
//! - `deleteRecord` with `swapRecord`: the record is removed only if its CID
//!   is that one, else `400 InvalidSwap`; deleting nothing succeeds.
//!
//! A write stores `{cid, value}` under `records[<uri>]`, where `getRecord`
//! reads it; the CID is the record's own (DAG-CBOR, SHA-256). Each call's
//! log entry carries its body.

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde_json::{Value, json};

use crate::model::record::check_version;
use crate::stubs::oauth::{resource, rs_answer};
use crate::stubs::{Ctl, xrpc_error};

/// `com.atproto.repo.putRecord`.
pub const PUT: &str = "/xrpc/com.atproto.repo.putRecord";
/// `com.atproto.repo.createRecord`.
pub const CREATE: &str = "/xrpc/com.atproto.repo.createRecord";
/// `com.atproto.repo.deleteRecord`.
pub const DELETE: &str = "/xrpc/com.atproto.repo.deleteRecord";

/// Check the call and its input (the refusal to send, otherwise).
fn admit(c: &Ctl, headers: &HeaderMap, path: &str, body: &[u8]) -> Result<Value, Box<Response>> {
    let input = admit_any(c, headers, path, body)?;
    if !input["record"].is_object() {
        return Err(Box::new(rs_answer(c, xrpc_error(400, "InvalidRequest"))));
    }
    Ok(input)
}

/// [`admit`] without the record (a delete has none).
fn admit_any(
    c: &Ctl,
    headers: &HeaderMap,
    path: &str,
    body: &[u8],
) -> Result<Value, Box<Response>> {
    let input = serde_json::from_slice::<Value>(body).unwrap_or(Value::Null);
    c.note(json!({"method": "POST", "path": path, "query": null, "lxm": null, "body": input}));
    let (Some(repo), Some(coll)) = (input["repo"].as_str(), input["collection"].as_str()) else {
        return Err(Box::new(xrpc_error(400, "InvalidRequest")));
    };
    let grant = match password_session(c, headers) {
        Some(did) => json!({"sub": did}),
        None => resource(c, headers, "POST", path, &format!("repo:{coll}"))?,
    };
    if grant["sub"].as_str() != Some(repo) {
        return Err(Box::new(rs_answer(c, xrpc_error(403, "InvalidToken"))));
    }
    Ok(input)
}

/// The account of a password session's `Bearer` access token
/// (`createSession`), if the request carries one.
fn password_session(c: &Ctl, headers: &HeaderMap) -> Option<String> {
    let token = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")?;
    c.state()["accessTokens"][token].as_str().map(str::to_owned)
}

fn written(c: &Ctl, uri: &str, record: &Value) -> Response {
    let Ok(v) = check_version(record, None) else {
        return rs_answer(c, xrpc_error(400, "InvalidRequest"));
    };
    let cid = v.cid.canonical();
    c.update(|s| s["records"][uri] = json!({"cid": cid, "value": record}));
    rs_answer(
        c,
        axum::Json(json!({"uri": uri, "cid": cid, "validationStatus": "valid",
                          "commit": {"cid": "bafyreistubcommit",
                                     "rev": crate::relay::signed_repo::tid_at(chrono::Utc::now())}}))
        .into_response(),
    )
}

async fn put_record(State(c): State<Ctl>, headers: HeaderMap, body: Bytes) -> Response {
    let input = match admit(&c, &headers, PUT, &body) {
        Ok(i) => i,
        Err(r) => return *r,
    };
    let Some(rkey) = input["rkey"].as_str() else {
        return rs_answer(&c, xrpc_error(400, "InvalidRequest"));
    };
    let uri = format!(
        "at://{}/{}/{rkey}",
        input["repo"].as_str().unwrap_or_default(),
        input["collection"].as_str().unwrap_or_default()
    );
    let current = c.state()["records"][&uri]["cid"]
        .as_str()
        .map(str::to_owned);
    if let Some(swap) = input.get("swapRecord") {
        let ok = match swap {
            Value::Null => current.is_none(),
            Value::String(s) => current.as_deref() == Some(s.as_str()),
            _ => false,
        };
        if !ok {
            return rs_answer(&c, xrpc_error(400, "InvalidSwap"));
        }
    }
    written(&c, &uri, &input["record"])
}

async fn create_record(State(c): State<Ctl>, headers: HeaderMap, body: Bytes) -> Response {
    let input = match admit(&c, &headers, CREATE, &body) {
        Ok(i) => i,
        Err(r) => return *r,
    };
    let rkey = input["rkey"].as_str().map_or_else(
        || crate::relay::signed_repo::tid_at(chrono::Utc::now()),
        str::to_owned,
    );
    let uri = format!(
        "at://{}/{}/{rkey}",
        input["repo"].as_str().unwrap_or_default(),
        input["collection"].as_str().unwrap_or_default()
    );
    if c.state()["records"].get(&uri).is_some() {
        return rs_answer(
            &c,
            (
                StatusCode::BAD_REQUEST,
                axum::Json(json!({"error": "InvalidRequest", "message": "Record already exists"})),
            )
                .into_response(),
        );
    }
    written(&c, &uri, &input["record"])
}

async fn delete_record(State(c): State<Ctl>, headers: HeaderMap, body: Bytes) -> Response {
    let input = match admit_any(&c, &headers, DELETE, &body) {
        Ok(i) => i,
        Err(r) => return *r,
    };
    let Some(rkey) = input["rkey"].as_str() else {
        return rs_answer(&c, xrpc_error(400, "InvalidRequest"));
    };
    let uri = format!(
        "at://{}/{}/{rkey}",
        input["repo"].as_str().unwrap_or_default(),
        input["collection"].as_str().unwrap_or_default()
    );
    let current = c.state()["records"][&uri]["cid"]
        .as_str()
        .map(str::to_owned);
    if let Some(Value::String(swap)) = input.get("swapRecord")
        && current.as_deref() != Some(swap.as_str())
    {
        return rs_answer(&c, xrpc_error(400, "InvalidSwap"));
    }
    c.update(|s| {
        if let Some(o) = s["records"].as_object_mut() {
            o.remove(&uri);
        }
    });
    rs_answer(
        &c,
        axum::Json(json!({"commit": {"cid": "bafyreistubcommit",
                                     "rev": crate::relay::signed_repo::tid_at(chrono::Utc::now())}}))
        .into_response(),
    )
}

/// `com.atproto.repo.uploadBlob`, under a session whose scope covers
/// `blob:image/*`: the bytes stored under `blobs[<cid>]`, `{blob}` answered.
async fn upload_blob(State(c): State<Ctl>, headers: HeaderMap, body: Bytes) -> Response {
    c.note(
        json!({"method": "POST", "path": UPLOAD, "query": null, "lxm": null,
                  "body": {"size": body.len()}}),
    );
    if let Err(r) = resource(&c, &headers, "POST", UPLOAD, "blob:image/*") {
        return *r;
    }
    let mime = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_owned();
    let cid = crate::model::labeler::profile::blob_cid(&body);
    {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD.encode(&body);
        c.update(|s| s["blobs"][&cid] = b64.into());
    }
    rs_answer(
        &c,
        axum::Json(
            json!({"blob": {"$type": "blob", "ref": {"$link": cid}, "mimeType": mime,
                                   "size": body.len()}}),
        )
        .into_response(),
    )
}

/// `com.atproto.repo.uploadBlob`.
pub const UPLOAD: &str = "/xrpc/com.atproto.repo.uploadBlob";

/// The write routes.
pub fn router(ctl: Ctl) -> Router {
    Router::new()
        .route(PUT, post(put_record))
        .route(CREATE, post(create_record))
        .route(DELETE, post(delete_record))
        .route(UPLOAD, post(upload_blob))
        .with_state(ctl)
}
