//! The PDS stub's Locus trust link as the proposed contract has it
//! ([`crate::model::labeler::locus`]): who may call, and a managed
//! account's record writes.
//!
//! **Auth** ([`admit`], every trust-link call). The bearer's `iss`, bare or
//! with its fragment, must name a DID in `accountCtl.trusted`, else `403
//! NotRegisteredLabeler`. Then, with `accountCtl.pinnedKey` (a `did:key`)
//! set: the `iss` must be bare (`401 BadJwtIss`), the token must verify
//! under that key (`401 BadJwtSignature`), and a POST's `bodyHash` must be
//! base64url SHA-256 of the body received (`401 BadJwtBodyHash`). Without
//! it: a bare `iss` is `401 BadJwtIss`, and a `bodyHash` that is sent must
//! match. Each call's log entry carries `bodyHashOk`.
//!
//! **Writes**: `putLabelerRecord`, `deleteLabelerRecord`,
//! `uploadLabelerBlob` (`?did=`, the raw image). `403 KeyNotPinned` until
//! a key is pinned; `403 NotManagedByThisCairn` for an account the trusted
//! call did not make (or with `released: true`), unless `managed: true`;
//! `400 CollectionNotAllowed` outside the labeler collections and the two
//! verifier collections (`app.bsky.graph.verification` and
//! `app.nearhorizon.verification.badge`), which any managed account may
//! write unless `accountCtl.verificationWrites` is `false` (a Locus from
//! before they were added: those too are `CollectionNotAllowed`). The
//! labeler collections take `rkey: "self"` only and the verifier
//! collections a TID only; the wrong kind is `400 InvalidRequest` naming
//! the rkey. A put to a verifier collection is checked: a verification
//! against its lexicon, a badge loosely (`$type`, a `subject` DID,
//! `createdAt`, at most 16 KB); a failure is `400 InvalidRecord`. A delete
//! of a missing record succeeds. `400
//! InvalidSwap` (putRecord's status) on a swap that does not hold; an
//! upload that is not a PNG or JPEG by its bytes `400`, one over 1,000,000
//! bytes `413 BlobTooLarge`. A put stores `{cid, value}`
//! under `records[<uri>]` (where `getRecord` reads it); an upload stores
//! the bytes under `blobs[<cid>]` (where `getBlob` reads them).
//! `accountCtl.writeFail` (`{status, error}`) makes every write answer it.

use axum::Router;
use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use proto_blue::crypto::{K256Keypair, Verifier as _, k256_compress_pubkey, parse_multikey};
use serde_json::{Value, json};

use crate::model::labeler::locus::{ALLOWED_COLLECTIONS, body_hash, nsid};
use crate::model::record::check_version;
use crate::stubs::{Ctl, claims_of, lxm_of, param, params};

fn err(status: u16, error: &str) -> Response {
    (
        StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST),
        axum::Json(json!({"error": error, "message": error})),
    )
        .into_response()
}

fn token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

/// Whether the bearer verifies under `did_key`.
fn signed_by(headers: &HeaderMap, did_key: &str) -> bool {
    let Some(p) = token(headers).and_then(|t| crate::auth::jwt::parse(t).ok()) else {
        return false;
    };
    let Some(mk) = did_key
        .strip_prefix("did:key:")
        .and_then(|m| parse_multikey(m).ok())
    else {
        return false;
    };
    k256_compress_pubkey(&mk.key_bytes)
        .ok()
        .and_then(|c| K256Keypair::verifier_from_compressed(&c).ok())
        .and_then(|v| v.verify(&p.signing_input, &p.signature).ok())
        .unwrap_or(false)
}

/// Whether the stub has a pinned key.
pub fn pinned(st: &Value) -> bool {
    st["accountCtl"]["pinnedKey"].is_string()
}

/// The trust-link checks (module docs) of a call with `body` (`None`: a
/// GET); `Err` is the refusal. Logs the call, with `bodyHashOk`.
// A stub: the refusal is the answer, sent as is.
#[allow(clippy::result_large_err)]
pub fn admit(
    c: &Ctl,
    method: &str,
    path: &str,
    headers: &HeaderMap,
    body: Option<&[u8]>,
) -> Result<(), Response> {
    let st = c.state();
    let claims = claims_of(headers).unwrap_or(Value::Null);
    let sent_hash = claims["bodyHash"].as_str().map(str::to_owned);
    let hash_ok = match (body, &sent_hash) {
        (Some(b), Some(h)) => Some(body_hash(b) == *h),
        _ => None,
    };
    c.record_with(method, path, None, headers, json!({"bodyHashOk": hash_ok}));
    let iss = claims["iss"].as_str().unwrap_or_default();
    let bare = iss.split('#').next().unwrap_or_default();
    let registered = st["accountCtl"]["trusted"]
        .as_array()
        .is_some_and(|t| t.iter().any(|d| d.as_str() == Some(bare)));
    if !registered {
        return Err(err(403, "NotRegisteredLabeler"));
    }
    match st["accountCtl"]["pinnedKey"].as_str() {
        Some(key) => {
            if iss.contains('#') {
                return Err(err(401, "BadJwtIss"));
            }
            if !signed_by(headers, key) {
                return Err(err(401, "BadJwtSignature"));
            }
            if body.is_some() && hash_ok != Some(true) {
                return Err(err(401, "BadJwtBodyHash"));
            }
        }
        None => {
            if !iss.contains('#') {
                return Err(err(401, "BadJwtIss"));
            }
            if hash_ok == Some(false) {
                return Err(err(401, "BadJwtBodyHash"));
            }
        }
    }
    Ok(())
}

/// The checks of a write: the API, the method, the auth, the pinned key,
/// a scripted failure, the account and the collection.
#[allow(clippy::result_large_err)]
fn write_admit(
    c: &Ctl,
    path: &str,
    lxm: &str,
    headers: &HeaderMap,
    body: &[u8],
    did: &str,
    collection: Option<&str>,
) -> Result<(), Response> {
    let st = c.state();
    if st["accountCtl"]["locusApi"].as_bool() == Some(false) {
        c.record_with("POST", path, None, headers, json!({}));
        return Err(err(501, "MethodNotImplemented"));
    }
    if lxm_of(headers).as_deref() != Some(lxm) {
        c.record_with("POST", path, None, headers, json!({}));
        return Err(err(401, "BadJwtLexiconMethod"));
    }
    if !pinned(&st) {
        c.record_with("POST", path, None, headers, json!({}));
        return Err(err(403, "KeyNotPinned"));
    }
    admit(c, "POST", path, headers, Some(body))?;
    if let Some(f) = st["accountCtl"]["writeFail"].as_object() {
        return Err(err(
            u16::try_from(f.get("status").and_then(Value::as_u64).unwrap_or(500)).unwrap_or(500),
            f.get("error")
                .and_then(Value::as_str)
                .unwrap_or("StubFailure"),
        ));
    }
    let a = &st["accounts"][did];
    let managed =
        a.is_object() && (a["via"] == "trusted" || a["managed"] == true) && a["released"] != true;
    if !managed {
        return Err(err(403, "NotManagedByThisCairn"));
    }
    if let Some(coll) = collection
        && !ALLOWED_COLLECTIONS.contains(&coll)
        && !(VERIFIER_COLLECTIONS.contains(&coll) && verifier_writes(&st))
    {
        return Err(err(400, "CollectionNotAllowed"));
    }
    Ok(())
}

/// The collections written at caller-chosen TID rkeys.
pub const VERIFIER_COLLECTIONS: [&str; 2] = crate::model::labeler::locus::VERIFIER_COLLECTIONS;

/// The stock verification record collection.
pub const VERIFICATION: &str = VERIFIER_COLLECTIONS[0];

/// The badge record collection.
pub const BADGE: &str = VERIFIER_COLLECTIONS[1];

/// The largest badge record the loose check takes.
pub const MAX_BADGE_BYTES: usize = 16 * 1024;

/// Whether this Locus writes the verifier collections: every Locus since the
/// change, unless `accountCtl.verificationWrites` is `false` (one from
/// before it).
fn verifier_writes(st: &Value) -> bool {
    st["accountCtl"]["verificationWrites"].as_bool() != Some(false)
}

/// The record checks of a verifier collection: a verification against its
/// lexicon (`subject` a DID, `handle` a handle, `displayName` a string,
/// `createdAt` a datetime); a badge loosely (`$type`, a `subject` DID,
/// `createdAt`, at most 16 KB). Other collections are not checked here.
fn record_ok(coll: &str, record: &Value) -> bool {
    use proto_blue::syntax::{Datetime, Did, Handle};
    let s = |k: &str| record.get(k).and_then(Value::as_str);
    let did = s("subject").is_some_and(|d| Did::new(d).is_ok());
    let at = s("createdAt").is_some_and(|t| Datetime::new(t).is_ok());
    match coll {
        VERIFICATION => {
            did && at
                && s("handle").is_some_and(|h| Handle::new(h).is_ok())
                && s("displayName").is_some()
        }
        BADGE => {
            did && at
                && s("$type") == Some(BADGE)
                && serde_json::to_vec(record).is_ok_and(|b| b.len() <= MAX_BADGE_BYTES)
        }
        _ => true,
    }
}

/// Whether `rkey` is a TID: 13 characters of `234567a-z`, the first one of
/// `234567a-j` (its top bit clear).
pub fn is_tid(rkey: &str) -> bool {
    let b = rkey.as_bytes();
    b.len() == 13
        && b.iter().all(|c| matches!(c, b'2'..=b'7' | b'a'..=b'z'))
        && matches!(b[0], b'2'..=b'7' | b'a'..=b'j')
}

/// The rkey a write names: `self` for the labeler collections, a TID for
/// the verifier collections; `Err` is `400 InvalidRequest` naming the rkey.
#[allow(clippy::result_large_err)]
fn rkey_of(coll: &str, input: &Value) -> Result<String, Response> {
    let rkey = input["rkey"].as_str().unwrap_or_default();
    let ok = if VERIFIER_COLLECTIONS.contains(&coll) {
        is_tid(rkey)
    } else {
        rkey == "self"
    };
    if ok {
        Ok(rkey.to_owned())
    } else {
        Err((
            StatusCode::BAD_REQUEST,
            axum::Json(json!({"error": "InvalidRequest",
                              "message": format!("rkey not allowed: {rkey}")})),
        )
            .into_response())
    }
}

fn swap_holds(current: Option<&str>, swap: Option<&Value>) -> bool {
    match swap {
        None => true,
        Some(Value::Null) => current.is_none(),
        Some(Value::String(s)) => current == Some(s.as_str()),
        Some(_) => false,
    }
}

async fn put_record(State(c): State<Ctl>, headers: HeaderMap, body: Bytes) -> Response {
    let path = format!("/xrpc/{}", nsid::PUT_LABELER_RECORD);
    let input: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let did = input["did"].as_str().unwrap_or_default();
    let coll = input["collection"].as_str().unwrap_or_default();
    if let Err(r) = write_admit(
        &c,
        &path,
        nsid::PUT_LABELER_RECORD,
        &headers,
        &body,
        did,
        Some(coll),
    ) {
        return r;
    }
    let rkey = match rkey_of(coll, &input) {
        Ok(r) => r,
        Err(r) => return r,
    };
    if !input["record"].is_object() {
        return err(400, "InvalidRequest");
    }
    if !record_ok(coll, &input["record"]) {
        return err(400, "InvalidRecord");
    }
    let uri = format!("at://{did}/{coll}/{rkey}");
    let current = c.state()["records"][&uri]["cid"]
        .as_str()
        .map(str::to_owned);
    if !swap_holds(current.as_deref(), input.get("swapRecord")) {
        return err(400, "InvalidSwap");
    }
    let Ok(v) = check_version(&input["record"], None) else {
        return err(400, "InvalidRecord");
    };
    let cid = v.cid.canonical();
    c.update(|s| s["records"][&uri] = json!({"cid": cid, "value": input["record"]}));
    axum::Json(json!({"uri": uri, "cid": cid})).into_response()
}

async fn delete_record(State(c): State<Ctl>, headers: HeaderMap, body: Bytes) -> Response {
    let path = format!("/xrpc/{}", nsid::DELETE_LABELER_RECORD);
    let input: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let did = input["did"].as_str().unwrap_or_default();
    let coll = input["collection"].as_str().unwrap_or_default();
    if let Err(r) = write_admit(
        &c,
        &path,
        nsid::DELETE_LABELER_RECORD,
        &headers,
        &body,
        did,
        Some(coll),
    ) {
        return r;
    }
    let rkey = match rkey_of(coll, &input) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let uri = format!("at://{did}/{coll}/{rkey}");
    let current = c.state()["records"][&uri]["cid"]
        .as_str()
        .map(str::to_owned);
    if current.is_some() && !swap_holds(current.as_deref(), input.get("swapRecord")) {
        return err(400, "InvalidSwap");
    }
    c.update(|s| {
        if let Some(o) = s["records"].as_object_mut() {
            o.remove(&uri);
        }
    });
    axum::Json(json!({})).into_response()
}

async fn upload_blob(
    State(c): State<Ctl>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
    body: Bytes,
) -> Response {
    let path = format!("/xrpc/{}", nsid::UPLOAD_LABELER_BLOB);
    let p = params(q.as_deref());
    let did = param(&p, "did").unwrap_or_default().to_owned();
    if let Err(r) = write_admit(
        &c,
        &path,
        nsid::UPLOAD_LABELER_BLOB,
        &headers,
        &body,
        &did,
        None,
    ) {
        return r;
    }
    if body.len() > 1_000_000 {
        return err(413, "BlobTooLarge");
    }
    let Some(mime) = crate::model::labeler::profile::sniff(&body) else {
        return err(400, "InvalidRequest");
    };
    let cid = crate::model::labeler::profile::blob_cid(&body);
    c.update(|s| s["blobs"][&cid] = STANDARD.encode(&body).into());
    axum::Json(
        json!({"blob": {"$type": "blob", "ref": {"$link": cid}, "mimeType": mime,
                               "size": body.len()}}),
    )
    .into_response()
}

/// The write routes.
pub fn router(ctl: Ctl) -> Router {
    Router::new()
        .route(
            &format!("/xrpc/{}", nsid::PUT_LABELER_RECORD),
            post(put_record),
        )
        .route(
            &format!("/xrpc/{}", nsid::DELETE_LABELER_RECORD),
            post(delete_record),
        )
        .route(
            &format!("/xrpc/{}", nsid::UPLOAD_LABELER_BLOB),
            post(upload_blob),
        )
        .with_state(ctl)
}
