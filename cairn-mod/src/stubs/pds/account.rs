//! The PDS stub's account creation (wizard step 3,
//! [`crate::model::labeler::account`]):
//!
//! - `com.atproto.server.createAccount`: the bearer is the DID proof (an
//!   ES256K JWT whose `iss` is the body's `did` and `lxm` `createAccount`,
//!   with a `jti`; the signature is not checked); `400 InvalidInviteCode`
//!   without an invite code while `accountCtl.inviteRequired`;
//!   `400 AlreadyExists` for a DID that has an account here.
//! - `app.nearhorizon.locus.getLabelerAccess` and `createLabelerAccount`:
//!   the trusted path. The bearer's `iss` (bare, or `#atproto_labeler`) must
//!   be in `accountCtl.trusted`, else `403 NotRegisteredLabeler`; the
//!   create's body `didProof` must be a DID proof for the body's `did`, else
//!   `401 InvalidDidProof`. With `accountCtl.locusApi: false` both answer
//!   `501 MethodNotImplemented` (another PDS). The create answers the
//!   PDS's `signingKey`.
//! - `com.atproto.identity.getRecommendedDidCredentials`,
//!   `com.atproto.server.activateAccount` (sets `active`) and
//!   `createSession` (handle and password), under the access token a create
//!   or sign-in issued.
//!
//! `accountCtl.cap` caps the trusted creations (the probe answers `{cap,
//! used}`; past it, `403 LabelerAccountCapReached`).
//! `accountCtl.create`, `.trustedCreate`, `.credentials` and `.activate`,
//! when set to `{status, error, message}`, make that call answer it.
//! Accounts are kept under `accounts[<did>]` (`{handle, email, active,
//! password, via}`) and access tokens under `accessTokens[<token>]`.
//! `accountCtl.repoKey` is the signing key answered (a fixed `did:key` by
//! default).

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};

use crate::stubs::{Ctl, claims_of};

const CREATE: &str = "/xrpc/com.atproto.server.createAccount";
const ACCESS: &str = "/xrpc/app.nearhorizon.locus.getLabelerAccess";
const TRUSTED: &str = "/xrpc/app.nearhorizon.locus.createLabelerAccount";
const TRUSTED_DELETE: &str = "/xrpc/app.nearhorizon.locus.deleteLabelerAccount";
const CREDENTIALS: &str = "/xrpc/com.atproto.identity.getRecommendedDidCredentials";
const ACTIVATE: &str = "/xrpc/com.atproto.server.activateAccount";
const SESSION: &str = "/xrpc/com.atproto.server.createSession";

/// The signing key answered by default.
pub fn default_repo_key() -> String {
    crate::auth::key::SigningKey::from_bytes([11; 32]).did_key()
}

fn err(status: u16, error: &str, message: &str) -> Response {
    (
        StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST),
        axum::Json(json!({"error": error, "message": message})),
    )
        .into_response()
}

fn scripted(st: &Value, k: &str) -> Option<Response> {
    let e = &st["accountCtl"][k];
    e.is_object().then(|| {
        err(
            u16::try_from(e["status"].as_u64().unwrap_or(400)).unwrap_or(400),
            e["error"].as_str().unwrap_or("StubFailure"),
            e["message"].as_str().unwrap_or(""),
        )
    })
}

fn locus_api(st: &Value) -> bool {
    st["accountCtl"]["locusApi"].as_bool().unwrap_or(true)
}

fn repo_key(st: &Value) -> String {
    st["accountCtl"]["repoKey"]
        .as_str()
        .map_or_else(default_repo_key, str::to_owned)
}

/// The claims and header `alg` of a JWT.
fn jwt_parts(token: &str) -> Option<(Value, Value)> {
    let mut it = token.split('.');
    let h = URL_SAFE_NO_PAD.decode(it.next()?).ok()?;
    let p = URL_SAFE_NO_PAD.decode(it.next()?).ok()?;
    it.next().filter(|s| !s.is_empty())?;
    Some((
        serde_json::from_slice(&h).ok()?,
        serde_json::from_slice(&p).ok()?,
    ))
}

/// Whether `token` is a DID proof for `did`.
fn proof_ok(token: Option<&str>, did: &str) -> bool {
    let Some((h, c)) = token.and_then(jwt_parts) else {
        return false;
    };
    h["alg"] == "ES256K"
        && c["iss"] == did
        && c["lxm"] == "com.atproto.server.createAccount"
        && c["jti"].as_str().is_some_and(|j| !j.is_empty())
        && c["exp"].as_i64().is_some()
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

/// The DID a trusted call's bearer names, when it is registered.
fn registered(st: &Value, headers: &HeaderMap) -> bool {
    let iss = claims_of(headers)
        .and_then(|c| c["iss"].as_str().map(str::to_owned))
        .unwrap_or_default();
    let bare = iss.split('#').next().unwrap_or_default().to_owned();
    st["accountCtl"]["trusted"]
        .as_array()
        .is_some_and(|t| t.iter().any(|d| d.as_str() == Some(bare.as_str())))
}

/// The stub's own origin, from the request's `Host`.
fn origin(headers: &HeaderMap) -> String {
    let host = headers
        .get(axum::http::header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("127.0.0.1");
    format!("http://{host}")
}

/// Open the account and answer its session (`endpoint` the trusted
/// answer's `pdsEndpoint`).
fn open(c: &Ctl, input: &Value, via: &str, endpoint: &str) -> Response {
    let did = input["did"].as_str().unwrap_or_default().to_owned();
    if c.state()["accounts"][&did].is_object() {
        return err(400, "AlreadyExists", "This DID already has an account here");
    }
    let token = format!(
        "stub-access-{}",
        hex::encode(proto_blue::crypto::random_bytes(12))
    );
    let key = repo_key(&c.state());
    c.update(|s| {
        s["accounts"][&did] = json!({"handle": input["handle"], "email": input["email"],
                                     "password": input["password"], "active": false, "via": via});
        s["accessTokens"][&token] = did.clone().into();
    });
    let mut out = json!({"did": did, "handle": input["handle"], "accessJwt": token,
                         "refreshJwt": format!("{token}-refresh")});
    if via == "trusted" {
        out["signingKey"] = key.into();
        out["pdsEndpoint"] = endpoint.into();
    }
    axum::Json(out).into_response()
}

async fn create_account(State(c): State<Ctl>, headers: HeaderMap, body: Bytes) -> Response {
    c.record_with("POST", CREATE, None, &headers, json!({}));
    let st = c.state();
    let input: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let did = input["did"].as_str().unwrap_or_default();
    if !proof_ok(bearer(&headers), did) {
        return err(401, "InvalidToken", "Bad service auth");
    }
    if let Some(r) = scripted(&st, "create") {
        return r;
    }
    let invite = input["inviteCode"].as_str().unwrap_or_default();
    if st["accountCtl"]["inviteRequired"].as_bool() == Some(true) && invite.is_empty() {
        return err(400, "InvalidInviteCode", "No invite code provided");
    }
    open(&c, &input, "createAccount", "")
}

async fn labeler_access(State(c): State<Ctl>, headers: HeaderMap) -> Response {
    c.record_with("GET", ACCESS, None, &headers, json!({}));
    let st = c.state();
    if !locus_api(&st) {
        return err(501, "MethodNotImplemented", "Method Not Implemented");
    }
    if !registered(&st, &headers) {
        return err(
            403,
            "NotRegisteredLabeler",
            "This labeler is not registered here",
        );
    }
    let domains = st["accountCtl"]["handleDomains"].clone();
    let mut out = json!({"registered": true,
                         "handleDomains": if domains.is_array() { domains } else { json!([]) }});
    if let Some(cap) = st["accountCtl"]["cap"].as_u64() {
        out["cap"] = cap.into();
        out["used"] = trusted_used(&st).into();
    }
    axum::Json(out).into_response()
}

/// The accounts made by the trusted call.
fn trusted_used(st: &Value) -> u64 {
    st["accounts"].as_object().map_or(0, |a| {
        a.values().filter(|v| v["via"] == "trusted").count() as u64
    })
}

async fn trusted_create(State(c): State<Ctl>, headers: HeaderMap, body: Bytes) -> Response {
    c.record_with("POST", TRUSTED, None, &headers, json!({}));
    let st = c.state();
    if !locus_api(&st) {
        return err(501, "MethodNotImplemented", "Method Not Implemented");
    }
    if crate::stubs::lxm_of(&headers).as_deref()
        != Some("app.nearhorizon.locus.createLabelerAccount")
    {
        return err(401, "BadJwtLexiconMethod", "Wrong lxm");
    }
    if !registered(&st, &headers) {
        return err(
            403,
            "NotRegisteredLabeler",
            "This labeler is not registered here",
        );
    }
    if let Some(r) = scripted(&st, "trustedCreate") {
        return r;
    }
    if st["accountCtl"]["cap"]
        .as_u64()
        .is_some_and(|cap| trusted_used(&st) >= cap)
    {
        return err(
            403,
            "LabelerAccountCapReached",
            "This cairn has used its labeler accounts",
        );
    }
    let input: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let did = input["did"].as_str().unwrap_or_default();
    if !proof_ok(input["didProof"].as_str(), did) {
        return err(401, "InvalidDidProof", "The didProof does not verify");
    }
    open(&c, &input, "trusted", &origin(&headers))
}

/// `deleteLabelerAccount` (the trusted path): `501` without the Locus API,
/// `401 BadJwtLexiconMethod` for another `lxm`, `403 NotRegisteredLabeler`,
/// `accountCtl.trustedDelete` when scripted, `404 AccountNotFound` for no
/// account, `403 NotCreatedByThisCairn` for one the trusted call did not
/// make; else the account is removed (`200 {}`).
async fn trusted_delete(State(c): State<Ctl>, headers: HeaderMap, body: Bytes) -> Response {
    c.record_with("POST", TRUSTED_DELETE, None, &headers, json!({}));
    let st = c.state();
    if !locus_api(&st) {
        return err(501, "MethodNotImplemented", "Method Not Implemented");
    }
    if crate::stubs::lxm_of(&headers).as_deref()
        != Some("app.nearhorizon.locus.deleteLabelerAccount")
    {
        return err(401, "BadJwtLexiconMethod", "Wrong lxm");
    }
    if !registered(&st, &headers) {
        return err(
            403,
            "NotRegisteredLabeler",
            "This labeler is not registered here",
        );
    }
    if let Some(r) = scripted(&st, "trustedDelete") {
        return r;
    }
    let input: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let did = input["did"].as_str().unwrap_or_default().to_owned();
    let account = &st["accounts"][&did];
    if !account.is_object() {
        return err(404, "AccountNotFound", "No such account");
    }
    if account["via"] != "trusted" {
        return err(
            403,
            "NotCreatedByThisCairn",
            "This account was not created by this cairn",
        );
    }
    c.update(|s| {
        if let Some(a) = s["accounts"].as_object_mut() {
            a.remove(&did);
        }
    });
    axum::Json(json!({})).into_response()
}

/// The DID the bearer's access token belongs to.
fn session(c: &Ctl, headers: &HeaderMap) -> Option<String> {
    let token = bearer(headers)?;
    c.state()["accessTokens"][token].as_str().map(str::to_owned)
}

async fn credentials(State(c): State<Ctl>, headers: HeaderMap) -> Response {
    c.record("GET", CREDENTIALS, None, &headers);
    let Some(did) = session(&c, &headers) else {
        return err(401, "AuthRequired", "Authentication Required");
    };
    let st = c.state();
    if let Some(r) = scripted(&st, "credentials") {
        return r;
    }
    axum::Json(json!({"rotationKeys": [],
                      "alsoKnownAs": [format!("at://{}", st["accounts"][&did]["handle"].as_str().unwrap_or_default())],
                      "verificationMethods": {"atproto": repo_key(&st)},
                      "services": {"atproto_pds": {"type": "AtprotoPersonalDataServer",
                                                   "endpoint": "https://pds.example"}}}))
    .into_response()
}

async fn activate(State(c): State<Ctl>, headers: HeaderMap) -> Response {
    c.record("POST", ACTIVATE, None, &headers);
    let Some(did) = session(&c, &headers) else {
        return err(401, "AuthRequired", "Authentication Required");
    };
    if let Some(r) = scripted(&c.state(), "activate") {
        return r;
    }
    c.update(|s| s["accounts"][&did]["active"] = true.into());
    StatusCode::OK.into_response()
}

async fn create_session(State(c): State<Ctl>, headers: HeaderMap, body: Bytes) -> Response {
    c.record("POST", SESSION, None, &headers);
    let input: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let st = c.state();
    let found = st["accounts"].as_object().and_then(|a| {
        a.iter()
            .find(|(_, v)| v["handle"] == input["identifier"] && v["password"] == input["password"])
            .map(|(d, _)| d.clone())
    });
    let Some(did) = found else {
        return err(
            401,
            "AuthenticationRequired",
            "Invalid identifier or password",
        );
    };
    let token = format!(
        "stub-access-{}",
        hex::encode(proto_blue::crypto::random_bytes(12))
    );
    c.update(|s| s["accessTokens"][&token] = did.clone().into());
    axum::Json(
        json!({"did": did, "accessJwt": token, "refreshJwt": format!("{token}-refresh"),
                      "active": st["accounts"][&did]["active"]}),
    )
    .into_response()
}

/// The account routes.
pub fn router(ctl: Ctl) -> Router {
    Router::new()
        .route(CREATE, post(create_account))
        .route(ACCESS, get(labeler_access))
        .route(TRUSTED, post(trusted_create))
        .route(TRUSTED_DELETE, post(trusted_delete))
        .route(CREDENTIALS, get(credentials))
        .route(ACTIVATE, post(activate))
        .route(SESSION, post(create_session))
        .with_state(ctl)
}
