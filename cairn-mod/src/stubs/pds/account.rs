//! The PDS stub's account creation (wizard step 3,
//! [`crate::model::labeler::account`]):
//!
//! - `com.atproto.server.createAccount`: the bearer is the DID proof (an
//!   ES256K JWT whose `iss` is the body's `did` and `lxm` `createAccount`,
//!   with a `jti`; the signature is not checked); `400 InvalidInviteCode`
//!   without an invite code while `accountCtl.inviteRequired`;
//!   `400 AlreadyExists` "Repo already exists" for a DID that has an
//!   account here, whose deletion is still running (`repos[did].deleting`)
//!   or whose repo is taken down, suspended or deactivated (as a Locus
//!   answers: no more specific error). A deleted repo (`repos[did].deleted`,
//!   which `deleteLabelerAccount` sets) is free again: the create is a fresh
//!   account, and its repo entry is dropped.
//! - `app.nearhorizon.locus.getLabelerAccess` and `createLabelerAccount`:
//!   the trusted path, authed as [`super::locus::admit`] says (the pinned
//!   key or, before pinning, the label key's `#atproto_labeler` form); the
//!   create's body `didProof` must be a DID proof for the body's `did`, else
//!   `401 InvalidDidProof`. With `accountCtl.locusApi: false` both answer
//!   `501 MethodNotImplemented` (another PDS). The create answers the
//!   PDS's `signingKey`.
//! - `com.atproto.identity.getRecommendedDidCredentials`,
//!   `com.atproto.server.activateAccount` (sets `active`) and
//!   `createSession` (handle or DID, and password), under the access token a
//!   create or sign-in issued; `refreshSession` with the refresh token
//!   (`<access>-refresh`) answers a new pair and retires the old access
//!   token. The access token is also a password session's token for the
//!   record writes ([`super::write`]).
//!
//! `accountCtl.cap` caps the trusted creations, every one ever made
//! counting (`trustedCreated`, deleted accounts included); the probe
//! answers `{cap, used}`; past it, `403 LabelerAccountCapReached`.
//! `accountCtl.docAtActivate` names a URL the activation reads first (the
//! account's DID document), kept as `accounts[did].docAtActivate`.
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

use crate::stubs::Ctl;

const CREATE: &str = "/xrpc/com.atproto.server.createAccount";
const ACCESS: &str = "/xrpc/app.nearhorizon.locus.getLabelerAccess";
const TRUSTED: &str = "/xrpc/app.nearhorizon.locus.createLabelerAccount";
const TRUSTED_DELETE: &str = "/xrpc/app.nearhorizon.locus.deleteLabelerAccount";
const CREDENTIALS: &str = "/xrpc/com.atproto.identity.getRecommendedDidCredentials";
const ACTIVATE: &str = "/xrpc/com.atproto.server.activateAccount";
const SESSION: &str = "/xrpc/com.atproto.server.createSession";
const REFRESH: &str = "/xrpc/com.atproto.server.refreshSession";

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
    let st = c.state();
    let repo = &st["repos"][&did];
    // As a Locus answers: a DID with an account here, one whose deletion
    // job is still running (`repos[did].deleting`), or one taken down,
    // suspended or deactivated is `AlreadyExists`, with no more specific
    // error. A deleted repo (`repos[did].deleted`) is free again: the create
    // is a fresh account.
    let held = matches!(super::account_state(&st, &did), "takendown" | "deactivated")
        || repo["status"].as_str() == Some("suspended");
    if st["accounts"][&did].is_object() || repo["deleting"].as_bool() == Some(true) || held {
        return err(400, "AlreadyExists", "Repo already exists");
    }
    let token = format!(
        "stub-access-{}",
        hex::encode(proto_blue::crypto::random_bytes(12))
    );
    let key = repo_key(&st);
    c.update(|s| {
        s["accounts"][&did] = json!({"handle": input["handle"], "email": input["email"],
                                     "password": input["password"], "active": false, "via": via});
        s["accessTokens"][&token] = did.clone().into();
        if let Some(r) = s["repos"].as_object_mut() {
            r.remove(&did);
        }
        if via == "trusted" {
            // Every trusted create counts against the cap, deleted ones too.
            s["trustedCreated"] = (s["trustedCreated"].as_u64().unwrap_or(0) + 1).into();
        }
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
    let st = c.state();
    if !locus_api(&st) {
        c.record_with("GET", ACCESS, None, &headers, json!({}));
        return err(501, "MethodNotImplemented", "Method Not Implemented");
    }
    if let Err(r) = super::locus::admit(&c, "GET", ACCESS, &headers, None) {
        return r;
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

/// The accounts the trusted call ever made, deleted ones included (as a
/// Locus counts its cap).
fn trusted_used(st: &Value) -> u64 {
    st["trustedCreated"].as_u64().unwrap_or(0)
}

async fn trusted_create(State(c): State<Ctl>, headers: HeaderMap, body: Bytes) -> Response {
    let st = c.state();
    if !locus_api(&st) {
        c.record_with("POST", TRUSTED, None, &headers, json!({}));
        return err(501, "MethodNotImplemented", "Method Not Implemented");
    }
    if crate::stubs::lxm_of(&headers).as_deref()
        != Some("app.nearhorizon.locus.createLabelerAccount")
    {
        c.record_with("POST", TRUSTED, None, &headers, json!({}));
        return err(401, "BadJwtLexiconMethod", "Wrong lxm");
    }
    if let Err(r) = super::locus::admit(&c, "POST", TRUSTED, &headers, Some(&body)) {
        return r;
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
    let st = c.state();
    if !locus_api(&st) {
        c.record_with("POST", TRUSTED_DELETE, None, &headers, json!({}));
        return err(501, "MethodNotImplemented", "Method Not Implemented");
    }
    if crate::stubs::lxm_of(&headers).as_deref()
        != Some("app.nearhorizon.locus.deleteLabelerAccount")
    {
        c.record_with("POST", TRUSTED_DELETE, None, &headers, json!({}));
        return err(401, "BadJwtLexiconMethod", "Wrong lxm");
    }
    if let Err(r) = super::locus::admit(&c, "POST", TRUSTED_DELETE, &headers, Some(&body)) {
        return r;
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
        // Its repo is gone: `getRepoStatus` answers `RepoNotFound`.
        s["repos"][&did] = json!({"deleted": true});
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
    // `accountCtl.docAtActivate`: the URL of the account's DID document, read
    // as activation runs and kept as `accounts[did].docAtActivate` (a test
    // sees what the document named when the PDS activated the repo).
    if let Some(url) = c.state()["accountCtl"]["docAtActivate"]
        .as_str()
        .map(str::to_owned)
    {
        let doc = match reqwest::get(&url).await {
            Ok(r) => {
                serde_json::from_str(&r.text().await.unwrap_or_default()).unwrap_or(Value::Null)
            }
            Err(_) => Value::Null,
        };
        c.update(|s| s["accounts"][&did]["docAtActivate"] = doc);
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
            .find(|(d, v)| {
                (v["handle"] == input["identifier"] || input["identifier"].as_str() == Some(d))
                    && v["password"] == input["password"]
            })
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
        json!({"did": did, "handle": st["accounts"][&did]["handle"], "accessJwt": token,
               "refreshJwt": format!("{token}-refresh"),
               "active": st["accounts"][&did]["active"]}),
    )
    .into_response()
}

/// `refreshSession`: the bearer is a refresh token a session issued
/// (`<access>-refresh`); the old access token stops working and a new pair
/// is answered. `accountCtl.refresh`, when scripted, answers instead.
async fn refresh_session(State(c): State<Ctl>, headers: HeaderMap) -> Response {
    c.record("POST", REFRESH, None, &headers);
    let st = c.state();
    if let Some(r) = scripted(&st, "refresh") {
        return r;
    }
    let Some(old) = bearer(&headers).and_then(|t| t.strip_suffix("-refresh")) else {
        return err(401, "InvalidToken", "Token could not be verified");
    };
    let Some(did) = st["accessTokens"][old].as_str().map(str::to_owned) else {
        return err(400, "ExpiredToken", "Token has expired");
    };
    let token = format!(
        "stub-access-{}",
        hex::encode(proto_blue::crypto::random_bytes(12))
    );
    c.update(|s| {
        if let Some(t) = s["accessTokens"].as_object_mut() {
            t.remove(old);
        }
        s["accessTokens"][&token] = did.clone().into();
    });
    axum::Json(
        json!({"did": did, "handle": st["accounts"][&did]["handle"], "accessJwt": token,
               "refreshJwt": format!("{token}-refresh")}),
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
        .route(REFRESH, post(refresh_session))
        .with_state(ctl)
}
