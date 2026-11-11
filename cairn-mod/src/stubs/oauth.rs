//! The PDS stub as an atproto OAuth authorization server and resource
//! server ( prerequisite P2; publish session and
//! request form; `design.md` sign-in): enough of atproto
//! OAuth for cairn's own client ([`crate::ui::oauth`]) to run end to end.
//!
//! The stub is its own authorization server, as a PDS without an entryway
//! is. Routes (the issuer is `oauth.issuer`, or `http://<Host>` when null):
//!
//! - `GET /.well-known/oauth-protected-resource` and `GET
//!   /.well-known/oauth-authorization-server` (PAR required, `S256` only,
//!   `private_key_jwt` with ES256, DPoP with ES256, the `iss` response
//!   parameter, `revocation_endpoint`);
//! - `POST /oauth/par`: client authentication, DPoP, `response_type=code`,
//!   a PKCE `S256` challenge, `state`, a `redirect_uri` the client metadata
//!   lists, and a `scope` that includes `atproto` and asks only for scopes
//!   the client metadata declares (`invalid_scope` otherwise);
//! - `GET /oauth/authorize?client_id&request_uri`: the account "signs in"
//!   and approves at once (a `303` to the redirect URI with `code`, `state`
//!   and `iss`), or, with `oauth.interactive`, shows a page whose Approve and
//!   Deny buttons `POST /oauth/authorize`;
//! - `POST /oauth/token`: `authorization_code` (the code once, the PAR's
//!   DPoP key, the PKCE verifier, the same `redirect_uri`) and
//!   `refresh_token` (rotated); DPoP-bound tokens, `token_type` `DPoP`,
//!   `sub` and the granted `scope`;
//! - `POST /oauth/revoke` (RFC 7009): client authentication; a refresh
//!   token's revocation also revokes the access tokens issued with it. Every
//!   revocation is recorded in `revocations` (`{at, hint, kind, sub,
//!   clientId}`; `kind` is `access`, `refresh` or `unknown`).
//!
//! Every DPoP proof is checked (ES256 over its own `jwk`, `htm`, `htu`,
//! `iat` within 5 minutes, a fresh `jti`, and the server nonce: a proof
//! without it is answered `use_dpop_nonce` with a `DPoP-Nonce` header, as
//! the reference server does). The nonce check runs before client
//! authentication, so a client that retries with the nonce may resend the
//! same assertion. A client assertion is checked against the client's JWKS
//! (`iss` = `sub` = `client_id`, `aud` the issuer, unexpired, a fresh
//! `jti`).
//!
//! **Controls** (`oauth` in the PDS stub's state):
//!
//! ```json
//! {"issuer": null, "approve": true, "interactive": false, "signInAs": null,
//!  "refuseScopes": [], "refuseAt": "par", "clients": {}, "requireNonce": true,
//!  "accessTtlS": 900, "codeTtlS": 300}
//! ```
//!
//! - `approve: false`: the authorization answers `error=access_denied`;
//! - `signInAs`: the DID the account signs in as (default: the PAR's
//!   `login_hint`), for a token answer whose `sub` is another account;
//! - `refuseScopes`, e.g. `["identity:*"]`: a server that does not grant
//!   them; with `refuseAt: "par"` the PAR asking for one is `400
//!   invalid_scope`, with `"token"` the token answer's `scope` leaves them
//!   out;
//! - `clients`: client metadata by `client_id` (with `jwks` inline); a
//!   client not listed is fetched from its `client_id` URL (and its
//!   `jwks_uri`), as a real server does.
//!
//! The flows and tokens live under `oauthGrants` (`par`, `codes`, `access`,
//! `refresh`, `nonce`), so a `PATCH` of `oauth` keeps them. verification reads
//! the token values there to grep cairn's database, logs and files for
//! them, and `access[<token>].revoked` to see that each was revoked.
//!
//! **Resource server.** [`resource`] checks a PDS call made with `Authorization:
//! DPoP <token>`: the proof (with `ath`, the server nonce: `401` with
//! `WWW-Authenticate: DPoP error="use_dpop_nonce"` otherwise), a known,
//! unrevoked, unexpired token bound to the proof's key, and the scope the
//! call needs (`repo:<collection>` for a write, `identity:*` for the PLC
//! calls; `403 InsufficientScope` otherwise).

use axum::Router;
use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{Signature, VerifyingKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{Ctl, param, params};

/// The PAR endpoint's path.
pub const PAR_PATH: &str = "/oauth/par";
/// The authorization endpoint's path.
pub const AUTHORIZE_PATH: &str = "/oauth/authorize";
/// The token endpoint's path.
pub const TOKEN_PATH: &str = "/oauth/token";
/// The revocation endpoint's path.
pub const REVOKE_PATH: &str = "/oauth/revoke";

const JWT_BEARER: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const PROOF_SKEW_S: i64 = 300;

/// The `oauth` controls' starting values.
pub fn initial() -> Value {
    json!({"issuer": null, "approve": true, "interactive": false, "signInAs": null,
           "refuseScopes": [], "refuseAt": "par", "clients": {}, "requireNonce": true,
           "accessTtlS": 900, "codeTtlS": 300})
}

/// The flows' and tokens' starting store.
pub fn initial_grants() -> Value {
    json!({"par": {}, "codes": {}, "access": {}, "refresh": {}, "jtis": [],
           "nonce": random(16)})
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn random(n: usize) -> String {
    b64(&proto_blue::crypto::random_bytes(n))
}

fn epoch_s() -> i64 {
    chrono::Utc::now().timestamp()
}

/// The issuer (and resource origin): `oauth.issuer`, else `http://<Host>`.
pub fn issuer(st: &Value, headers: &HeaderMap) -> String {
    if let Some(i) = st["oauth"]["issuer"].as_str() {
        return i.trim_end_matches('/').to_owned();
    }
    let host = headers
        .get(axum::http::header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("127.0.0.1");
    format!("http://{host}")
}

/// The server's current DPoP nonce (made on first use).
fn nonce(c: &Ctl) -> String {
    let mut out = String::new();
    c.update(|s| {
        if s["oauthGrants"].is_null() {
            s["oauthGrants"] = initial_grants();
        }
        if !s["oauthGrants"]["nonce"].is_string() {
            s["oauthGrants"]["nonce"] = json!(random(16));
        }
        out = s["oauthGrants"]["nonce"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
    });
    out
}

/// The RFC 7638 thumbprint of a P-256 JWK.
pub fn thumbprint(jwk: &Value) -> String {
    let canonical = format!(
        r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
        jwk["x"].as_str().unwrap_or_default(),
        jwk["y"].as_str().unwrap_or_default()
    );
    b64(&Sha256::digest(canonical.as_bytes()))
}

fn part(s: &str) -> Option<Value> {
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(s).ok()?).ok()
}

/// A compact JWS's header and claims, unverified.
pub fn decode_jws(jws: &str) -> Option<(Value, Value)> {
    let mut it = jws.split('.');
    let (h, c, _) = (it.next()?, it.next()?, it.next()?);
    Some((part(h)?, part(c)?))
}

/// The header and claims of `jws` if it is an ES256 JWS that verifies
/// against the P-256 `jwk`.
pub fn verify_es256(jws: &str, jwk: &Value) -> Option<(Value, Value)> {
    let (input, sig) = jws.rsplit_once('.')?;
    let (header, claims) = decode_jws(jws)?;
    if header["alg"].as_str() != Some("ES256")
        || jwk["kty"].as_str() != Some("EC")
        || jwk["crv"].as_str() != Some("P-256")
    {
        return None;
    }
    let mut point = vec![4u8];
    point.extend(URL_SAFE_NO_PAD.decode(jwk["x"].as_str()?).ok()?);
    point.extend(URL_SAFE_NO_PAD.decode(jwk["y"].as_str()?).ok()?);
    let key = VerifyingKey::from_sec1_bytes(&point).ok()?;
    let sig = Signature::from_slice(&URL_SAFE_NO_PAD.decode(sig).ok()?).ok()?;
    key.verify(input.as_bytes(), &sig).ok()?;
    Some((header, claims))
}

/// Why a DPoP proof was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DpopRefusal {
    /// No `DPoP` header.
    Missing,
    /// It does not verify or does not match the request.
    Invalid,
    /// It lacks the server's current nonce.
    Nonce,
}

/// Remember `jti`; false if it was seen before.
fn fresh_jti(c: &Ctl, jti: &str) -> bool {
    let mut fresh = false;
    c.update(|s| {
        if !s["oauthGrants"]["jtis"].is_array() {
            s["oauthGrants"]["jtis"] = json!([]);
        }
        if let Some(seen) = s["oauthGrants"]["jtis"].as_array_mut()
            && !seen.iter().any(|j| j.as_str() == Some(jti))
        {
            seen.push(json!(jti));
            if seen.len() > 10_000 {
                seen.remove(0);
            }
            fresh = true;
        }
    });
    fresh
}

/// Check the request's DPoP proof for `method` `htu` (and `ath`, the hash
/// of the access token it presents); returns the key's thumbprint.
///
/// # Errors
///
/// [`DpopRefusal`].
pub fn check_dpop(
    c: &Ctl,
    headers: &HeaderMap,
    method: &str,
    htu: &str,
    ath: Option<&str>,
) -> Result<String, DpopRefusal> {
    let proof = headers
        .get("dpop")
        .and_then(|v| v.to_str().ok())
        .ok_or(DpopRefusal::Missing)?;
    let (header, _) = decode_jws(proof).ok_or(DpopRefusal::Invalid)?;
    if header["typ"].as_str() != Some("dpop+jwt") {
        return Err(DpopRefusal::Invalid);
    }
    let jwk = header["jwk"].clone();
    let (_, claims) = verify_es256(proof, &jwk).ok_or(DpopRefusal::Invalid)?;
    let iat = claims["iat"].as_i64().unwrap_or(0);
    if claims["htm"].as_str() != Some(method)
        || claims["htu"].as_str() != Some(htu)
        || (epoch_s() - iat).abs() > PROOF_SKEW_S
        || ath.is_some_and(|a| claims["ath"].as_str() != Some(a))
    {
        return Err(DpopRefusal::Invalid);
    }
    let st = c.state();
    if st["oauth"]["requireNonce"].as_bool().unwrap_or(true)
        && claims["nonce"].as_str() != Some(nonce(c).as_str())
    {
        return Err(DpopRefusal::Nonce);
    }
    let jti = claims["jti"].as_str().ok_or(DpopRefusal::Invalid)?;
    if !fresh_jti(c, &format!("dpop:{jti}")) {
        return Err(DpopRefusal::Invalid);
    }
    Ok(thumbprint(&jwk))
}

fn with_nonce(c: &Ctl, mut r: Response) -> Response {
    if let Ok(v) = HeaderValue::from_str(&nonce(c)) {
        r.headers_mut().insert("dpop-nonce", v);
    }
    r.headers_mut()
        .insert("cache-control", HeaderValue::from_static("no-store"));
    r
}

/// An authorization-server error answer (with the nonce header).
fn as_error(c: &Ctl, status: u16, error: &str, description: &str) -> Response {
    with_nonce(
        c,
        (
            StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST),
            axum::Json(json!({"error": error, "error_description": description})),
        )
            .into_response(),
    )
}

fn dpop_as_error(c: &Ctl, r: DpopRefusal) -> Response {
    match r {
        DpopRefusal::Nonce => as_error(c, 400, "use_dpop_nonce", "a DPoP nonce is required"),
        DpopRefusal::Missing => as_error(c, 400, "invalid_dpop_proof", "no DPoP proof"),
        DpopRefusal::Invalid => as_error(c, 400, "invalid_dpop_proof", "the DPoP proof is invalid"),
    }
}

fn form_of(body: &[u8]) -> Vec<(String, String)> {
    url::form_urlencoded::parse(body).into_owned().collect()
}

async fn fetch_json(url: &str) -> Option<Value> {
    let resp = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .ok()?
        .get(url)
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    resp.json().await.ok()
}

/// The client's metadata, with its `jwks` inline: `oauth.clients`, else
/// fetched from the `client_id` URL (and `jwks_uri`).
async fn client_metadata(c: &Ctl, client_id: &str) -> Option<Value> {
    let scripted = c.state()["oauth"]["clients"].get(client_id).cloned();
    let mut meta = match scripted {
        Some(m) => m,
        None => fetch_json(client_id).await?,
    };
    if meta["client_id"].as_str() != Some(client_id) {
        return None;
    }
    if !meta["jwks"].is_object()
        && let Some(uri) = meta["jwks_uri"].as_str().map(str::to_owned)
    {
        meta["jwks"] = fetch_json(&uri).await?;
    }
    Some(meta)
}

/// Authenticate the client of `form` at `issuer`: its metadata.
async fn client_auth(c: &Ctl, form: &[(String, String)], issuer: &str) -> Result<Value, Response> {
    let refuse = |d: &str| Err(as_error(c, 401, "invalid_client", d));
    let Some(client_id) = param(form, "client_id") else {
        return refuse("no client_id");
    };
    let Some(meta) = client_metadata(c, client_id).await else {
        return refuse("the client metadata could not be read");
    };
    match meta["token_endpoint_auth_method"]
        .as_str()
        .unwrap_or("none")
    {
        "none" => Ok(meta),
        "private_key_jwt" => {
            if param(form, "client_assertion_type") != Some(JWT_BEARER) {
                return refuse("a jwt-bearer client assertion is required");
            }
            let Some(assertion) = param(form, "client_assertion") else {
                return refuse("no client assertion");
            };
            let Some((header, _)) = decode_jws(assertion) else {
                return refuse("the client assertion is not a JWS");
            };
            let keys = meta["jwks"]["keys"].as_array().cloned().unwrap_or_default();
            let key = keys
                .iter()
                .find(|k| header["kid"].is_string() && k["kid"] == header["kid"])
                .or_else(|| keys.first().filter(|_| keys.len() == 1));
            let Some((_, claims)) = key.and_then(|k| verify_es256(assertion, k)) else {
                return refuse("the client assertion does not verify");
            };
            if claims["iss"].as_str() != Some(client_id)
                || claims["sub"].as_str() != Some(client_id)
                || claims["exp"].as_i64().is_none_or(|e| e < epoch_s())
            {
                return refuse("the client assertion's claims do not match");
            }
            let aud_ok = match &claims["aud"] {
                Value::String(a) => a.trim_end_matches('/') == issuer,
                Value::Array(a) => a.iter().any(|x| {
                    x.as_str()
                        .is_some_and(|s| s.trim_end_matches('/') == issuer)
                }),
                _ => false,
            };
            if !aud_ok {
                return refuse("the client assertion's aud is not this issuer");
            }
            let jti = claims["jti"].as_str().unwrap_or_default();
            if jti.is_empty() || !fresh_jti(c, &format!("client:{jti}")) {
                return refuse("the client assertion was used before");
            }
            Ok(meta)
        }
        _ => refuse("an unsupported client authentication method"),
    }
}

fn scopes(s: &str) -> Vec<String> {
    s.split(' ')
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
        .collect()
}

fn refused_scopes(st: &Value) -> Vec<String> {
    st["oauth"]["refuseScopes"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

async fn protected_resource(State(c): State<Ctl>, headers: HeaderMap) -> Response {
    c.record(
        "GET",
        "/.well-known/oauth-protected-resource",
        None,
        &headers,
    );
    let base = issuer(&c.state(), &headers);
    axum::Json(json!({"resource": base, "authorization_servers": [base],
                      "scopes_supported": [], "bearer_methods_supported": ["header"]}))
    .into_response()
}

async fn as_metadata(State(c): State<Ctl>, headers: HeaderMap) -> Response {
    c.record(
        "GET",
        "/.well-known/oauth-authorization-server",
        None,
        &headers,
    );
    let base = issuer(&c.state(), &headers);
    axum::Json(json!({
        "issuer": base,
        "pushed_authorization_request_endpoint": format!("{base}{PAR_PATH}"),
        "authorization_endpoint": format!("{base}{AUTHORIZE_PATH}"),
        "token_endpoint": format!("{base}{TOKEN_PATH}"),
        "revocation_endpoint": format!("{base}{REVOKE_PATH}"),
        "require_pushed_authorization_requests": true,
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
        "token_endpoint_auth_signing_alg_values_supported": ["ES256"],
        "dpop_signing_alg_values_supported": ["ES256"],
        "authorization_response_iss_parameter_supported": true,
        "client_id_metadata_document_supported": true,
        "scopes_supported": ["atproto", "transition:generic", "identity:*"],
    }))
    .into_response()
}

async fn par(State(c): State<Ctl>, headers: HeaderMap, body: Bytes) -> Response {
    c.record("POST", PAR_PATH, None, &headers);
    let st = c.state();
    let base = issuer(&st, &headers);
    let jkt = match check_dpop(&c, &headers, "POST", &format!("{base}{PAR_PATH}"), None) {
        Ok(j) => j,
        Err(r) => return dpop_as_error(&c, r),
    };
    let form = form_of(&body);
    let meta = match client_auth(&c, &form, &base).await {
        Ok(m) => m,
        Err(r) => return r,
    };
    let bad = |d: &str| as_error(&c, 400, "invalid_request", d);
    if param(&form, "response_type") != Some("code") {
        return bad("response_type must be code");
    }
    if param(&form, "code_challenge_method") != Some("S256") {
        return bad("PKCE S256 is required");
    }
    let (Some(challenge), Some(state), Some(redirect)) = (
        param(&form, "code_challenge"),
        param(&form, "state"),
        param(&form, "redirect_uri"),
    ) else {
        return bad("code_challenge, state and redirect_uri are required");
    };
    let listed = meta["redirect_uris"]
        .as_array()
        .is_some_and(|a| a.iter().any(|u| u.as_str() == Some(redirect)));
    if !listed {
        return bad("redirect_uri is not one the client metadata lists");
    }
    let asked = scopes(param(&form, "scope").unwrap_or_default());
    let declared = scopes(meta["scope"].as_str().unwrap_or_default());
    if !asked.iter().any(|s| s == "atproto") {
        return as_error(&c, 400, "invalid_scope", "the atproto scope is required");
    }
    if let Some(s) = asked.iter().find(|s| !declared.contains(s)) {
        return as_error(
            &c,
            400,
            "invalid_scope",
            &format!("{s} is not in the client metadata's scope"),
        );
    }
    let refused = refused_scopes(&st);
    let refuse_at_par = st["oauth"]["refuseAt"].as_str().unwrap_or("par") == "par";
    if refuse_at_par && let Some(s) = asked.iter().find(|s| refused.contains(s)) {
        return as_error(
            &c,
            400,
            "invalid_scope",
            &format!("{s} is not granted here"),
        );
    }
    let request_uri = format!("urn:ietf:params:oauth:request_uri:req-{}", random(16));
    let entry = json!({
        "clientId": meta["client_id"], "redirectUri": redirect, "state": state,
        "challenge": challenge, "scope": asked.join(" "),
        "loginHint": param(&form, "login_hint"), "jkt": jkt, "at": epoch_s(),
    });
    c.update(|s| s["oauthGrants"]["par"][&request_uri] = entry);
    with_nonce(
        &c,
        (
            StatusCode::CREATED,
            axum::Json(json!({"request_uri": request_uri, "expires_in": 299})),
        )
            .into_response(),
    )
}

fn redirect_to(url: &str, pairs: &[(&str, &str)]) -> Response {
    let Ok(mut to) = url::Url::parse(url) else {
        return (StatusCode::BAD_REQUEST, "bad redirect_uri").into_response();
    };
    {
        let mut q = to.query_pairs_mut();
        for (k, v) in pairs {
            q.append_pair(k, v);
        }
    }
    let mut r = StatusCode::SEE_OTHER.into_response();
    if let Ok(v) = HeaderValue::from_str(to.as_str()) {
        r.headers_mut().insert(axum::http::header::LOCATION, v);
    }
    r
}

/// Take the PAR entry for `request_uri` if `client_id` is its client.
fn take_par(c: &Ctl, client_id: &str, request_uri: &str) -> Option<Value> {
    let mut out = None;
    c.update(|s| {
        let fits = s["oauthGrants"]["par"]
            .get(request_uri)
            .is_some_and(|p| p["clientId"].as_str() == Some(client_id));
        if fits {
            out = s["oauthGrants"]["par"]
                .as_object_mut()
                .and_then(|m| m.remove(request_uri));
        }
    });
    out.filter(|p| epoch_s() - p["at"].as_i64().unwrap_or(0) < 600)
}

/// The account's decision on a pushed request: a code, or `access_denied`.
fn decide(c: &Ctl, base: &str, entry: &Value, approve: bool) -> Response {
    let redirect = entry["redirectUri"].as_str().unwrap_or_default();
    let state = entry["state"].as_str().unwrap_or_default();
    if !approve {
        return redirect_to(
            redirect,
            &[("error", "access_denied"), ("state", state), ("iss", base)],
        );
    }
    let st = c.state();
    let sub = st["oauth"]["signInAs"]
        .as_str()
        .or(entry["loginHint"].as_str())
        .unwrap_or_default()
        .to_owned();
    if !sub.starts_with("did:") {
        return redirect_to(
            redirect,
            &[("error", "login_required"), ("state", state), ("iss", base)],
        );
    }
    let code = format!("cod-{}", random(24));
    let mut grant = entry.clone();
    grant["sub"] = json!(sub);
    grant["at"] = json!(epoch_s());
    c.update(|s| s["oauthGrants"]["codes"][&code] = grant);
    redirect_to(
        redirect,
        &[("code", &code), ("state", state), ("iss", base)],
    )
}

async fn authorize(State(c): State<Ctl>, headers: HeaderMap, RawQuery(q): RawQuery) -> Response {
    c.record("GET", AUTHORIZE_PATH, None, &headers);
    let st = c.state();
    let base = issuer(&st, &headers);
    let p = params(q.as_deref());
    let (Some(client_id), Some(request_uri)) = (param(&p, "client_id"), param(&p, "request_uri"))
    else {
        return (
            StatusCode::BAD_REQUEST,
            "client_id and request_uri are required",
        )
            .into_response();
    };
    if st["oauth"]["interactive"].as_bool().unwrap_or(false) {
        let known = st["oauthGrants"]["par"]
            .get(request_uri)
            .is_some_and(|e| e["clientId"].as_str() == Some(client_id));
        if !known {
            return (StatusCode::BAD_REQUEST, "unknown request_uri").into_response();
        }
        let esc = |s: &str| {
            s.replace('&', "&amp;")
                .replace('"', "&quot;")
                .replace('<', "&lt;")
        };
        return Html(format!(
            "<!doctype html><meta charset=utf-8><title>Stub sign-in</title>\
             <p>Sign in to the PDS stub and approve {client}?</p>\
             <form method=post action=\"{AUTHORIZE_PATH}\">\
             <input type=hidden name=client_id value=\"{client}\">\
             <input type=hidden name=request_uri value=\"{req}\">\
             <button name=decision value=approve>Approve</button> \
             <button name=decision value=deny>Deny</button></form>",
            client = esc(client_id),
            req = esc(request_uri),
        ))
        .into_response();
    }
    let Some(entry) = take_par(&c, client_id, request_uri) else {
        return (StatusCode::BAD_REQUEST, "unknown or expired request_uri").into_response();
    };
    let approve = st["oauth"]["approve"].as_bool().unwrap_or(true);
    decide(&c, &base, &entry, approve)
}

async fn authorize_post(State(c): State<Ctl>, headers: HeaderMap, body: Bytes) -> Response {
    c.record("POST", AUTHORIZE_PATH, None, &headers);
    let base = issuer(&c.state(), &headers);
    let form = form_of(&body);
    let (Some(client_id), Some(request_uri)) =
        (param(&form, "client_id"), param(&form, "request_uri"))
    else {
        return (
            StatusCode::BAD_REQUEST,
            "client_id and request_uri are required",
        )
            .into_response();
    };
    let Some(entry) = take_par(&c, client_id, request_uri) else {
        return (StatusCode::BAD_REQUEST, "unknown or expired request_uri").into_response();
    };
    decide(
        &c,
        &base,
        &entry,
        param(&form, "decision") == Some("approve"),
    )
}

/// Issue an access and a refresh token for `grant` (`sub`, `scope`,
/// `clientId`, `jkt`).
fn issue(c: &Ctl, grant: &Value) -> Value {
    let ttl = c.state()["oauth"]["accessTtlS"].as_i64().unwrap_or(900);
    let access = format!("stub-at-{}", random(24));
    let refresh = format!("stub-rt-{}", random(24));
    let fields = json!({"sub": grant["sub"], "scope": grant["scope"],
                        "clientId": grant["clientId"], "jkt": grant["jkt"]});
    let mut a = fields.clone();
    a["exp"] = json!(epoch_s() + ttl);
    a["refresh"] = json!(refresh);
    a["revoked"] = json!(false);
    let mut r = fields;
    r["access"] = json!([access]);
    r["revoked"] = json!(false);
    c.update(|s| {
        s["oauthGrants"]["access"][&access] = a;
        s["oauthGrants"]["refresh"][&refresh] = r;
    });
    json!({"access_token": access, "token_type": "DPoP", "expires_in": ttl,
           "refresh_token": refresh, "scope": grant["scope"], "sub": grant["sub"]})
}

async fn token(State(c): State<Ctl>, headers: HeaderMap, body: Bytes) -> Response {
    c.record("POST", TOKEN_PATH, None, &headers);
    let st = c.state();
    let base = issuer(&st, &headers);
    let jkt = match check_dpop(&c, &headers, "POST", &format!("{base}{TOKEN_PATH}"), None) {
        Ok(j) => j,
        Err(r) => return dpop_as_error(&c, r),
    };
    let form = form_of(&body);
    let meta = match client_auth(&c, &form, &base).await {
        Ok(m) => m,
        Err(r) => return r,
    };
    let client_id = meta["client_id"].as_str().unwrap_or_default().to_owned();
    let invalid = |d: &str| as_error(&c, 400, "invalid_grant", d);
    match param(&form, "grant_type") {
        Some("authorization_code") => {
            let Some(code) = param(&form, "code") else {
                return invalid("no code");
            };
            let mut entry = None;
            c.update(|s| {
                entry = s["oauthGrants"]["codes"]
                    .as_object_mut()
                    .and_then(|m| m.remove(code));
            });
            let Some(entry) = entry else {
                return invalid("unknown or used code");
            };
            let ttl = st["oauth"]["codeTtlS"].as_i64().unwrap_or(300);
            if entry["clientId"].as_str() != Some(client_id.as_str())
                || entry["redirectUri"].as_str() != param(&form, "redirect_uri")
                || epoch_s() - entry["at"].as_i64().unwrap_or(0) > ttl
            {
                return invalid("the code does not match this request");
            }
            if entry["jkt"].as_str() != Some(jkt.as_str()) {
                return invalid("the DPoP key is not the PAR's");
            }
            let verifier = param(&form, "code_verifier").unwrap_or_default();
            if entry["challenge"].as_str()
                != Some(b64(&Sha256::digest(verifier.as_bytes())).as_str())
            {
                return invalid("the PKCE verifier does not match");
            }
            let mut scope = scopes(entry["scope"].as_str().unwrap_or_default());
            if st["oauth"]["refuseAt"].as_str() == Some("token") {
                let refused = refused_scopes(&st);
                scope.retain(|s| !refused.contains(s));
            }
            let grant = json!({"sub": entry["sub"], "scope": scope.join(" "),
                               "clientId": client_id, "jkt": jkt});
            with_nonce(&c, axum::Json(issue(&c, &grant)).into_response())
        }
        Some("refresh_token") => {
            let Some(rt) = param(&form, "refresh_token") else {
                return invalid("no refresh_token");
            };
            let Some(entry) = st["oauthGrants"]["refresh"].get(rt).cloned() else {
                return invalid("unknown refresh token");
            };
            if entry["revoked"].as_bool().unwrap_or(false)
                || entry["clientId"].as_str() != Some(client_id.as_str())
                || entry["jkt"].as_str() != Some(jkt.as_str())
            {
                return invalid("the refresh token does not match this request");
            }
            revoke_token(&c, rt);
            with_nonce(&c, axum::Json(issue(&c, &entry)).into_response())
        }
        _ => as_error(&c, 400, "unsupported_grant_type", "unsupported grant_type"),
    }
}

/// Revoke `token` (a refresh token's access tokens with it): its kind and
/// `sub`, or `None` when it is unknown.
fn revoke_token(c: &Ctl, token: &str) -> Option<(&'static str, Value)> {
    let mut out = None;
    c.update(|s| {
        let g = &mut s["oauthGrants"];
        if g["access"].get(token).is_some() {
            g["access"][token]["revoked"] = json!(true);
            out = Some(("access", g["access"][token]["sub"].clone()));
        } else if g["refresh"].get(token).is_some() {
            g["refresh"][token]["revoked"] = json!(true);
            let issued: Vec<String> = g["refresh"][token]["access"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            for a in issued {
                if g["access"].get(&a).is_some() {
                    g["access"][&a]["revoked"] = json!(true);
                }
            }
            out = Some(("refresh", g["refresh"][token]["sub"].clone()));
        }
    });
    out
}

async fn revoke(State(c): State<Ctl>, headers: HeaderMap, body: Bytes) -> Response {
    c.record("POST", REVOKE_PATH, None, &headers);
    let base = issuer(&c.state(), &headers);
    // DPoP is optional here; a proof that is sent is checked.
    if headers.contains_key("dpop")
        && let Err(r) = check_dpop(&c, &headers, "POST", &format!("{base}{REVOKE_PATH}"), None)
    {
        return dpop_as_error(&c, r);
    }
    let form = form_of(&body);
    let meta = match client_auth(&c, &form, &base).await {
        Ok(m) => m,
        Err(r) => return r,
    };
    let Some(tok) = param(&form, "token") else {
        return as_error(&c, 400, "invalid_request", "no token");
    };
    let (kind, sub) = revoke_token(&c, tok).unwrap_or(("unknown", Value::Null));
    let entry = json!({"at": chrono::Utc::now().to_rfc3339(), "hint": param(&form, "token_type_hint"),
                       "kind": kind, "sub": sub, "clientId": meta["client_id"]});
    c.update(|s| {
        if !s["revocations"].is_array() {
            s["revocations"] = json!([]);
        }
        if let Some(a) = s["revocations"].as_array_mut() {
            a.push(entry);
        }
    });
    with_nonce(&c, axum::Json(json!({})).into_response())
}

/// A resource-server refusal: `401` with the scheme's `WWW-Authenticate`.
fn rs_error(c: &Ctl, status: u16, error: &str) -> Box<Response> {
    let mut r = with_nonce(c, super::xrpc_error(status, error));
    if status == 401
        && let Ok(v) = HeaderValue::from_str(&format!(r#"DPoP error="{error}""#))
    {
        r.headers_mut().insert("www-authenticate", v);
    }
    Box::new(r)
}

/// Whether the granted `scope` covers `needed` (`repo:<collection>`,
/// `identity:*`, …).
pub fn covers(scope: &str, needed: &str) -> bool {
    scopes(scope).iter().any(|s| {
        s == needed
            || s.strip_prefix(needed)
                .is_some_and(|rest| rest.starts_with('?'))
            || (needed.starts_with("repo:") && (s == "repo:*" || s == "transition:generic"))
    })
}

/// Check a resource-server call (`method` on `path`, needing `needed`): the
/// grant (`sub`, `scope`, …) its token carries.
///
/// # Errors
///
/// The refusal to send.
pub fn resource(
    c: &Ctl,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    needed: &str,
) -> Result<Value, Box<Response>> {
    let st = c.state();
    let Some(tok) = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("DPoP "))
        .map(str::to_owned)
    else {
        return Err(rs_error(c, 401, "InvalidToken"));
    };
    let base = issuer(&st, headers);
    let ath = b64(&Sha256::digest(tok.as_bytes()));
    let jkt = match check_dpop(c, headers, method, &format!("{base}{path}"), Some(&ath)) {
        Ok(j) => j,
        Err(DpopRefusal::Nonce) => return Err(rs_error(c, 401, "use_dpop_nonce")),
        Err(_) => return Err(rs_error(c, 401, "InvalidToken")),
    };
    let Some(grant) = st["oauthGrants"]["access"].get(&tok).cloned() else {
        return Err(rs_error(c, 401, "InvalidToken"));
    };
    if grant["revoked"].as_bool().unwrap_or(false) {
        return Err(rs_error(c, 401, "InvalidToken"));
    }
    if grant["exp"].as_i64().unwrap_or(0) < epoch_s() {
        return Err(rs_error(c, 401, "ExpiredToken"));
    }
    if grant["jkt"].as_str() != Some(jkt.as_str()) {
        return Err(rs_error(c, 401, "InvalidToken"));
    }
    if !covers(grant["scope"].as_str().unwrap_or_default(), needed) {
        return Err(rs_error(c, 403, "InsufficientScope"));
    }
    Ok(grant)
}

/// Attach the server nonce to a resource-server answer.
pub fn rs_answer(c: &Ctl, r: Response) -> Response {
    with_nonce(c, r)
}

/// The OAuth routes (merged into the PDS stub's router).
pub fn router(ctl: Ctl) -> Router {
    Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource),
        )
        .route("/.well-known/oauth-authorization-server", get(as_metadata))
        .route(PAR_PATH, post(par))
        .route(AUTHORIZE_PATH, get(authorize).post(authorize_post))
        .route(TOKEN_PATH, post(token))
        .route(REVOKE_PATH, post(revoke))
        .with_state(ctl)
}

#[cfg(test)]
mod tests;
