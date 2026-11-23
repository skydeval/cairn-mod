//! The verifier's password session (the fallback path): an app password,
//! the session tokens in memory only.
//!
//! - **Login** (`com.atproto.server.createSession`, `identifier` the
//!   verifier's DID, as Ozone logs in) goes to `[verification] login_url`,
//!   the login service: a PDS, or an entryway that signs accounts in for the
//!   PDS that hosts them.
//! - **The writes** go to the `#atproto_pds` of the verifier's DID document,
//!   resolved fresh at each login and held with the session, so an account
//!   that moves is followed at the next login. A DID that does not resolve,
//!   or a document with no `#atproto_pds`, is [`LoginError::Unavailable`]:
//!   nothing is sent anywhere.
//! - **Refresh** (`refreshSession`, the refresh token as bearer) goes to
//!   `login_url` too. A failed refresh drops the session, and the next call
//!   logs in again (Ozone's memoized client).

use axum::http::{HeaderMap, HeaderValue, header::AUTHORIZATION};
use serde_json::{Value, json};
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use crate::clients::did::{DidResolver, Freshness};
use crate::clients::http::{Answer, HttpClient, Limits};

/// `com.atproto.server.createSession`.
pub const CREATE_SESSION: &str = "com.atproto.server.createSession";
/// `com.atproto.server.refreshSession`.
pub const REFRESH_SESSION: &str = "com.atproto.server.refreshSession";

/// Every session and repo call's limits.
pub const LIMITS: Limits = Limits {
    timeout: std::time::Duration::from_secs(20),
    max_bytes: 256 * 1024,
};

/// A logged-in session.
pub struct Session {
    access: Zeroizing<String>,
    refresh: Zeroizing<String>,
    /// The PDS the records are written to: the DID document's
    /// `#atproto_pds` at login.
    pub pds: Url,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("pds", &self.pds.as_str())
            .finish_non_exhaustive()
    }
}

/// Why a login gave no session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginError {
    /// The verifier's DID does not resolve, or names no PDS: no path is
    /// usable while it lasts (`503 VerifierUnavailable`).
    Unavailable(String),
    /// The login service refused or could not be reached (its words).
    Refused(String),
}

/// `<base>/xrpc/<nsid>`.
pub fn xrpc(base: &str, nsid: &str) -> Option<Url> {
    Url::parse(&format!("{}/xrpc/{nsid}", base.trim_end_matches('/'))).ok()
}

/// A bearer header (marked sensitive).
pub fn bearer(token: &str) -> HeaderMap {
    let mut h = HeaderMap::new();
    let value = Zeroizing::new(format!("Bearer {token}"));
    if let Ok(mut v) = HeaderValue::from_str(&value) {
        v.set_sensitive(true);
        h.insert(AUTHORIZATION, v);
    }
    h
}

/// An answer's XRPC error name and message, as one line (never a token).
pub fn words(a: &Answer) -> String {
    let v: Value = serde_json::from_slice(&a.body).unwrap_or(Value::Null);
    let error = v["error"].as_str().unwrap_or_default();
    let message = v["message"].as_str().unwrap_or_default();
    match (error.is_empty(), message.is_empty() || message == error) {
        (true, true) => format!("HTTP {}", a.status),
        (false, true) => format!("{} {error}", a.status),
        (true, false) => format!("{} {message}", a.status),
        (false, false) => format!("{} {error}: {message}", a.status),
    }
}

/// The XRPC error name of an answer.
pub fn error_name(a: &Answer) -> String {
    serde_json::from_slice::<Value>(&a.body)
        .ok()
        .and_then(|v| v["error"].as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// Whether `a` says the access token is no longer good.
pub fn expired(a: &Answer) -> bool {
    a.status == 401 || (a.status == 400 && error_name(a) == "ExpiredToken")
}

fn tokens(a: Answer) -> Option<(Zeroizing<String>, Zeroizing<String>, Option<String>)> {
    let mut body = a.body;
    let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    body.zeroize();
    let access = Zeroizing::new(v["accessJwt"].as_str()?.to_owned());
    let refresh = Zeroizing::new(v["refreshJwt"].as_str()?.to_owned());
    let mut v = v;
    scrub(&mut v);
    Some((access, refresh, v["did"].as_str().map(str::to_owned)))
}

/// Every token string in a session answer zeroed (the DID kept).
fn scrub(v: &mut Value) {
    for k in ["accessJwt", "refreshJwt"] {
        if let Some(Value::String(s)) = v.get_mut(k) {
            s.zeroize();
        }
    }
}

/// Resolve `did` fresh to the PDS its records are written to.
///
/// # Errors
///
/// [`LoginError::Unavailable`] with why.
pub async fn repo_host(resolver: &DidResolver, did: &str) -> Result<Url, LoginError> {
    match resolver.resolve(did, Freshness::Fresh).await {
        Ok(doc) => doc.pds_endpoint().ok_or_else(|| {
            LoginError::Unavailable(format!(
                "the verifier's DID document ({did}) names no #atproto_pds"
            ))
        }),
        Err(e) => Err(LoginError::Unavailable(format!(
            "the verifier's DID {did} does not resolve: {e}"
        ))),
    }
}

/// Log in as `did` with `password` at `login_url`, the records' PDS
/// resolved first.
///
/// # Errors
///
/// [`LoginError`].
pub async fn login(
    http: &HttpClient,
    resolver: &DidResolver,
    did: &str,
    login_url: &str,
    password: &str,
) -> Result<Session, LoginError> {
    let pds = repo_host(resolver, did).await?;
    let url = xrpc(login_url, CREATE_SESSION)
        .ok_or_else(|| LoginError::Refused("login_url is not usable".into()))?;
    let mut body = json!({"identifier": did, "password": password});
    let sent = http.post_json(&url, HeaderMap::new(), &body, LIMITS).await;
    if let Some(Value::String(p)) = body.get_mut("password") {
        p.zeroize();
    }
    let a = sent
        .map_err(|e| LoginError::Refused(format!("the login service could not be reached: {e}")))?;
    if a.status != 200 {
        return Err(LoginError::Refused(format!(
            "the login service refused the verifier's login: {}",
            words(&a)
        )));
    }
    let Some((access, refresh, session_did)) = tokens(a) else {
        return Err(LoginError::Refused(
            "the login service answered no session".into(),
        ));
    };
    if session_did.as_deref().is_some_and(|d| d != did) {
        return Err(LoginError::Refused(
            "the login service answered a session for another account".into(),
        ));
    }
    Ok(Session {
        access,
        refresh,
        pds,
    })
}

impl Session {
    /// The access token's bearer header.
    pub fn auth(&self) -> HeaderMap {
        bearer(&self.access)
    }

    /// Refresh at `login_url`; the PDS is kept.
    ///
    /// # Errors
    ///
    /// The refresh was refused or not answered (its words).
    pub async fn refresh(&mut self, http: &HttpClient, login_url: &str) -> Result<(), String> {
        let url = xrpc(login_url, REFRESH_SESSION).ok_or("login_url is not usable")?;
        let a = http
            .post_empty(&url, bearer(&self.refresh), LIMITS)
            .await
            .map_err(|e| format!("the login service could not be reached: {e}"))?;
        if a.status != 200 {
            return Err(format!("the refresh was refused: {}", words(&a)));
        }
        let (access, refresh, _) = tokens(a).ok_or("the refresh answered no session")?;
        self.access = access;
        self.refresh = refresh;
        Ok(())
    }
}
