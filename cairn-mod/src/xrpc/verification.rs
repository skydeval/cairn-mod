//! `tools.ozone.verification.*`, Ozone's shapes, on every moderation
//! labeler's origin: each serves the instance's one verifier and one table,
//! and the origin's labeler is the one the caller acts on.
//!
//! - `grantVerifications` and `revokeVerifications` need
//!   `verification.manage` on the origin's labeler (`401
//!   AuthenticationRequired` without it); `400 InvalidRequest` "Verifier not
//!   configured" without `[verification]`; `503 VerifierUnavailable` when no
//!   write path works, nothing written ([`crate::verification::write`]).
//!   At most 100 items each.
//! - `listVerifications` (`cases.view`): Ozone's parameters over the whole
//!   table (`cursor`, `limit` 1 to 100 default 50, `createdAfter`,
//!   `createdBefore`, `issuers`, `subjects`, `sortDirection` default `desc`,
//!   `isRevoked`), served with or without a verifier (an imported table is
//!   listed). The cursor is `<createdAt>::<uri>`; Ozone's
//!   `<epoch ms>::<uri>` is read too.
//! - The wire is the stock verification's only: a grant writes the default
//!   badge, a revoke takes only `app.bsky.graph.verification` URIs, and the
//!   list leaves out badge records (cairn's UI gives and removes those).
//! - Each `verificationView` carries `issuerRepo` and `subjectRepo` (the
//!   repo views `getRepo` builds, `#repoViewNotFound` for an account cairn
//!   cannot find) and `issuerProfile` / `subjectProfile` when `[hydration]`
//!   answers.

use std::collections::HashMap;
use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use proto_blue::syntax::{AtUri, Datetime, Did, Handle};
use serde_json::{Value, json};

use super::compat::DEFS;
use super::moderation::Params;
use super::{AppState, caller};
use crate::auth::roles::{Permission, require};
use crate::error::{Error, XrpcError};
use crate::verification::live::Live;
use crate::verification::store::{self, Filter, Row};
use crate::verification::write::GrantInput;
use crate::verification::{Profiles, record};

/// `tools.ozone.verification.grantVerifications`.
pub const GRANT: &str = "tools.ozone.verification.grantVerifications";
/// `tools.ozone.verification.revokeVerifications`.
pub const REVOKE: &str = "tools.ozone.verification.revokeVerifications";
/// `tools.ozone.verification.listVerifications`.
pub const LIST: &str = "tools.ozone.verification.listVerifications";
/// The view's type.
pub const VIEW: &str = "tools.ozone.verification.defs#verificationView";
/// The most items one call takes.
pub const MAX_ITEMS: usize = 100;
/// The longest revocation reason.
pub const MAX_REASON: usize = 1000;

/// What the verification routes share: the origin's state, the instance's
/// verifier in force (none while none is set up) and the profile source.
#[derive(Clone)]
pub struct VerificationRoute {
    /// The origin's state.
    pub app: AppState,
    /// The verifier in force.
    pub verifier: Arc<Live>,
    /// Where current profiles are read.
    pub profiles: Arc<dyn Profiles>,
}

impl std::fmt::Debug for VerificationRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerificationRoute")
            .field("verifier", &self.verifier)
            .finish_non_exhaustive()
    }
}

/// The routes.
pub fn routes(r: VerificationRoute) -> Router {
    Router::new()
        .route(&format!("/xrpc/{GRANT}"), post(grant))
        .route(&format!("/xrpc/{REVOKE}"), post(revoke))
        .route(&format!("/xrpc/{LIST}"), get(list))
        .with_state(r)
}

fn not_configured() -> Response {
    XrpcError::invalid_request("Verifier not configured").into_response()
}

/// The full profile views of `dids`, where an appview answers.
async fn profiles_of(p: &dyn Profiles, dids: &[String]) -> HashMap<String, Value> {
    let mut out = HashMap::new();
    for d in dids {
        if let Some(mut v) = p.view(d).await {
            v["$type"] = json!("app.bsky.actor.defs#profileViewDetailed");
            out.insert(d.clone(), v);
        }
    }
    out
}

/// The repo views of `dids`.
async fn repos_of(st: &AppState, dids: &[String]) -> Result<HashMap<String, Value>, Error> {
    let mut out = HashMap::new();
    for d in dids {
        let v = match super::moderation::repo_detail(st, d).await? {
            Some(mut v) => {
                v["$type"] = format!("{DEFS}#repoViewDetail").into();
                v
            }
            None => json!({"$type": format!("{DEFS}#repoViewNotFound"), "did": d}),
        };
        out.insert(d.clone(), v);
    }
    Ok(out)
}

/// One row as Ozone's `verificationView`.
pub fn view(r: &Row, repos: &HashMap<String, Value>, profiles: &HashMap<String, Value>) -> Value {
    let mut v = json!({
        "$type": VIEW,
        "uri": r.uri,
        "issuer": r.issuer,
        "subject": r.subject,
        "createdAt": r.created_at,
        "displayName": r.display_name,
        "handle": r.handle,
        "updatedAt": r.updated_at,
    });
    for (k, x) in [
        ("revokedAt", &r.revoked_at),
        ("revokedBy", &r.revoked_by),
        ("revokeReason", &r.revoke_reason),
    ] {
        if let Some(x) = x.as_ref().filter(|x| !x.is_empty()) {
            v[k] = json!(x);
        }
    }
    for (k, did) in [("issuerRepo", &r.issuer), ("subjectRepo", &r.subject)] {
        if let Some(x) = repos.get(did) {
            v[k] = x.clone();
        }
    }
    for (k, did) in [("issuerProfile", &r.issuer), ("subjectProfile", &r.subject)] {
        if let Some(x) = profiles.get(did) {
            v[k] = x.clone();
        }
    }
    v
}

/// Rows as views, with their repos and profiles.
async fn views(r: &VerificationRoute, rows: &[Row], extra: &[&str]) -> Result<Vec<Value>, Error> {
    let mut dids: Vec<String> = extra.iter().map(|d| (*d).to_owned()).collect();
    for row in rows {
        for d in [&row.issuer, &row.subject] {
            if !dids.contains(d) {
                dids.push(d.clone());
            }
        }
    }
    let repos = repos_of(&r.app, &dids).await?;
    let profiles = profiles_of(&*r.profiles, &dids).await;
    Ok(rows.iter().map(|x| view(x, &repos, &profiles)).collect())
}

/// The grant input, checked as the lexicon has it.
fn grant_input(body: &[u8]) -> Result<Vec<GrantInput>, XrpcError> {
    let v: Value = serde_json::from_slice(body)
        .map_err(|_| XrpcError::invalid_request("the input is not JSON"))?;
    let items = v["verifications"]
        .as_array()
        .ok_or_else(|| XrpcError::invalid_request("verifications is required"))?;
    if items.len() > MAX_ITEMS {
        return Err(XrpcError::invalid_request(format!(
            "at most {MAX_ITEMS} verifications"
        )));
    }
    items
        .iter()
        .enumerate()
        .map(|(i, it)| {
            let bad =
                |what: &str| XrpcError::invalid_request(format!("verifications[{i}]: {what}"));
            let subject = it["subject"]
                .as_str()
                .filter(|s| Did::new(s).is_ok())
                .ok_or_else(|| bad("subject must be a DID"))?;
            let handle = it["handle"]
                .as_str()
                .filter(|h| Handle::new(h).is_ok())
                .ok_or_else(|| bad("handle must be a handle"))?;
            let display_name = it["displayName"]
                .as_str()
                .ok_or_else(|| bad("displayName is required"))?;
            let created_at = match it.get("createdAt") {
                None | Some(Value::Null) => None,
                Some(Value::String(c)) if Datetime::new(c).is_ok() => Some(c.clone()),
                Some(_) => return Err(bad("createdAt must be a datetime")),
            };
            Ok(GrantInput {
                subject: subject.to_owned(),
                handle: handle.to_owned(),
                display_name: display_name.to_owned(),
                created_at,
            })
        })
        .collect()
}

/// `POST /xrpc/tools.ozone.verification.grantVerifications`.
pub async fn grant(
    State(r): State<VerificationRoute>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let c = match caller(&r.app, &headers, GRANT).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let Some(v) = r.verifier.current() else {
        return not_configured();
    };
    if let Err(e) = require(c.role, Permission::VerificationManage) {
        return e.into_response();
    }
    let items = match grant_input(&body) {
        Ok(i) => i,
        Err(e) => return e.into_response(),
    };
    let done = match v.grant(&c.did, r.app.origin.labeler_id, &items).await {
        Ok(d) => d,
        Err(e) => return e.to_xrpc().into_response(),
    };
    let views = match views(&r, &done.granted, &[v.did()]).await {
        Ok(x) => x,
        Err(e) => return e.into_response(),
    };
    let failed: Vec<Value> = done
        .failed
        .iter()
        .map(|(subject, error)| json!({"subject": subject, "error": error}))
        .collect();
    axum::Json(json!({"verifications": views, "failedVerifications": failed})).into_response()
}

/// `POST /xrpc/tools.ozone.verification.revokeVerifications`.
pub async fn revoke(
    State(r): State<VerificationRoute>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let c = match caller(&r.app, &headers, REVOKE).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let Some(v) = r.verifier.current() else {
        return not_configured();
    };
    if let Err(e) = require(c.role, Permission::VerificationManage) {
        return e.into_response();
    }
    let input: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => return XrpcError::invalid_request("the input is not JSON").into_response(),
    };
    let Some(uris) = input["uris"].as_array() else {
        return XrpcError::invalid_request("uris is required").into_response();
    };
    if uris.len() > MAX_ITEMS {
        return XrpcError::invalid_request(format!("at most {MAX_ITEMS} uris")).into_response();
    }
    let mut list = Vec::with_capacity(uris.len());
    for u in uris {
        match u.as_str().filter(|s| AtUri::new(s).is_ok()) {
            Some(s) => list.push(s.to_owned()),
            None => return XrpcError::invalid_request("uris must be AT-URIs").into_response(),
        }
    }
    let reason = match input.get("revokeReason") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.chars().count() <= MAX_REASON => Some(s.clone()),
        Some(_) => {
            return XrpcError::invalid_request(format!(
                "revokeReason must be a string of at most {MAX_REASON} characters"
            ))
            .into_response();
        }
    };
    match v
        .revoke(&c.did, r.app.origin.labeler_id, &list, reason.as_deref())
        .await
    {
        Ok(done) => {
            let failed: Vec<Value> = done
                .failed
                .iter()
                .map(|(uri, error)| json!({"uri": uri, "error": error}))
                .collect();
            axum::Json(json!({"revokedVerifications": done.revoked,
                              "failedRevocations": failed}))
            .into_response()
        }
        Err(e) => e.to_xrpc().into_response(),
    }
}

/// A list cursor: `<createdAt>::<uri>`, or Ozone's `<epoch ms>::<uri>`.
///
/// # Errors
///
/// `400 InvalidRequest` "Malformed cursor".
pub fn parse_cursor(c: &str) -> Result<(String, String), XrpcError> {
    let bad = || XrpcError::invalid_request("Malformed cursor");
    let (primary, uri) = c.split_once("::").ok_or_else(bad)?;
    if primary.is_empty() || uri.is_empty() || uri.contains("::") {
        return Err(bad());
    }
    if primary.bytes().all(|b| b.is_ascii_digit()) {
        let ms: i64 = primary.parse().map_err(|_| bad())?;
        let t = chrono::DateTime::from_timestamp_millis(ms).ok_or_else(bad)?;
        return Ok((record::time_string(t), uri.to_owned()));
    }
    Ok((primary.to_owned(), uri.to_owned()))
}

/// The cursor for the page after `(created_at, uri)`.
pub fn cursor_of(created_at: &str, uri: &str) -> String {
    format!("{created_at}::{uri}")
}

/// `listVerifications`' filter from its parameters.
///
/// # Errors
///
/// A bad parameter.
pub fn filter_of(p: &Params) -> Result<Filter, XrpcError> {
    let limit = p.limit(50, 100)?;
    let dids = |k: &str| -> Result<Vec<String>, XrpcError> {
        let all = p.all(k);
        if all.len() > MAX_ITEMS {
            return Err(XrpcError::invalid_request(format!(
                "at most {MAX_ITEMS} {k}"
            )));
        }
        if all.iter().any(|d| Did::new(d).is_err()) {
            return Err(XrpcError::invalid_request(format!("{k} must be DIDs")));
        }
        Ok(all)
    };
    let time = |k: &str| -> Result<Option<String>, XrpcError> {
        match p.one(k) {
            None => Ok(None),
            Some(t) if Datetime::new(t).is_ok() => Ok(Some(t.to_owned())),
            Some(_) => Err(XrpcError::invalid_request(format!(
                "{k} must be a datetime"
            ))),
        }
    };
    let ascending = match p.one("sortDirection") {
        None | Some("desc") => false,
        Some("asc") => true,
        Some(_) => {
            return Err(XrpcError::invalid_request(
                "sortDirection must be asc or desc",
            ));
        }
    };
    Ok(Filter {
        issuers: dids("issuers")?,
        subjects: dids("subjects")?,
        created_after: time("createdAfter")?,
        created_before: time("createdBefore")?,
        is_revoked: p.bool("isRevoked")?,
        acted_via: None,
        // Ozone's wire knows only the stock verification.
        stock_only: true,
        badge: None,
        ascending,
        after: p.one("cursor").map(parse_cursor).transpose()?,
        limit,
    })
}

/// `GET /xrpc/tools.ozone.verification.listVerifications`.
pub async fn list(
    State(r): State<VerificationRoute>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let c = match caller(&r.app, &headers, LIST).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require(c.role, Permission::CasesView) {
        return e.into_response();
    }
    let f = match filter_of(&Params::parse(q.as_deref())) {
        Ok(f) => f,
        Err(e) => return e.into_response(),
    };
    let (rows, next) = match store::list(&r.app.pool, &f).await {
        Ok(x) => x,
        Err(e) => return Error::from(e).into_response(),
    };
    let views = match views(&r, &rows, &[]).await {
        Ok(x) => x,
        Err(e) => return e.into_response(),
    };
    let mut body = json!({"verifications": views});
    if let Some((c, u)) = next {
        body["cursor"] = json!(cursor_of(&c, &u));
    }
    axum::Json(body).into_response()
}

#[cfg(test)]
mod tests;
