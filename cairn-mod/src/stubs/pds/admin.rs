//! The PDS stub's moderation-service calls beyond the takedown pushes:
//! credential revocation, an account's preferences and the methods a
//! moderation service proxies to its PDS.
//!
//! Every call needs a service token whose `lxm` is the method and, with
//! the stub's `did` set, whose `aud` is that DID (`401 InvalidToken`
//! otherwise), and each is logged with the token's claims.
//!
//! - `com.atproto.temp.revokeAccountCredentials {account}`: answers the
//!   next status of `revokeFail` (a queue) when there is one, after
//!   `revokeDelayMs`; otherwise `200` with no body, and the revocation is
//!   kept in `credentialRevocations` (`{account, at}`). An `account` that
//!   is not a DID is `400 InvalidRequest`.
//! - `app.bsky.actor.getPreferences` (`did` names the account, as a
//!   moderation service asks): `{preferences: preferences[did]}`, `[]`
//!   when none are scripted.
//! - The proxied reads, `tools.ozone.hosting.getAccountHistory`,
//!   `tools.ozone.signature.findCorrelation`, `findRelatedAccounts`,
//!   `searchAccounts` and `com.atproto.admin.searchAccounts`: the body in
//!   `proxied[<nsid>]` when scripted, else an empty answer of the method's
//!   shape.

use axum::Router;
use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};

use crate::stubs::{Ctl, param, params, scripted_status, service_auth_ok, xrpc_error};

/// `com.atproto.temp.revokeAccountCredentials`.
pub const REVOKE: &str = "com.atproto.temp.revokeAccountCredentials";
/// `app.bsky.actor.getPreferences`.
pub const GET_PREFERENCES: &str = "app.bsky.actor.getPreferences";

/// The proxied reads and the empty answer of each.
pub const PROXIED: [(&str, &str); 5] = [
    ("tools.ozone.hosting.getAccountHistory", "events"),
    ("tools.ozone.signature.findCorrelation", "details"),
    ("tools.ozone.signature.findRelatedAccounts", "accounts"),
    ("tools.ozone.signature.searchAccounts", "accounts"),
    ("com.atproto.admin.searchAccounts", "accounts"),
];

async fn revoke(State(c): State<Ctl>, headers: HeaderMap, body: Bytes) -> Response {
    let input: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    c.record_with(
        "POST",
        &format!("/xrpc/{REVOKE}"),
        None,
        &headers,
        json!({"body": input}),
    );
    if !service_auth_ok(&c.state(), &headers, REVOKE) {
        return xrpc_error(401, "InvalidToken");
    }
    let ms = c.state()["revokeDelayMs"].as_u64().unwrap_or(0);
    if ms > 0 {
        tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
    }
    if let Some(f) = crate::stubs::take_scripted(&c, "revokeFail") {
        return xrpc_error(scripted_status(&f), "StubFailure");
    }
    let Some(account) = input["account"]
        .as_str()
        .filter(|a| crate::config::Did::parse(a).is_some())
    else {
        return xrpc_error(400, "InvalidRequest");
    };
    let entry = json!({"account": account, "at": chrono::Utc::now().to_rfc3339()});
    c.update(|s| {
        if let Some(l) = s["credentialRevocations"].as_array_mut() {
            l.push(entry);
        } else {
            s["credentialRevocations"] = json!([entry]);
        }
    });
    axum::http::StatusCode::OK.into_response()
}

async fn read(nsid: &'static str, c: Ctl, headers: HeaderMap, q: Option<String>) -> Response {
    c.record_with(
        "GET",
        &format!("/xrpc/{nsid}"),
        q.as_deref(),
        &headers,
        json!({}),
    );
    let st = c.state();
    let empty_key = if nsid == GET_PREFERENCES {
        None
    } else {
        match PROXIED.iter().find(|(n, _)| *n == nsid) {
            Some((_, k)) => Some(*k),
            None => return xrpc_error(501, "MethodNotImplemented"),
        }
    };
    if !service_auth_ok(&st, &headers, nsid) {
        return xrpc_error(401, "InvalidToken");
    }
    match empty_key {
        None => {
            let p = params(q.as_deref());
            let Some(did) = param(&p, "did") else {
                return xrpc_error(400, "InvalidRequest");
            };
            let prefs = st["preferences"]
                .get(did)
                .cloned()
                .unwrap_or_else(|| json!([]));
            axum::Json(json!({"preferences": prefs})).into_response()
        }
        Some(key) => match st["proxied"].get(nsid) {
            Some(body) => axum::Json(body.clone()).into_response(),
            None => axum::Json(json!({ key: [] })).into_response(),
        },
    }
}

/// The routes.
pub fn router(ctl: Ctl) -> Router {
    let mut r = Router::new()
        .route(&format!("/xrpc/{REVOKE}"), post(revoke))
        .route(
            &format!("/xrpc/{GET_PREFERENCES}"),
            get(
                |State(c): State<Ctl>, h: HeaderMap, RawQuery(q): RawQuery| {
                    read(GET_PREFERENCES, c, h, q)
                },
            ),
        );
    for (nsid, _) in PROXIED {
        r = r.route(
            &format!("/xrpc/{nsid}"),
            get(
                move |State(c): State<Ctl>, h: HeaderMap, RawQuery(q): RawQuery| {
                    read(nsid, c, h, q)
                },
            ),
        );
    }
    r.with_state(ctl)
}
