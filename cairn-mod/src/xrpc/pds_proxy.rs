//! The methods a moderation service passes to a PDS, and the server's
//! capabilities:
//!
//! - `com.atproto.temp.revokeAccountCredentials {account}`
//!   (`credentials.revoke`, the event's own permission: the two have the
//!   same effect and this one leaves no record): the account's PDS,
//!   resolved fresh, must be a configured `[[enforcement.pds]]` target
//!   (`400 InvalidRequest` "PDS not configured"); then the same call as the
//!   event's, and no event. A failure answers `502 UpstreamFailure`;
//! - `tools.ozone.moderation.getAccountPreferences?did=` (`takedowns`, since
//!   it reads private settings): the account's
//!   `app.bsky.actor.getPreferences` at its PDS, only when that PDS is a
//!   configured target, with service auth for the DID the PDS's
//!   `describeServer` names (Ozone's rule);
//! - `tools.ozone.hosting.getAccountHistory`,
//!   `tools.ozone.signature.findCorrelation`, `findRelatedAccounts`,
//!   `searchAccounts` and `com.atproto.admin.searchAccounts`
//!   (`privacy.view`, since the PDS answers cairn as an admin, with emails
//!   and IP matches): passed with the caller's query to `[enforcement]
//!   admin_pds` (default the first PDS target), or `400 InvalidRequest`
//!   "PDS not configured" without targets;
//! - `tools.ozone.server.getCapabilities`, unauthenticated as in Ozone:
//!   `{notifications: {channels: ["inApp"]}}`, with `push` while `[inbox]
//!   push_enabled` is on.
//!
//! Every PDS call goes through the target's client, so its `headers_file`
//! entries go with it. A PDS's own XRPC error is answered as it came (its
//! status and body); anything else it answers is `502 UpstreamFailure`.

use axum::Router;
use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::Deserialize;
use serde_json::json;

use super::{AppState, caller};
use crate::auth::roles::{Permission, require};
use crate::clients::http::Answer;
use crate::clients::pds::{PushOutcome, xrpc_error_name};
use crate::error::XrpcError;
use crate::intake::emit::{account_target, pds_not_configured};
use crate::outside::pds::PdsCalls;

/// `com.atproto.temp.revokeAccountCredentials`.
pub const REVOKE: &str = crate::clients::pds::REVOKE_ACCOUNT_CREDENTIALS;
/// `tools.ozone.moderation.getAccountPreferences`.
pub const GET_ACCOUNT_PREFERENCES: &str = "tools.ozone.moderation.getAccountPreferences";
/// `tools.ozone.server.getCapabilities`.
pub const GET_CAPABILITIES: &str = "tools.ozone.server.getCapabilities";
/// The reads passed to `[enforcement] admin_pds`.
pub const PROXIED: [&str; 5] = [
    "tools.ozone.hosting.getAccountHistory",
    "tools.ozone.signature.findCorrelation",
    "tools.ozone.signature.findRelatedAccounts",
    "tools.ozone.signature.searchAccounts",
    "com.atproto.admin.searchAccounts",
];

fn calls(st: &AppState) -> Result<&dyn PdsCalls, XrpcError> {
    st.pds_calls.as_deref().ok_or_else(|| {
        tracing::error!(event = "pds_calls_missing");
        XrpcError::internal()
    })
}

fn upstream(why: impl std::fmt::Display) -> XrpcError {
    XrpcError::new(
        StatusCode::BAD_GATEWAY,
        "UpstreamFailure",
        Some(why.to_string()),
    )
}

/// A PDS's answer as the caller's: a `200` JSON body as it is, a PDS's XRPC
/// error with its status and body, anything else `502`.
fn pass_on<E: std::fmt::Display>(answer: Result<Answer, E>) -> Response {
    match answer {
        Ok(a) if a.status == 200 => match serde_json::from_slice::<serde_json::Value>(&a.body) {
            Ok(v) => axum::Json(v).into_response(),
            Err(_) => upstream("the PDS answered with a body that is not JSON").into_response(),
        },
        Ok(a) if (400..600).contains(&a.status) && xrpc_error_name(&a).is_some() => {
            let status = StatusCode::from_u16(a.status).unwrap_or(StatusCode::BAD_GATEWAY);
            (
                status,
                [(axum::http::header::CONTENT_TYPE, "application/json")],
                a.body,
            )
                .into_response()
        }
        Ok(a) => upstream(format!("the PDS answered {}", a.status)).into_response(),
        Err(e) => upstream(e).into_response(),
    }
}

#[derive(Deserialize)]
struct RevokeInput {
    account: String,
}

/// `POST /xrpc/com.atproto.temp.revokeAccountCredentials`.
async fn revoke(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let r = async {
        let c = caller(&st, &headers, REVOKE).await?;
        require(c.role, Permission::CredentialsRevoke)?;
        let inp: RevokeInput = super::input::parse_json(&body)?;
        if crate::config::Did::parse(&inp.account).is_none() {
            return Err(XrpcError::invalid_request("account must be a DID"));
        }
        let calls = calls(&st)?;
        let (host, target) =
            account_target(calls, &st.config.enforcement.pds, &inp.account).await?;
        // A stop refuses it before anything is sent.
        st.stop.refuse()?;
        match calls.revoke(&host, &target.did, &inp.account).await {
            PushOutcome::Success => {
                tracing::info!(event = "credentials_revoked_proxied", did = %inp.account,
                               host = %target.url, by = %c.did);
                Ok(())
            }
            PushOutcome::MayHaveApplied(why)
            | PushOutcome::Unreachable(why)
            | PushOutcome::Failure(why) => Err(upstream(format!(
                "the PDS did not revoke the credentials: {why}"
            ))),
            PushOutcome::RateLimited { .. } => Err(upstream(
                "the PDS did not revoke the credentials: status 429",
            )),
        }
    }
    .await;
    match r {
        Ok(()) => StatusCode::OK.into_response(),
        Err(e) => e.into_response(),
    }
}

fn query_pairs(q: Option<&str>) -> Vec<(String, String)> {
    url::form_urlencoded::parse(q.unwrap_or("").as_bytes())
        .into_owned()
        .collect()
}

/// `GET /xrpc/tools.ozone.moderation.getAccountPreferences?did=`.
async fn get_account_preferences(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let r = async {
        let c = caller(&st, &headers, GET_ACCOUNT_PREFERENCES).await?;
        require(c.role, Permission::Takedowns)?;
        let pairs = query_pairs(q.as_deref());
        let did = pairs
            .iter()
            .find(|(k, _)| k == "did")
            .map(|(_, v)| v.clone())
            .filter(|d| crate::config::Did::parse(d).is_some())
            .ok_or_else(|| XrpcError::invalid_request("did must be a DID"))?;
        let calls = calls(&st)?;
        // Only a configured target trusts cairn; the token is for the DID
        // the PDS names itself (`describeServer`), as Ozone addresses it.
        let (host, _) = account_target(calls, &st.config.enforcement.pds, &did).await?;
        Ok::<_, XrpcError>(calls.get_preferences(&host, &did).await)
    }
    .await;
    match r {
        Ok(a) => pass_on(a),
        Err(e) => e.into_response(),
    }
}

/// One of [`PROXIED`], to `[enforcement] admin_pds`.
async fn proxied(
    nsid: &'static str,
    st: AppState,
    headers: HeaderMap,
    q: Option<String>,
) -> Response {
    let r = async {
        let c = caller(&st, &headers, nsid).await?;
        require(c.role, Permission::PrivacyView)?;
        let target = st
            .config
            .enforcement
            .admin_target()
            .ok_or_else(pds_not_configured)?;
        let host =
            url::Url::parse(target.current.url.as_str()).map_err(|_| XrpcError::internal())?;
        let calls = calls(&st)?;
        let pairs = query_pairs(q.as_deref());
        Ok::<_, XrpcError>(
            calls
                .proxy(&host, target.current.did.as_str(), nsid, &pairs)
                .await,
        )
    }
    .await;
    match r {
        Ok(a) => pass_on(a),
        Err(e) => e.into_response(),
    }
}

/// `GET /xrpc/tools.ozone.server.getCapabilities`, with no auth.
async fn get_capabilities(State(st): State<AppState>) -> Response {
    let channels: &[&str] = if st.config.inbox.push_enabled {
        &["inApp", "push"]
    } else {
        &["inApp"]
    };
    axum::Json(json!({"notifications": {"channels": channels}})).into_response()
}

/// The routes, on a moderation labeler's origin.
pub fn routes(r: Router<AppState>) -> Router<AppState> {
    let mut r = r
        .route(&format!("/xrpc/{REVOKE}"), post(revoke))
        .route(
            &format!("/xrpc/{GET_ACCOUNT_PREFERENCES}"),
            get(get_account_preferences),
        )
        .route(&format!("/xrpc/{GET_CAPABILITIES}"), get(get_capabilities));
    for nsid in PROXIED {
        r = r.route(
            &format!("/xrpc/{nsid}"),
            get(
                move |State(st): State<AppState>, h: HeaderMap, RawQuery(q): RawQuery| {
                    proxied(nsid, st, h, q)
                },
            ),
        );
    }
    r
}
