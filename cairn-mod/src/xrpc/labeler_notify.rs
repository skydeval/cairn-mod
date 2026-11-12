//! The trusted PDS link's notices to cairn
//! ([`crate::model::labeler::account`], [`crate::model::labeler::managed`]):
//!
//! - `tools.cairn.labeler.notifyAccountCreated` (`{did, handle, createdAt,
//!   pds}`): a PDS that has registered this cairn created a labeler account
//!   for it;
//! - `tools.cairn.labeler.notifyRecordWritten` (`{did, op: "put" | "delete" |
//!   "blob", collection?, rkey?, cid?, at}`,  A4): a write to an
//!   account it manages for this cairn;
//! - `tools.cairn.labeler.notifyAccountReleased` (`{did, at}`): it released
//!   one (no longer locked to cairn).
//!
//! Served on the primary labeler's public origin, all three authed alike
//! (`verified`): the caller's service JWT (`aud` the primary's DID, `lxm`
//! the NSID) is verified like any other, and only a PDS cairn uses the trust
//! link with may call; anything else is `401` and writes nothing. An account
//! cairn asked for is audited as confirmed; one it did not ask for (its key
//! may be misused) is audited as unrequested and shown as a status-header
//! alarm, as is a write cairn did not make.

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use super::AppState;
use crate::error::XrpcError;
use crate::model::labeler::PRIMARY;
use crate::model::labeler::{managed, setup};

/// The account notice's NSID.
pub const NOTIFY_ACCOUNT_CREATED: &str = "tools.cairn.labeler.notifyAccountCreated";
/// The write notice's NSID.
pub const NOTIFY_RECORD_WRITTEN: &str = "tools.cairn.labeler.notifyRecordWritten";
/// The release notice's NSID.
pub const NOTIFY_ACCOUNT_RELEASED: &str = "tools.cairn.labeler.notifyAccountReleased";

/// The checks every notice makes: the primary's origin, and the caller's
/// service JWT for `nsid`. The verified issuer (the PDS's DID), or the
/// refusal.
async fn verified(st: &AppState, headers: &HeaderMap, nsid: &str) -> Result<String, Response> {
    if st.origin.labeler_id != PRIMARY {
        return Err(XrpcError::method_not_implemented().into_response());
    }
    let authorization = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    match st.auth.verify_header(authorization, nsid).await {
        Ok(v) => Ok(v.iss),
        Err(e) => Err(e.to_xrpc().into_response()),
    }
}

fn is_did(v: &Value) -> bool {
    v.as_str().is_some_and(|d| d.starts_with("did:"))
}

/// `POST /xrpc/tools.cairn.labeler.notifyAccountCreated`.
pub async fn notify_account_created(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let iss = match verified(&st, &headers, NOTIFY_ACCOUNT_CREATED).await {
        Ok(i) => i,
        Err(r) => return r,
    };
    let notice: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let well_formed = ["did", "handle", "createdAt", "pds"]
        .iter()
        .all(|k| notice[*k].as_str().is_some_and(|v| !v.is_empty()))
        && is_did(&notice["did"]);
    if !well_formed {
        return XrpcError::invalid_request("did, handle, createdAt and pds are required")
            .into_response();
    }
    match setup::account_notice(&st.pool, &iss, &notice).await {
        Ok(None) => {
            tracing::warn!(event = "labeler_account_notice_refused", iss = %iss);
            XrpcError::authentication_required().into_response()
        }
        Ok(Some(requested)) => {
            if requested {
                tracing::info!(event = "labeler_account_confirmed", iss = %iss,
                               did = notice["did"].as_str());
            } else {
                tracing::error!(event = "labeler_account_unrequested", iss = %iss,
                                did = notice["did"].as_str(), handle = notice["handle"].as_str());
            }
            Json(json!({"requested": requested})).into_response()
        }
        Err(e) => {
            tracing::error!(event = "labeler_account_notice_failed", error = %e);
            XrpcError::internal().into_response()
        }
    }
}

/// `POST /xrpc/tools.cairn.labeler.notifyRecordWritten`: `{matched}`.
pub async fn notify_record_written(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let iss = match verified(&st, &headers, NOTIFY_RECORD_WRITTEN).await {
        Ok(i) => i,
        Err(r) => return r,
    };
    let notice: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let op_ok = matches!(notice["op"].as_str(), Some("put" | "delete" | "blob"));
    let well_formed = is_did(&notice["did"])
        && op_ok
        && notice["at"].as_str().is_some_and(|a| !a.is_empty())
        && ["collection", "rkey", "cid"]
            .iter()
            .all(|k| notice[*k].is_null() || notice[*k].is_string());
    if !well_formed {
        return XrpcError::invalid_request(
            "did, op (put, delete or blob) and at are required; collection, rkey and cid are text",
        )
        .into_response();
    }
    match managed::record_written(&st.pool, &iss, &notice).await {
        Ok(None) => {
            tracing::warn!(event = "labeler_write_notice_refused", iss = %iss);
            XrpcError::authentication_required().into_response()
        }
        Ok(Some(matched)) => {
            if matched {
                tracing::info!(event = "labeler_write_confirmed", iss = %iss,
                               did = notice["did"].as_str(), op = notice["op"].as_str());
            } else {
                tracing::error!(event = "labeler_write_unrequested", iss = %iss,
                                did = notice["did"].as_str(), op = notice["op"].as_str(),
                                collection = notice["collection"].as_str());
            }
            Json(json!({"matched": matched})).into_response()
        }
        Err(e) => {
            tracing::error!(event = "labeler_write_notice_failed", error = %e);
            XrpcError::internal().into_response()
        }
    }
}

/// `POST /xrpc/tools.cairn.labeler.notifyAccountReleased`: `{}`.
pub async fn notify_account_released(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let iss = match verified(&st, &headers, NOTIFY_ACCOUNT_RELEASED).await {
        Ok(i) => i,
        Err(r) => return r,
    };
    let notice: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    if !is_did(&notice["did"]) || notice["at"].as_str().is_none_or(str::is_empty) {
        return XrpcError::invalid_request("did and at are required").into_response();
    }
    match managed::account_released(&st.pool, &iss, &notice).await {
        Ok(None) => {
            tracing::warn!(event = "labeler_release_notice_refused", iss = %iss);
            XrpcError::authentication_required().into_response()
        }
        Ok(Some(())) => {
            tracing::warn!(event = "labeler_account_released", iss = %iss,
                           did = notice["did"].as_str());
            Json(json!({})).into_response()
        }
        Err(e) => {
            tracing::error!(event = "labeler_release_notice_failed", error = %e);
            XrpcError::internal().into_response()
        }
    }
}
