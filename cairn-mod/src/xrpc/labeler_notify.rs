//! `tools.cairn.labeler.notifyAccountCreated` (the trusted PDS link,
//! [`crate::model::labeler::account`]): a PDS that has registered this
//! cairn says it created a labeler account for it.
//!
//! Served on the primary labeler's public origin. The caller's service JWT
//! (`aud` the primary's DID, `lxm` this NSID) is verified like any other;
//! only a PDS cairn has asked for a trusted-path account may call
//! ([`setup::account_notice`]); anything else is `401` and writes nothing.
//! An account cairn asked for is audited as confirmed; one it did not ask
//! for (its key may be misused) is audited as unrequested and shown as a
//! status-header alarm.

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use super::AppState;
use crate::error::XrpcError;
use crate::model::labeler::PRIMARY;
use crate::model::labeler::setup;

/// The NSID.
pub const NOTIFY_ACCOUNT_CREATED: &str = "tools.cairn.labeler.notifyAccountCreated";

/// `POST /xrpc/tools.cairn.labeler.notifyAccountCreated`.
pub async fn notify_account_created(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if st.origin.labeler_id != PRIMARY {
        return XrpcError::method_not_implemented().into_response();
    }
    let authorization = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let verified = match st
        .auth
        .verify_header(authorization, NOTIFY_ACCOUNT_CREATED)
        .await
    {
        Ok(v) => v,
        Err(e) => return e.to_xrpc().into_response(),
    };
    let notice: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let well_formed = ["did", "handle", "createdAt", "pds"]
        .iter()
        .all(|k| notice[*k].as_str().is_some_and(|v| !v.is_empty()))
        && notice["did"]
            .as_str()
            .is_some_and(|d| d.starts_with("did:"));
    if !well_formed {
        return XrpcError::invalid_request("did, handle, createdAt and pds are required")
            .into_response();
    }
    match setup::account_notice(&st.pool, &verified.iss, &notice).await {
        Ok(None) => {
            tracing::warn!(event = "labeler_account_notice_refused", iss = %verified.iss);
            XrpcError::authentication_required().into_response()
        }
        Ok(Some(requested)) => {
            if requested {
                tracing::info!(event = "labeler_account_confirmed", iss = %verified.iss,
                               did = notice["did"].as_str());
            } else {
                tracing::error!(event = "labeler_account_unrequested", iss = %verified.iss,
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
