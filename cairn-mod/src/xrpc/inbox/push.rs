//! A push worker's three methods (Ozone's): `claimPushNotifications`,
//! `ackPushNotifications` and `getPushPreference`. The work itself is
//! [`crate::model::inbox::push`].
//!
//! The caller is a team member holding `inbox.push` on the origin's labeler,
//! and works on that labeler's notifications alone. A member without it gets
//! Ozone's `401` text. The order is the token, the permission, the input,
//! then `501 MethodNotImplemented` while `[inbox] push_enabled` is off. An
//! unknown key or parameter is `400`.

use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use super::internal;
use super::time::serve;
use crate::auth::roles::Permission;
use crate::error::{Error, XrpcError};
use crate::model::inbox::push::{self, Category};
use crate::xrpc::input::{DEFAULT_JSON_LIMIT, read_json};
use crate::xrpc::{AppState, caller};

/// `tools.ozone.inbox.claimPushNotifications`.
pub const CLAIM: &str = "tools.ozone.inbox.claimPushNotifications";
/// `tools.ozone.inbox.ackPushNotifications`.
pub const ACK: &str = "tools.ozone.inbox.ackPushNotifications";
/// `tools.ozone.inbox.getPushPreference`.
pub const GET_PREFERENCE: &str = "tools.ozone.inbox.getPushPreference";

/// The most items a claim gives or an acknowledgement takes.
const MAX: usize = 100;

/// The token and the permission.
async fn worker(st: &AppState, headers: &HeaderMap, nsid: &str) -> Result<(), XrpcError> {
    let c = caller(st, headers, nsid).await?;
    if c.role.is_some_and(|g| g.has(Permission::InboxPush)) {
        Ok(())
    } else {
        Err(XrpcError::authentication_required_msg(
            "Must be a moderator to manage push work",
        ))
    }
}

fn enabled(st: &AppState) -> Result<(), XrpcError> {
    if st.config.inbox.push_enabled {
        Ok(())
    } else {
        Err(XrpcError::method_not_implemented())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimInput {
    #[serde(default)]
    limit: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AckInput {
    items: Vec<AckItem>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AckItem {
    id: i64,
    lease_token: String,
}

async fn claim(st: &AppState, headers: &HeaderMap, body: &[u8]) -> Result<Value, Error> {
    worker(st, headers, CLAIM).await?;
    let input: ClaimInput = read_json(body, DEFAULT_JSON_LIMIT)?;
    let limit = input.limit.unwrap_or(50);
    if !(1..=100).contains(&limit) {
        return Err(XrpcError::invalid_request("limit must be 1 to 100").into());
    }
    enabled(st)?;
    let c = push::claim(&st.pool, st.origin.labeler_id, limit).await?;
    let items: Vec<Value> = c
        .items
        .into_iter()
        .map(|i| {
            let mut v = json!({
                "id": i.id,
                "leaseToken": i.token,
                "recipientDid": i.recipient,
                "reason": i.reason,
                "target": i.target,
                "createdAt": serve(i.created_at),
                "category": i.category.as_str(),
            });
            if let Some(h) = i.suspension_hours {
                v["suspensionDurationHours"] = h.into();
            }
            v
        })
        .collect();
    Ok(json!({
        "notifications": items,
        "processed": c.processed,
        "expired": c.expired,
        "suppressed": c.suppressed,
    }))
}

async fn ack(st: &AppState, headers: &HeaderMap, body: &[u8]) -> Result<Value, Error> {
    worker(st, headers, ACK).await?;
    let input: AckInput = read_json(body, DEFAULT_JSON_LIMIT)?;
    if !(1..=MAX).contains(&input.items.len()) {
        return Err(XrpcError::invalid_request("items must hold 1 to 100").into());
    }
    if input.items.iter().any(|i| i.lease_token.len() > 64) {
        return Err(XrpcError::invalid_request("leaseToken must be at most 64 bytes").into());
    }
    enabled(st)?;
    let items: Vec<(i64, String)> = input
        .items
        .into_iter()
        .map(|i| (i.id, i.lease_token))
        .collect();
    let done = push::acknowledge(&st.pool, st.origin.labeler_id, &items).await?;
    Ok(json!({"acknowledged": done}))
}

/// `recipientDid` and `category`, each once, and nothing else.
fn preference_params(q: Option<&str>) -> Result<(String, Category), XrpcError> {
    let (mut did, mut category) = (None, None);
    for (k, v) in url::form_urlencoded::parse(q.unwrap_or("").as_bytes()) {
        let slot = match k.as_ref() {
            "recipientDid" => &mut did,
            "category" => &mut category,
            _ => return Err(XrpcError::invalid_request("Unknown parameter")),
        };
        if slot.replace(v.into_owned()).is_some() {
            return Err(XrpcError::invalid_request("A parameter was given twice"));
        }
    }
    let did = did
        .filter(|d| crate::model::subject::Subject::account(d).is_ok())
        .ok_or_else(|| XrpcError::invalid_request("recipientDid must be a DID"))?;
    let category = category
        .as_deref()
        .and_then(Category::parse)
        .ok_or_else(|| {
            XrpcError::invalid_request("category must be one of reports, account, labels")
        })?;
    Ok((did, category))
}

async fn preference(st: &AppState, headers: &HeaderMap, q: Option<&str>) -> Result<Value, Error> {
    worker(st, headers, GET_PREFERENCE).await?;
    let (did, category) = preference_params(q)?;
    enabled(st)?;
    Ok(json!({"enabled": push::wants(&st.pool, &did, category).await?}))
}

fn answer(r: Result<Value, Error>) -> Response {
    match r {
        Ok(v) => axum::Json(v).into_response(),
        Err(e) => internal(e),
    }
}

/// `POST /xrpc/tools.ozone.inbox.claimPushNotifications`.
pub async fn claim_push_notifications(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    answer(claim(&st, &headers, &body).await)
}

/// `POST /xrpc/tools.ozone.inbox.ackPushNotifications`.
pub async fn ack_push_notifications(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    answer(ack(&st, &headers, &body).await)
}

/// `GET /xrpc/tools.ozone.inbox.getPushPreference`.
pub async fn get_push_preference(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    answer(preference(&st, &headers, q.as_deref()).await)
}
