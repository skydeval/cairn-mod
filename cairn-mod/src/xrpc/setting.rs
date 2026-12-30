//! `tools.ozone.setting.*`: `listOptions`,
//! `upsertOption` and `removeOptions`, every one triage+ with the further gates of
//! [`crate::model::settings`]. They replace the old empty `listOptions`.

use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use super::input::{DEFAULT_JSON_LIMIT, read_json};
use super::moderation::Params;
use super::{AppState, caller};
#[cfg(test)]
use crate::auth::roles::Role;
use crate::auth::roles::{Grants, Permission, require};
use crate::error::{Error, XrpcError};
use crate::model::settings::{self, ListQuery, Scope, Upsert, option_view};

/// `tools.ozone.setting.listOptions`.
pub const LIST_OPTIONS: &str = "tools.ozone.setting.listOptions";
/// `tools.ozone.setting.upsertOption`.
pub const UPSERT_OPTION: &str = "tools.ozone.setting.upsertOption";
/// `tools.ozone.setting.removeOptions`.
pub const REMOVE_OPTIONS: &str = "tools.ozone.setting.removeOptions";

async fn member(
    st: &AppState,
    headers: &HeaderMap,
    nsid: &str,
) -> Result<(String, Grants), Response> {
    let c = caller(st, headers, nsid)
        .await
        .map_err(IntoResponse::into_response)?;
    let role = require(c.role, Permission::CasesView).map_err(IntoResponse::into_response)?;
    Ok((c.did, role))
}

/// The `listOptions` answer for `caller`.
///
/// # Errors
///
/// `400 InvalidRequest`; a database error.
pub async fn list_page(st: &AppState, caller: &str, p: &Params) -> Result<Value, Error> {
    let keys = p.all("keys");
    if keys.len() > 100 {
        return Err(XrpcError::invalid_request("at most 100 keys").into());
    }
    let q = ListQuery {
        limit: p.limit(50, 100)?,
        cursor: p.one("cursor").map(str::to_owned),
        scope: p.one("scope").map(str::to_owned),
        prefix: p.one("prefix").map(str::to_owned),
        keys,
    };
    let (rows, cursor) = settings::list(
        &st.pool,
        st.origin.labeler_id,
        st.config.service.did.as_str(),
        caller,
        &q,
    )
    .await?;
    let mut v = json!({"options": rows.iter().map(option_view).collect::<Vec<_>>()});
    if let Some(c) = cursor {
        v["cursor"] = c.into();
    }
    Ok(v)
}

/// `GET /xrpc/tools.ozone.setting.listOptions`.
pub async fn list_options(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let (did, _) = match member(&st, &headers, LIST_OPTIONS).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    match list_page(&st, &did, &Params::parse(q.as_deref())).await {
        Ok(v) => axum::Json(v).into_response(),
        Err(e) => e.into_response(),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpsertInput {
    key: String,
    scope: String,
    value: Value,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    manager_role: Option<String>,
}

/// The lexicon's shape checks of an `upsertOption` body: `key` an NSID,
/// `description` at most 2000 bytes.
fn check_upsert(i: &UpsertInput) -> Result<(), XrpcError> {
    if proto_blue::syntax::Nsid::new(&i.key).is_err() {
        return Err(XrpcError::invalid_request("key must be an NSID"));
    }
    if i.description.as_ref().is_some_and(|d| d.len() > 2000) {
        return Err(XrpcError::invalid_request(
            "description must be at most 2000 characters",
        ));
    }
    unknown_scope_gate(&i.scope, settings::is_priority_key(&i.key))
}

/// `scope` is a known-values string: any value other than `personal` acts
/// as instance (Ozone), except that the priority keys need `instance`
/// exactly.
fn unknown_scope_gate(scope: &str, priority: bool) -> Result<(), XrpcError> {
    if priority && scope != "instance" {
        return Err(XrpcError::invalid_request(
            "Report priority settings must have instance scope",
        ));
    }
    Ok(())
}

/// `POST /xrpc/tools.ozone.setting.upsertOption`.
pub async fn upsert_option(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (did, role) = match member(&st, &headers, UPSERT_OPTION).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let input: UpsertInput = match read_json(&body, DEFAULT_JSON_LIMIT) {
        Ok(i) => i,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = check_upsert(&input) {
        return e.into_response();
    }
    let u = Upsert {
        key: input.key,
        scope: Scope::of(Some(&input.scope)),
        value: input.value,
        description: input.description,
        manager_role: input.manager_role,
    };
    match settings::upsert(
        &st.pool,
        st.origin.labeler_id,
        st.config.service.did.as_str(),
        &did,
        role,
        &u,
    )
    .await
    {
        Ok(row) => axum::Json(json!({"option": option_view(&row)})).into_response(),
        Err(e) => e.into_response(),
    }
}

#[derive(Deserialize)]
struct RemoveInput {
    keys: Vec<String>,
    scope: String,
}

/// `POST /xrpc/tools.ozone.setting.removeOptions`.
pub async fn remove_options(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (did, role) = match member(&st, &headers, REMOVE_OPTIONS).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let input: RemoveInput = match read_json(&body, DEFAULT_JSON_LIMIT) {
        Ok(i) => i,
        Err(e) => return e.into_response(),
    };
    if input.keys.is_empty() || input.keys.len() > 200 {
        return XrpcError::invalid_request("keys must hold 1 to 200 keys").into_response();
    }
    if let Err(e) = unknown_scope_gate(
        &input.scope,
        input.keys.iter().any(|k| settings::is_priority_key(k)),
    ) {
        return e.into_response();
    }
    match settings::remove(
        &st.pool,
        st.origin.labeler_id,
        st.config.service.did.as_str(),
        &did,
        role,
        &input.keys,
        Scope::of(Some(&input.scope)),
    )
    .await
    {
        Ok(_) => axum::Json(json!({})).into_response(),
        Err(e) => e.into_response(),
    }
}

#[cfg(test)]
mod tests;
