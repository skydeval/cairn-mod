//! `tools.ozone.set.*`: `querySets`,
//! `getValues`, `upsertSet`, `addValues`, `deleteValues`, `deleteSet`, every
//! one moderator+ (`401 AuthenticationRequired`), reads included, as in
//! Ozone. The logic is [`crate::model::sets`].

use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;
use unicode_segmentation::UnicodeSegmentation;

use super::input::{DEFAULT_JSON_LIMIT, read_json};
use super::moderation::Params;
use super::{AppState, caller};
use crate::auth::roles::{Capability, require};
use crate::error::XrpcError;
use crate::model::sets::{self, SortBy, set_view};

/// `tools.ozone.set.querySets`.
pub const QUERY_SETS: &str = "tools.ozone.set.querySets";
/// `tools.ozone.set.getValues`.
pub const GET_VALUES: &str = "tools.ozone.set.getValues";
/// `tools.ozone.set.upsertSet`.
pub const UPSERT_SET: &str = "tools.ozone.set.upsertSet";
/// `tools.ozone.set.addValues`.
pub const ADD_VALUES: &str = "tools.ozone.set.addValues";
/// `tools.ozone.set.deleteValues`.
pub const DELETE_VALUES: &str = "tools.ozone.set.deleteValues";
/// `tools.ozone.set.deleteSet`.
pub const DELETE_SET: &str = "tools.ozone.set.deleteSet";

async fn moderator(st: &AppState, headers: &HeaderMap, nsid: &str) -> Result<String, Response> {
    let c = caller(st, headers, nsid)
        .await
        .map_err(IntoResponse::into_response)?;
    require(c.role, Capability::Enforce).map_err(IntoResponse::into_response)?;
    Ok(c.did)
}

/// The lexicon's `name` bound (`lex/set/upsertSet.json`): 3–128
/// characters.
fn check_name(name: &str) -> Result<(), XrpcError> {
    let n = name.chars().count();
    if (3..=128).contains(&n) {
        Ok(())
    } else {
        Err(XrpcError::invalid_request(
            "name must be 3 to 128 characters",
        ))
    }
}

/// `GET /xrpc/tools.ozone.set.querySets`.
pub async fn query_sets(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    if let Err(r) = moderator(&st, &headers, QUERY_SETS).await {
        return r;
    }
    let p = Params::parse(q.as_deref());
    let r = async {
        let limit = p.limit(50, 100)?;
        let sort = SortBy::parse(p.one("sortBy"))?;
        let asc = match p.one("sortDirection") {
            None | Some("asc") => true,
            Some("desc") => false,
            Some(_) => {
                return Err(XrpcError::invalid_request("sortDirection must be asc or desc").into());
            }
        };
        sets::query(
            &st.pool,
            st.origin.labeler_id,
            limit,
            p.one("cursor"),
            p.one("namePrefix"),
            sort,
            asc,
        )
        .await
    }
    .await;
    match r {
        Ok((rows, cursor)) => {
            let mut v = json!({"sets": rows.iter().map(set_view).collect::<Vec<_>>()});
            if let Some(c) = cursor {
                v["cursor"] = c.into();
            }
            axum::Json(v).into_response()
        }
        Err(e) => e.into_response(),
    }
}

/// `GET /xrpc/tools.ozone.set.getValues`.
pub async fn get_values(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    if let Err(r) = moderator(&st, &headers, GET_VALUES).await {
        return r;
    }
    let p = Params::parse(q.as_deref());
    let Some(name) = p.one("name") else {
        return XrpcError::invalid_request("name is required").into_response();
    };
    let limit = match p.limit(100, 1000) {
        Ok(l) => l,
        Err(e) => return e.into_response(),
    };
    match sets::values(&st.pool, st.origin.labeler_id, name, limit, p.one("cursor")).await {
        Ok((set, values, cursor)) => {
            let mut v = json!({"set": set_view(&set), "values": values});
            if let Some(c) = cursor {
                v["cursor"] = c.into();
            }
            axum::Json(v).into_response()
        }
        Err(e) => e.into_response(),
    }
}

#[derive(Deserialize)]
struct UpsertInput {
    name: String,
    #[serde(default)]
    description: Option<String>,
}

/// `POST /xrpc/tools.ozone.set.upsertSet`.
pub async fn upsert_set(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let did = match moderator(&st, &headers, UPSERT_SET).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    let i: UpsertInput = match read_json(&body, DEFAULT_JSON_LIMIT) {
        Ok(i) => i,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = check_name(&i.name) {
        return e.into_response();
    }
    if i.description
        .as_deref()
        .is_some_and(|d| d.graphemes(true).count() > 1024)
    {
        return XrpcError::invalid_request("description must be at most 1024 graphemes")
            .into_response();
    }
    if i.name.contains('\0') || i.description.as_deref().is_some_and(|d| d.contains('\0')) {
        return XrpcError::invalid_request("no U+0000 allowed").into_response();
    }
    match sets::upsert(
        &st.pool,
        st.origin.labeler_id,
        &did,
        &i.name,
        i.description.as_deref(),
    )
    .await
    {
        Ok(row) => axum::Json(set_view(&row)).into_response(),
        Err(e) => e.into_response(),
    }
}

#[derive(Deserialize)]
struct ValuesInput {
    name: String,
    values: Vec<String>,
}

fn read_values(body: &[u8], max: Option<usize>) -> Result<ValuesInput, XrpcError> {
    let i: ValuesInput = read_json(body, DEFAULT_JSON_LIMIT)?;
    if i.values.is_empty() || max.is_some_and(|m| i.values.len() > m) {
        return Err(XrpcError::invalid_request(match max {
            Some(_) => "values must hold 1 to 1000 values",
            None => "values must hold at least one value",
        }));
    }
    if i.values.iter().any(|v| v.contains('\0')) {
        return Err(XrpcError::invalid_request("no U+0000 allowed"));
    }
    Ok(i)
}

/// `POST /xrpc/tools.ozone.set.addValues`: an empty 200.
pub async fn add_values(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let did = match moderator(&st, &headers, ADD_VALUES).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    let i = match read_values(&body, Some(1000)) {
        Ok(i) => i,
        Err(e) => return e.into_response(),
    };
    match sets::add_values(&st.pool, st.origin.labeler_id, &did, &i.name, &i.values).await {
        Ok(()) => StatusCode::OK.into_response(),
        Err(e) => e.into_response(),
    }
}

/// `POST /xrpc/tools.ozone.set.deleteValues`: an empty 200.
pub async fn delete_values(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let did = match moderator(&st, &headers, DELETE_VALUES).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    let i = match read_values(&body, None) {
        Ok(i) => i,
        Err(e) => return e.into_response(),
    };
    match sets::delete_values(&st.pool, st.origin.labeler_id, &did, &i.name, &i.values).await {
        Ok(()) => StatusCode::OK.into_response(),
        Err(e) => e.into_response(),
    }
}

#[derive(Deserialize)]
struct NameInput {
    name: String,
}

/// `POST /xrpc/tools.ozone.set.deleteSet`: `{}`.
pub async fn delete_set(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let did = match moderator(&st, &headers, DELETE_SET).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    let i: NameInput = match read_json(&body, DEFAULT_JSON_LIMIT) {
        Ok(i) => i,
        Err(e) => return e.into_response(),
    };
    match sets::delete_set(&st.pool, st.origin.labeler_id, &did, &i.name).await {
        Ok(()) => axum::Json(json!({})).into_response(),
        Err(e) => e.into_response(),
    }
}

#[cfg(test)]
mod tests;
