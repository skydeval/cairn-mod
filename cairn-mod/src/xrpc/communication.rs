//! `tools.ozone.communication.*`:
//! `listTemplates`, `createTemplate`, `updateTemplate`, `deleteTemplate`,
//! each moderator+ (`401 AuthenticationRequired` with Ozone's message),
//! replacing the old `501`. The logic is
//! [`crate::communication::templates`].

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

use super::input::{DEFAULT_JSON_LIMIT, read_json};
use super::{AppState, caller};
use crate::communication::templates::{
    self, MAX_CONTENT_BYTES, NewTemplate, TemplatePatch, Verb, template_view,
};
use crate::error::XrpcError;

/// `tools.ozone.communication.listTemplates`.
pub const LIST_TEMPLATES: &str = "tools.ozone.communication.listTemplates";
/// `tools.ozone.communication.createTemplate`.
pub const CREATE_TEMPLATE: &str = "tools.ozone.communication.createTemplate";
/// `tools.ozone.communication.updateTemplate`.
pub const UPDATE_TEMPLATE: &str = "tools.ozone.communication.updateTemplate";
/// `tools.ozone.communication.deleteTemplate`.
pub const DELETE_TEMPLATE: &str = "tools.ozone.communication.deleteTemplate";

/// A template body's JSON bound: the content's 256 KiB, escaped, with room.
const BODY_LIMIT: usize = 2 * MAX_CONTENT_BYTES + DEFAULT_JSON_LIMIT;

async fn moderator(
    st: &AppState,
    headers: &HeaderMap,
    nsid: &str,
    verb: Verb,
) -> Result<String, Response> {
    let c = caller(st, headers, nsid)
        .await
        .map_err(IntoResponse::into_response)?;
    templates::require_moderator(c.role, verb).map_err(IntoResponse::into_response)?;
    Ok(c.did)
}

/// After a template write: the missing strike-template log.
async fn after_write(st: &AppState) {
    templates::check_strike_template(&st.pool, st.config.ui.strike_email_template_id).await;
}

/// `GET /xrpc/tools.ozone.communication.listTemplates`.
pub async fn list_templates(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = moderator(&st, &headers, LIST_TEMPLATES, Verb::List).await {
        return r;
    }
    match templates::list(&st.pool, st.origin.labeler_id).await {
        Ok(rows) => axum::Json(json!({
            "communicationTemplates": rows.iter().map(template_view).collect::<Vec<_>>(),
        }))
        .into_response(),
        Err(e) => e.into_response(),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateInput {
    name: String,
    content_markdown: String,
    subject: String,
    #[serde(default)]
    lang: Option<String>,
    #[serde(default)]
    created_by: Option<String>,
}

/// `POST /xrpc/tools.ozone.communication.createTemplate`.
pub async fn create_template(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let did = match moderator(&st, &headers, CREATE_TEMPLATE, Verb::Create).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    let i: CreateInput = match read_json(&body, BODY_LIMIT) {
        Ok(i) => i,
        Err(e) => return e.into_response(),
    };
    // Required, then ignored: the row records the caller.
    if i.created_by.is_none() {
        return XrpcError::invalid_request("createdBy field is required").into_response();
    }
    let t = NewTemplate {
        name: i.name,
        content_markdown: i.content_markdown,
        subject: i.subject,
        lang: i.lang,
    };
    match templates::create(&st.pool, st.origin.labeler_id, &did, &t).await {
        Ok(row) => {
            after_write(&st).await;
            axum::Json(template_view(&row)).into_response()
        }
        Err(e) => e.into_response(),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateInput {
    id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    lang: Option<String>,
    #[serde(default)]
    content_markdown: Option<String>,
    #[serde(default)]
    subject: Option<String>,
    #[serde(default)]
    disabled: Option<bool>,
    #[serde(default)]
    updated_by: Option<String>,
}

/// `POST /xrpc/tools.ozone.communication.updateTemplate`.
pub async fn update_template(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let did = match moderator(&st, &headers, UPDATE_TEMPLATE, Verb::Update).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    let i: UpdateInput = match read_json(&body, BODY_LIMIT) {
        Ok(i) => i,
        Err(e) => return e.into_response(),
    };
    let id = match templates::parse_id(&i.id) {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };
    if i.updated_by.is_none() {
        return XrpcError::invalid_request("updatedBy field is required").into_response();
    }
    let p = TemplatePatch {
        name: i.name,
        content_markdown: i.content_markdown,
        subject: i.subject,
        lang: i.lang,
        disabled: i.disabled,
    };
    match templates::update(&st.pool, st.origin.labeler_id, &did, id, &p).await {
        Ok(row) => {
            after_write(&st).await;
            axum::Json(template_view(&row)).into_response()
        }
        Err(e) => e.into_response(),
    }
}

#[derive(Deserialize)]
struct DeleteInput {
    id: String,
}

/// `POST /xrpc/tools.ozone.communication.deleteTemplate`: an empty `200`.
pub async fn delete_template(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let did = match moderator(&st, &headers, DELETE_TEMPLATE, Verb::Delete).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    let i: DeleteInput = match read_json(&body, DEFAULT_JSON_LIMIT) {
        Ok(i) => i,
        Err(e) => return e.into_response(),
    };
    let id = match templates::parse_id(&i.id) {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };
    match templates::delete(&st.pool, st.origin.labeler_id, &did, id).await {
        Ok(()) => {
            after_write(&st).await;
            StatusCode::OK.into_response()
        }
        Err(e) => e.into_response(),
    }
}
