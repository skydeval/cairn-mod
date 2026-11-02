//! `tools.ozone.server.getConfig` and `tools.ozone.setting.listOptions`
//!, both triage+.
//!
//! **getConfig** mirrors Ozone's answer (`api/server/getConfig.ts`):
//! `viewer.role` as the `tools.ozone.team.defs#role…` token, `appview.url`
//! (the stock UI builds an unauthenticated appview agent from it) and
//! `pds.url` (the stock UI shows takedown actions only when it is set).
//! cairn takes down in every mode (labels, and PDS pushes to a configured
//! `[[enforcement.pds]]` target in every mode, L67), so `pds.url` is the
//! first `[[enforcement.pds]]` target, else cairn's own public URL; it does
//! not depend on the mode. `chat`, `blobDivert` and `verifierDid` are left out: cairn
//! has no chat, blob divert or verifier.
//!
//! **listOptions** answers `{options: []}` in .

use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use serde_json::json;

use super::{AppState, caller};
use crate::auth::roles::{Capability, Role, require};
use crate::config::Config;

/// `tools.ozone.server.getConfig`.
pub const GET_CONFIG: &str = "tools.ozone.server.getConfig";
/// `tools.ozone.setting.listOptions`.
pub const LIST_OPTIONS: &str = "tools.ozone.setting.listOptions";

/// A role's `tools.ozone.team.defs` token.
pub fn role_token(role: Role) -> &'static str {
    match role {
        Role::Admin => "tools.ozone.team.defs#roleAdmin",
        Role::Moderator => "tools.ozone.team.defs#roleModerator",
        Role::Triage => "tools.ozone.team.defs#roleTriage",
    }
}

/// The getConfig body for a caller of `role`.
pub fn config_body(config: &Config, role: Role) -> serde_json::Value {
    let appview = config
        .hydration
        .appview_url
        .as_ref()
        .unwrap_or(&config.hydration.fallback_appview_url);
    let pds = config
        .enforcement
        .pds
        .first()
        .map_or(&config.service.public_url, |t| &t.current.url);
    json!({
        "appview": {"url": appview.as_str()},
        "pds": {"url": pds.as_str()},
        "viewer": {"role": role_token(role)},
    })
}

/// `GET /xrpc/tools.ozone.server.getConfig`.
pub async fn get_config(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let c = match caller(&st, &headers, GET_CONFIG).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    match require(c.role, Capability::View) {
        Ok(role) => axum::Json(config_body(&st.config, role)).into_response(),
        Err(e) => e.into_response(),
    }
}

/// `GET /xrpc/tools.ozone.setting.listOptions`.
pub async fn list_options(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let c = match caller(&st, &headers, LIST_OPTIONS).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    match require(c.role, Capability::View) {
        Ok(_) => axum::Json(json!({"options": []})).into_response(),
        Err(e) => e.into_response(),
    }
}
