//! `tools.ozone.server.getConfig`, triage+. ( empty
//! `tools.ozone.setting.listOptions` is replaced by [`super::setting`].)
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

use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use serde_json::json;

use super::{AppState, caller};
use crate::auth::roles::{Capability, Role, require};
use crate::config::Config;

/// `tools.ozone.server.getConfig`.
pub const GET_CONFIG: &str = "tools.ozone.server.getConfig";

/// A role's `tools.ozone.team.defs` token.
pub fn role_token(role: Role) -> &'static str {
    match role {
        Role::Admin => "tools.ozone.team.defs#roleAdmin",
        Role::Moderator => "tools.ozone.team.defs#roleModerator",
        Role::Triage => "tools.ozone.team.defs#roleTriage",
    }
}

/// The getConfig body for a caller of `role` on the primary's origin.
pub fn config_body(config: &Config, role: Role) -> serde_json::Value {
    config_body_on(config, config.service.public_url.as_str(), role)
}

/// The getConfig body for a caller of `role` on the moderation labeler
/// whose origin is `origin`: `pds.url` falls back to that
/// origin.
pub fn config_body_on(config: &Config, origin: &str, role: Role) -> serde_json::Value {
    let appview = config
        .hydration
        .appview_url
        .as_ref()
        .unwrap_or(&config.hydration.fallback_appview_url);
    let pds = config
        .enforcement
        .pds
        .first()
        .map_or(origin, |t| t.current.url.as_str());
    json!({
        "appview": {"url": appview.as_str()},
        "pds": {"url": pds},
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
        Ok(role) => axum::Json(config_body_on(&st.config, &st.origin.url, role)).into_response(),
        Err(e) => e.into_response(),
    }
}
