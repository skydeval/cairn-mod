//! `tools.ozone.server.getConfig`, triage+. (The old empty
//! `tools.ozone.setting.listOptions` is replaced by [`super::setting`].)
//!
//! **getConfig** mirrors Ozone's answer (`api/server/getConfig.ts`):
//! `viewer.role` as Ozone's three-way `tools.ozone.team.defs#role…` token
//! ([`role_token`]), `appview.url`
//! (the stock UI builds an unauthenticated appview agent from it) and
//! `pds.url` (the stock UI shows takedown actions only when it is set).
//! cairn takes down in every mode (labels, and PDS pushes to a configured
//! `[[enforcement.pds]]` target in every mode), so `pds.url` is the
//! first `[[enforcement.pds]]` target, else cairn's own public URL; it does
//! not depend on the mode. `verifierDid` is `[verification] did`, the
//! instance's one verifier, on every moderation origin, and absent without
//! one. `chat.url` is `[chat] url` and `blobDivert.url` is `[blob_divert]
//! url`, each when its section is set, and left out otherwise.

use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use serde_json::json;

use super::{AppState, caller};
use crate::auth::roles::{Permission, Role, require};
use crate::config::Config;

/// `tools.ozone.server.getConfig`.
pub const GET_CONFIG: &str = "tools.ozone.server.getConfig";

/// The `viewer.role` a member of token tier `role` is served: Ozone's
/// three-way answer, `roleAdmin` and `roleModerator` as they are and every
/// other token, the verifier's included, as `roleTriage` (Ozone never serves
/// `roleVerifier` there).
pub fn role_token(role: Role) -> &'static str {
    role.viewer_token()
}

/// The getConfig body for a caller whose token on the primary is `role`
/// (`viewer.role` is the member's token), on the primary's
/// origin.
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
    let mut body = json!({
        "appview": {"url": appview.as_str()},
        "pds": {"url": pds},
        "viewer": {"role": role_token(role)},
    });
    if let Some(chat) = &config.chat {
        body["chat"] = json!({"url": chat.url.as_str()});
    }
    // `blobDivert.url` only when a divert service is configured.
    if let Some(d) = &config.blob_divert {
        body["blobDivert"] = json!({"url": d.url.as_str()});
    }
    // The instance's one verifier, on every moderation origin.
    if let Some(v) = &config.verification {
        body["verifierDid"] = json!(v.did.as_str());
    }
    body
}

/// `GET /xrpc/tools.ozone.server.getConfig`.
pub async fn get_config(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let c = match caller(&st, &headers, GET_CONFIG).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    match require(c.role, Permission::CasesView) {
        Ok(g) => {
            let mut body = config_body_on(&st.config, &st.origin.url, g.token);
            // Without `[verification]`, the verifier set up in the UI.
            if st.config.verification.is_none() {
                match crate::verification::settings::load(&st.pool).await {
                    Ok(Some(s)) => body["verifierDid"] = json!(s.did),
                    Ok(None) => {}
                    Err(e) => return crate::error::Error::from(e).into_response(),
                }
            }
            axum::Json(body).into_response()
        }
        Err(e) => e.into_response(),
    }
}
