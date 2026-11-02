//! The XRPC surface: `com.atproto.moderation` and
//! `com.atproto.label`, the Ozone-compatible `tools.ozone.*` calls, and
//! `tools.cairn.*`.
//!
//! [`router`] serves:
//!
//! - `GET /.well-known/did.json` when the service DID is a `did:web`: the
//!   `#atproto_label` key and the `#atproto_labeler` endpoint;
//! - `GET /.well-known/ozone-metadata.json`: `{did, url, publicKey}`, the
//!   label key as a `did:key`, for the stock Ozone UI's bootstrap;
//! - `com.atproto.label.queryLabels` and `subscribeLabels` (public);
//! - `tools.ozone.server.getConfig`, `tools.ozone.setting.listOptions` and
//!   `tools.ozone.team.*` ([`server`], [`team`]);
//! - the compat reads `tools.ozone.moderation.{getRecord, getRecords,
//!   getRepo, getRepos, queryStatuses, queryEvents, getEvent}` and the
//!   `app.bsky.actor.getProfile` stub ([`moderation`], redaction in
//!   [`compat`]), and the author inbox `tools.ozone.inbox.*` ([`inbox`]);
//! - every other `/xrpc/<nsid>`: `501 MethodNotImplemented`.
//!
//! **Auth.** A `tools.ozone.*` call carries a PDS-proxied service JWT
//!: [`caller`] verifies it for the method's NSID and looks the issuer
//! up in `member`. Every refusal is `401 AuthenticationRequired` and
//! writes nothing.

pub mod compat;
pub mod inbox;
pub mod label;
pub mod moderation;
pub mod server;
pub mod team;

use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use serde_json::json;
use sqlx::PgPool;

use crate::auth::key::SigningKey;
use crate::auth::roles::{self, Role};
use crate::auth::service::ServiceAuth;
use crate::config::Config;
use crate::error::XrpcError;
use crate::model::labels::sequencer::Sequencer;

/// What the handlers share.
#[derive(Debug, Clone)]
pub struct AppState {
    /// The database.
    pub pool: PgPool,
    /// The configuration.
    pub config: Arc<Config>,
    /// The label signing key (its public half is published).
    pub key: Arc<SigningKey>,
    /// The inbound service-JWT verifier.
    pub auth: Arc<ServiceAuth>,
    /// The label fan-out.
    pub sequencer: Sequencer,
}

/// A verified caller of one method.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    /// The issuer DID.
    pub did: String,
    /// Its role; `None` for a non-member.
    pub role: Option<Role>,
}

/// Verify the request's service JWT for `nsid` and admit the issuer
///.
///
/// # Errors
///
/// `401 AuthenticationRequired` (bad or missing token, or a non-member on a
/// member-only method); `500` when the member lookup fails.
pub async fn caller(
    state: &AppState,
    headers: &HeaderMap,
    nsid: &str,
) -> Result<Caller, XrpcError> {
    let authorization = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let verified = state
        .auth
        .verify_header(authorization, nsid)
        .await
        .map_err(|e| e.to_xrpc())?;
    let role = roles::admit(&state.pool, &verified.iss, nsid).await?;
    Ok(Caller {
        did: verified.iss,
        role,
    })
}

/// The service's DID document (`did:web` only).
///
/// It always carries `#atproto_label` and `#atproto_labeler`. A
/// `did:web` service account whose repo lives on a PDS also needs that
/// repo's entries, so clients and relays can find and verify its records
/// (the service record above all): `#atproto_pds` from `[service]
/// pds_url` and `#atproto` from `[service] repo_key`, each when set.
pub fn did_document(config: &Config, key: &SigningKey) -> serde_json::Value {
    let did = config.service.did.as_str();
    let mut doc = did_document_base(config, key);
    if let Some(repo_key) = &config.service.repo_key {
        doc["verificationMethod"]
            .as_array_mut()
            .expect("an array")
            .insert(
                0,
                json!({
                    "id": format!("{did}#atproto"),
                    "type": "Multikey",
                    "controller": did,
                    "publicKeyMultibase": repo_key
                }),
            );
    }
    if let Some(pds) = &config.service.pds_url {
        doc["service"].as_array_mut().expect("an array").insert(
            0,
            json!({
                "id": "#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": pds.as_str()
            }),
        );
    }
    doc
}

fn did_document_base(config: &Config, key: &SigningKey) -> serde_json::Value {
    let did = config.service.did.as_str();
    json!({
        "@context": [
            "https://www.w3.org/ns/did/v1",
            "https://w3id.org/security/multikey/v1"
        ],
        "id": did,
        "verificationMethod": [{
            "id": format!("{did}#atproto_label"),
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": key.public_multibase()
        }],
        "service": [{
            "id": "#atproto_labeler",
            "type": "AtprotoLabeler",
            "serviceEndpoint": config.service.public_url.as_str()
        }]
    })
}

async fn did_json(State(st): State<AppState>) -> Response {
    if !st.config.service.did.as_str().starts_with("did:web:") {
        return StatusCode::NOT_FOUND.into_response();
    }
    axum::Json(did_document(&st.config, &st.key)).into_response()
}

async fn ozone_metadata(State(st): State<AppState>) -> Response {
    axum::Json(json!({
        "did": st.config.service.did.as_str(),
        "url": st.config.service.public_url.as_str(),
        "publicKey": st.key.did_key(),
    }))
    .into_response()
}

async fn not_implemented(Path(_nsid): Path<String>) -> Response {
    XrpcError::method_not_implemented().into_response()
}

/// The XRPC and discovery routes.
pub fn router(state: AppState) -> Router {
    let labels = Router::new()
        .route(
            "/xrpc/com.atproto.label.queryLabels",
            get(label::query_labels),
        )
        .with_state(label::LabelQuery {
            pool: state.pool.clone(),
            src: state.config.service.did.as_str().to_owned(),
        })
        .merge(
            Router::new()
                .route(
                    "/xrpc/com.atproto.label.subscribeLabels",
                    get(label::subscribe_labels),
                )
                .with_state(label::LabelStream {
                    pool: state.pool.clone(),
                    sequencer: state.sequencer.clone(),
                }),
        );
    Router::new()
        .route("/.well-known/did.json", get(did_json))
        .route("/.well-known/ozone-metadata.json", get(ozone_metadata))
        .route(
            &format!("/xrpc/{}", server::GET_CONFIG),
            get(server::get_config),
        )
        .route(
            &format!("/xrpc/{}", server::LIST_OPTIONS),
            get(server::list_options),
        )
        .route(
            &format!("/xrpc/{}", team::LIST_MEMBERS),
            get(team::list_members),
        )
        .route(
            &format!("/xrpc/{}", team::LIST_ONLINE_MEMBERS),
            get(team::list_online_members),
        )
        .route(
            &format!("/xrpc/{}", team::ADD_MEMBER),
            post(team::add_member),
        )
        .route(
            &format!("/xrpc/{}", team::UPDATE_MEMBER),
            post(team::update_member),
        )
        .route(
            &format!("/xrpc/{}", moderation::GET_RECORD),
            get(moderation::get_record),
        )
        .route(
            &format!("/xrpc/{}", moderation::GET_RECORDS),
            get(moderation::get_records),
        )
        .route(
            &format!("/xrpc/{}", moderation::GET_REPO),
            get(moderation::get_repo),
        )
        .route(
            &format!("/xrpc/{}", moderation::GET_REPOS),
            get(moderation::get_repos),
        )
        .route(
            &format!("/xrpc/{}", moderation::QUERY_STATUSES),
            get(moderation::query_statuses),
        )
        .route(
            &format!("/xrpc/{}", moderation::QUERY_EVENTS),
            get(moderation::query_events),
        )
        .route(
            &format!("/xrpc/{}", moderation::GET_EVENT),
            get(moderation::get_event),
        )
        .route(
            &format!("/xrpc/{}", moderation::GET_PROFILE),
            get(moderation::get_profile),
        )
        .route(
            &format!("/xrpc/{}", inbox::LIST_ACTIONED_SUBJECTS),
            get(inbox::list_actioned_subjects),
        )
        .route(
            &format!("/xrpc/{}", inbox::GET_ACTIONED_SUBJECT),
            get(inbox::get_actioned_subject),
        )
        .route(
            &format!("/xrpc/{}", inbox::GET_UNREAD_COUNT),
            get(inbox::get_unread_count),
        )
        .route("/xrpc/{nsid}", any(not_implemented))
        .with_state(state)
        .merge(labels)
}

#[cfg(test)]
mod compat_tests;
#[cfg(test)]
pub(crate) mod tests;
