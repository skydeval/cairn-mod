//! The XRPC surface: `com.atproto.moderation` and
//! `com.atproto.label`, the Ozone-compatible `tools.ozone.*` calls, and
//! `tools.cairn.*`.
//!
//! **Two origins.** [`router`] is the public labeler's origin
//! (cairn's service identity) and [`private_router`] the private labeler's;
//! [`discovery::by_host`] picks one per request by `Host`.
//!
//! [`router`] serves:
//!
//! - `GET /.well-known/did.json` when the service DID is
//!   `did:web:<public_url host>`: the `#atproto_label` key and the
//!   `#atproto_labeler` endpoint;
//! - `GET /.well-known/ozone-metadata.json`: `{did, url, publicKey}`, the
//!   label key as a `did:key`, for the stock Ozone UI's bootstrap;
//! - `com.atproto.label.queryLabels` and `subscribeLabels` (public);
//! - `tools.ozone.server.getConfig`, `tools.ozone.setting.listOptions` and
//!   `tools.ozone.team.*` ([`server`], [`team`]);
//! - the compat reads `tools.ozone.moderation.{getRecord, getRecords,
//!   getRepo, getRepos, queryStatuses, queryEvents, getEvent}` and the
//!   `app.bsky.actor.getProfile` stub ([`moderation`], redaction in
//!   [`compat`]), `tools.ozone.moderation.getSubjects` ([`get_subjects`]),
//!   and the inbox `tools.ozone.inbox.*` ([`inbox`]);
//! - the report layer, `tools.ozone.report.*` and `tools.ozone.queue.*`
//!   (, [`report`]);
//! - link safety, `tools.ozone.safelink.*` (, [`safelink`]);
//! - `tools.ozone.moderation.listScheduledActions` and
//!   `cancelScheduledActions` (, [`scheduled`]);
//! - every other `/xrpc/<nsid>`: `501 MethodNotImplemented`.
//!
//! `com.atproto.moderation.createReport` and
//! `tools.ozone.moderation.emitEvent` are their own routers,
//! [`create_report::routes`] and [`emit_event::routes`], merged onto this one
//! by `cairn serve`, since they carry the intake's upstream clients.
//!
//! **Auth.** A `tools.ozone.*` call carries a PDS-proxied service JWT
//!: [`caller`] verifies it for the method's NSID and looks the issuer
//! up in `member`. Every refusal is `401 AuthenticationRequired` and
//! writes nothing.

pub mod communication;
pub mod compat;
pub mod create_report;
pub mod discovery;
pub mod emit_event;
pub mod get_subjects;
pub mod inbox;
pub mod input;
pub mod label;
pub mod moderation;
pub mod report;
pub mod safelink;
pub mod scheduled;
pub mod server;
pub mod set;
pub mod setting;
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
use crate::model::labels::{LabelerKind, Labelers};

/// What the handlers share.
#[derive(Debug, Clone)]
pub struct AppState {
    /// The database.
    pub pool: PgPool,
    /// The configuration.
    pub config: Arc<Config>,
    /// Both labelers: their DIDs and label keys (each public half is
    /// published in its own DID document).
    pub labelers: Labelers,
    /// The inbound service-JWT verifier (the service identity, the public
    /// labeler).
    pub auth: Arc<ServiceAuth>,
    /// The private labeler's label endpoints' verifier (prism only).
    pub private_auth: Arc<ServiceAuth>,
    /// The label fan-out.
    pub sequencer: Sequencer,
    /// The labeler DID-document check's last verdicts.
    pub doc_check: Arc<discovery::DocCheck>,
    /// The accepted report reasons: the inbox offers appeals only
    /// while `tools.ozone.report.defs#reasonAppeal` is one ( L24).
    /// The primary's, live.
    pub reasons: crate::model::labeler::Live<crate::model::reasons::ReasonList>,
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

/// The public labeler's (the service's) DID document, with `key` as its
/// label key: `#atproto_label` and `#atproto_labeler`, and, for a
/// `did:web` service account whose repo lives on a PDS, `#atproto_pds` from
/// `[service] pds_url` and `#atproto` from `[service] repo_key`, each when
/// set.
pub fn did_document(config: &Config, key: &SigningKey) -> serde_json::Value {
    discovery::did_document(public_published(config, key))
}

fn public_published<'a>(config: &'a Config, key: &'a SigningKey) -> discovery::Published<'a> {
    discovery::Published {
        did: config.service.did.as_str(),
        origin: &config.service.public_url,
        key,
        repo_key: config.service.repo_key.as_deref(),
        pds_url: config.service.pds_url.as_ref(),
    }
}

/// The private labeler's DID document, with `key` as its label key.
pub fn private_did_document(config: &Config, key: &SigningKey) -> serde_json::Value {
    discovery::did_document(private_published(config, key))
}

fn private_published<'a>(config: &'a Config, key: &'a SigningKey) -> discovery::Published<'a> {
    let p = &config.private_labeler;
    discovery::Published {
        did: p.did.as_str(),
        origin: &p.public_url,
        key,
        repo_key: p.repo_key.as_deref(),
        pds_url: p.pds_url.as_ref(),
    }
}

fn served(doc: Option<serde_json::Value>) -> Response {
    doc.map_or_else(
        || StatusCode::NOT_FOUND.into_response(),
        |d| axum::Json(d).into_response(),
    )
}

async fn did_json(State(st): State<AppState>) -> Response {
    served(discovery::served_document(public_published(
        &st.config,
        &st.labelers.public.key,
    )))
}

async fn private_did_json(State(st): State<AppState>) -> Response {
    served(discovery::served_document(private_published(
        &st.config,
        &st.labelers.private.key,
    )))
}

async fn ozone_metadata(State(st): State<AppState>) -> Response {
    axum::Json(json!({
        "did": st.config.service.did.as_str(),
        "url": st.config.service.public_url.as_str(),
        "publicKey": st.labelers.public.key.did_key(),
    }))
    .into_response()
}

/// The private labeler's origin: `/.well-known/did.json` and its two
/// label routes, prism's service JWT required on both; every other path is
/// `404` with an empty body.
pub fn private_router(state: AppState) -> Router {
    let src = state.labelers.private.did.clone();
    let auth = Some(state.private_auth.clone());
    label::routes(
        label::LabelStream {
            pool: state.pool.clone(),
            sequencer: state.sequencer.clone(),
            src: src.clone(),
            kind: LabelerKind::Private,
            auth: auth.clone(),
        },
        label::LabelQuery {
            pool: state.pool.clone(),
            src,
            auth,
        },
    )
    .merge(
        Router::new()
            .route("/.well-known/did.json", get(private_did_json))
            .with_state(state),
    )
    .fallback(|| async { StatusCode::NOT_FOUND })
}

async fn not_implemented(Path(_nsid): Path<String>) -> Response {
    XrpcError::method_not_implemented().into_response()
}

/// The XRPC and discovery routes.
pub fn router(state: AppState) -> Router {
    let public_src = state.labelers.public.did.clone();
    let labels = label::routes(
        label::LabelStream {
            pool: state.pool.clone(),
            sequencer: state.sequencer.clone(),
            src: public_src.clone(),
            kind: LabelerKind::Public,
            auth: None,
        },
        label::LabelQuery {
            pool: state.pool.clone(),
            src: public_src,
            auth: None,
        },
    );
    safelink::routes(report::routes(Router::new()))
        .route("/.well-known/did.json", get(did_json))
        .route("/.well-known/ozone-metadata.json", get(ozone_metadata))
        .route(
            &format!("/xrpc/{}", server::GET_CONFIG),
            get(server::get_config),
        )
        .route(
            &format!("/xrpc/{}", setting::LIST_OPTIONS),
            get(setting::list_options),
        )
        .route(
            &format!("/xrpc/{}", setting::UPSERT_OPTION),
            post(setting::upsert_option),
        )
        .route(
            &format!("/xrpc/{}", setting::REMOVE_OPTIONS),
            post(setting::remove_options),
        )
        .route(&format!("/xrpc/{}", set::QUERY_SETS), get(set::query_sets))
        .route(&format!("/xrpc/{}", set::GET_VALUES), get(set::get_values))
        .route(&format!("/xrpc/{}", set::UPSERT_SET), post(set::upsert_set))
        .route(&format!("/xrpc/{}", set::ADD_VALUES), post(set::add_values))
        .route(
            &format!("/xrpc/{}", set::DELETE_VALUES),
            post(set::delete_values),
        )
        .route(&format!("/xrpc/{}", set::DELETE_SET), post(set::delete_set))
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
            &format!("/xrpc/{}", get_subjects::GET_SUBJECTS),
            get(get_subjects::get_subjects),
        )
        .merge(inbox::routes(Router::new()))
        // ; `scheduleAction` is merged by `cairn serve`.
        .route(
            &format!("/xrpc/{}", scheduled::LIST_SCHEDULED_ACTIONS),
            post(scheduled::list_scheduled_actions),
        )
        .route(
            &format!("/xrpc/{}", scheduled::CANCEL_SCHEDULED_ACTIONS),
            post(scheduled::cancel_scheduled_actions),
        )
        // : message templates.
        .route(
            &format!("/xrpc/{}", communication::LIST_TEMPLATES),
            get(communication::list_templates),
        )
        .route(
            &format!("/xrpc/{}", communication::CREATE_TEMPLATE),
            post(communication::create_template),
        )
        .route(
            &format!("/xrpc/{}", communication::UPDATE_TEMPLATE),
            post(communication::update_template),
        )
        .route(
            &format!("/xrpc/{}", communication::DELETE_TEMPLATE),
            post(communication::delete_template),
        )
        .route("/xrpc/{nsid}", any(not_implemented))
        .with_state(state)
        .merge(labels)
}

#[cfg(test)]
pub(crate) mod compat_tests;
#[cfg(test)]
pub(crate) mod tests;
