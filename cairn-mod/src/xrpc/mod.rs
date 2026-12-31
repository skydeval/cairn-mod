//! The XRPC surface: `com.atproto.moderation` and
//! `com.atproto.label`, the Ozone-compatible `tools.ozone.*` calls, and
//! `tools.cairn.*`.
//!
//! **One origin per identity.** The
//! host map ([`hosts`]) picks an identity per request by `Host`, and
//! [`Surfaces::build`] makes its surface:
//!
//! - a moderation labeler's public identity: [`router`], in that labeler's
//!   context ([`AppState::origin`]): its own Ozone instance, with
//!   inbound service JWTs addressed to its DID only. The primary's
//!   also carries the UI, `/metrics` and the OAuth client;
//! - a twin, any labeler's: [`kryphocron_twin_router`], its DID document,
//!   two label routes and its profile's two ([`labeler_profile`]), prism's
//!   service JWT required on the label and profile routes, `404` for
//!   everything else;
//! - a labels-only labeler: [`labels_only_router`].
//!
//! [`router`] serves:
//!
//! - `GET /`: `302` to the labeler's profile, `[service] profile_link`
//!   (a labels-only origin serves it too; a twin's never does);
//! - `GET /.well-known/did.json` when the labeler's DID is
//!   `did:web:<its host>` and cairn hosts its document: the `#atproto_label`
//!   key and the `#atproto_labeler` endpoint, from the registry;
//! - `GET /.well-known/atproto-did` when that labeler's stored handle is its
//!   host: the DID as text, the handle's proof (a labels-only origin serves
//!   it too; a twin's never does);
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
//!   ([`report`]);
//! - the PDS-side methods: `com.atproto.temp.revokeAccountCredentials`,
//!   `getAccountPreferences`, the proxied hosting and signature reads, and
//!   `tools.ozone.server.getCapabilities` ([`pds_proxy`]);
//! - the reads passed on to an AppView, `app.bsky.feed.getPostVersions` and
//!   `app.bsky.unspecced.getAtmosphereRecordView` ([`appview_reads`]);
//! - link safety, `tools.ozone.safelink.*` ([`safelink`]);
//! - `tools.ozone.moderation.listScheduledActions` and
//!   `cancelScheduledActions` ([`scheduled`]);
//! - `tools.cairn.team.getRevealHolders` (who may use Reveal in the client
//!   on this labeler) and `tools.cairn.team.getMyPermissions` (the
//!   caller's own permissions here), [`labeler_team`];
//! - `tools.ozone.verification.*`: the instance's one verifier and its
//!   index, every origin serving the same ([`verification`], merged by
//!   `cairn serve` with the verifier);
//! - `tools.cairn.verification.getTrustedVerifier` (prism only: the
//!   verifier DID prism should trust, the same on every origin),
//!   [`trusted_verifier`];
//! - `tools.cairn.labeler.notifyAccountCreated`, `notifyRecordWritten` and
//!   `notifyAccountReleased`, the primary's only: a trusted PDS's notices of
//!   a labeler account it created, a write to one it manages for cairn, and
//!   its release ([`labeler_notify`]);
//! - every other `/xrpc/<nsid>`: `501 MethodNotImplemented`.
//!
//! `tools.cairn.instance.getPrimaryLabeler` is not on any surface: the host
//! map answers it the same on every served host ([`instance`]).
//!
//! `com.atproto.moderation.createReport` and
//! `tools.ozone.moderation.emitEvent` are their own routers,
//! [`create_report::routes`] and [`emit_event::routes`], merged onto this one
//! by `cairn serve`, since they carry the intake's upstream clients; so is
//! `emitEvents` ([`emit_events::routes`]).
//!
//! **Auth.** A `tools.ozone.*` call carries a PDS-proxied service JWT:
//! [`caller`] verifies it for the method's NSID and looks the issuer
//! up in `member`. Every refusal is `401 AuthenticationRequired` and
//! writes nothing.

pub mod appview_reads;
pub mod cairn_team;
pub mod chat;
pub mod chat_gate;
pub mod communication;
pub mod compat;
pub mod create_report;
pub mod direct;
pub mod direct_moderation;
pub mod direct_report;
pub mod discovery;
pub mod emit_event;
pub mod emit_events;
pub mod get_subjects;
pub mod hosts;
pub mod inbox;
pub mod input;
pub mod instance;
pub mod label;
pub mod labeler_notify;
pub mod labeler_profile;
pub mod labeler_team;
pub mod moderation;
pub mod pds_proxy;
pub mod proxy;
pub mod report;
pub mod safelink;
pub mod scheduled;
pub mod server;
pub mod set;
pub mod setting;
pub mod team;
pub mod trusted_verifier;
pub mod verification;

pub use self::chat_gate::ChatGate;

use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use sqlx::PgPool;

use crate::auth::key::SigningKey;
#[cfg(test)]
use crate::auth::roles::Role;
use crate::auth::roles::{self, Grants};
use crate::auth::service::ServiceAuth;
use crate::config::Config;
use crate::error::XrpcError;
use crate::model::labeler::registry::{Entry, Identity, Kind, Labeler, Side};
use crate::model::labeler::{PRIMARY, Registry};
use crate::model::labels::sequencer::Sequencer;
use crate::model::labels::{LabelerKind, Labelers};

/// The moderation labeler whose origin a request arrived on:
/// the context its `tools.ozone.*` calls are served in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    /// `labeler.id`.
    pub labeler_id: i64,
    /// Its public identity's DID: the `aud` its inbound service JWTs carry,
    /// and the `src` its compat views show.
    pub did: String,
    /// Its public origin (`https://host[:port]`).
    pub url: String,
    /// Its twin's DID, when it has one.
    pub twin: Option<String>,
}

impl Origin {
    /// The primary's, from `[service]` and `[kryphocron_labeler]` (which the
    /// database's primary pair equals, checked at every start).
    pub fn primary(config: &Config) -> Self {
        Self {
            labeler_id: PRIMARY,
            did: config.service.did.as_str().to_owned(),
            url: config.service.public_url.as_str().to_owned(),
            twin: Some(config.kryphocron_labeler.did.as_str().to_owned()),
        }
    }

    /// `labeler`'s, with `public` its public identity.
    pub fn of(labeler: &Labeler, public: &Identity) -> Self {
        Self {
            labeler_id: labeler.id,
            did: public.did.clone(),
            url: public.origin.clone(),
            twin: labeler.identity(Side::Kryphocron).map(|t| t.did.clone()),
        }
    }

    /// The DIDs of its labels: its public identity's and its twin's.
    pub fn srcs(&self) -> Vec<&str> {
        std::iter::once(self.did.as_str())
            .chain(self.twin.as_deref())
            .collect()
    }
}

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
    /// The moderation labeler of this origin; the primary's
    /// unless [`Surfaces::build`] made the state for another.
    pub origin: Arc<Origin>,
    /// The labeler registry: every identity's row, live.
    pub registry: Registry,
    /// The inbound service-JWT verifier: `aud` is this origin's labeler
    /// (the primary's: the service identity).
    pub auth: Arc<ServiceAuth>,
    /// The primary twin's label endpoints' verifier (prism only).
    pub kryphocron_auth: Arc<ServiceAuth>,
    /// The label fan-out.
    pub sequencer: Sequencer,
    /// The labeler DID-document check's last verdicts.
    pub doc_check: Arc<discovery::DocCheck>,
    /// The accepted report reasons (an appeal needs none): the primary's,
    /// live.
    pub reasons: crate::model::labeler::Live<crate::model::reasons::ReasonList>,
    /// Whether chat subjects may be written ([`ChatGate`]).
    pub chat_gate: ChatGate,
    /// The chat service client (`[chat]`); `None` without the section.
    pub chat: Option<crate::clients::chat::ChatClient>,
    /// The stop the outside calls answer to ([`crate::outside::Stop`]).
    pub stop: crate::outside::Stop,
    /// The blob divert's outside side, when `[blob_divert]` is set.
    pub divert: Option<Arc<dyn crate::outside::divert::Diverter>>,
    /// The PDS targets' moderation-service calls (the credential
    /// revocation, an account's preferences, the proxied reads); `None`
    /// refuses them with `500` (a state that holds no client).
    pub pds_calls: Option<Arc<dyn crate::outside::pds::PdsCalls>>,
    /// The `[hydration]` AppViews' client (`searchRepos`' actor search and
    /// the reads passed on, [`appview_reads`]); `None` answers these `500`.
    pub appview: Option<crate::clients::appview::AppviewClient>,
}

/// A verified caller of one method.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    /// The issuer DID.
    pub did: String,
    /// Its effective grants on the labeler; `None` for a non-member (only
    /// the methods that allow one).
    pub role: Option<Grants>,
    /// The verified token's community claim
    /// ([`crate::auth::service::COMMUNITY_CLAIM`]), when it carried one.
    pub community_client: Option<String>,
}

/// Verify the request's service JWT for `nsid` and admit the issuer.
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
    // The caller's grants on this origin's labeler.
    let role = roles::admit_on(&state.pool, &verified.iss, nsid, state.origin.labeler_id).await?;
    Ok(Caller {
        did: verified.iss,
        role,
        community_client: verified.community_client,
    })
}

/// The public labeler's (the service's) DID document, with `key` as its
/// label key: `#atproto_label` and `#atproto_labeler`, and, for a
/// `did:web` service account whose repo lives on a PDS, `#atproto_pds` from
/// `[service] pds_url` and `#atproto` from `[service] repo_key`, each when
/// set.
pub fn did_document(config: &Config, key: &SigningKey) -> serde_json::Value {
    let label_key = key.public_multibase();
    discovery::did_document(discovery::Published {
        did: config.service.did.as_str(),
        origin: &config.service.public_url,
        label_key: Some(&label_key),
        repo_key: config.service.repo_key.as_deref(),
        pds_url: config.service.pds_url.as_ref(),
        handle: None,
    })
}

/// One identity, by its registry ids: its row is read live at each request.
#[derive(Debug, Clone)]
struct IdentityRef {
    registry: Registry,
    labeler: i64,
    identity: i64,
}

impl IdentityRef {
    fn new(registry: &Registry, labeler: i64, identity: i64) -> Self {
        Self {
            registry: registry.clone(),
            labeler,
            identity,
        }
    }

    /// Its row as served: with its provisional entries while cairn creates
    /// its account.
    fn row(&self) -> Option<Identity> {
        let entry = self.registry.entry(self.labeler)?;
        let labeler = entry.labeler.get();
        let mut row = labeler
            .identities
            .iter()
            .find(|i| i.id == self.identity)
            .cloned()?;
        if let Some(p) = self.registry.provisional(row.id) {
            p.apply(&mut row);
        }
        Some(row)
    }
}

/// `GET /.well-known/did.json` on an identity's origin: its document
/// from its registry row, or `404` when cairn does not host it.
async fn identity_did_json(State(r): State<IdentityRef>) -> Response {
    r.row()
        .as_ref()
        .and_then(discovery::identity_document)
        .map_or_else(
            || StatusCode::NOT_FOUND.into_response(),
            |d| axum::Json(d).into_response(),
        )
}

/// `GET /.well-known/atproto-did` on a public identity's origin: its DID as
/// text, the proof of a handle that is its host
/// ([`discovery::handle_proof`]), or `404`.
async fn identity_atproto_did(State(r): State<IdentityRef>) -> Response {
    r.row()
        .as_ref()
        .and_then(discovery::handle_proof)
        .map_or_else(
            || StatusCode::NOT_FOUND.into_response(),
            |did| {
                (
                    [(
                        axum::http::header::CONTENT_TYPE,
                        "text/plain; charset=utf-8",
                    )],
                    did,
                )
                    .into_response()
            },
        )
}

/// A public identity's `/.well-known/atproto-did` (never a twin's: its
/// host serves only its document, its label routes and its profile).
fn atproto_did_route(registry: &Registry, labeler: i64, identity: i64) -> Router {
    Router::new()
        .route("/.well-known/atproto-did", get(identity_atproto_did))
        .with_state(IdentityRef::new(registry, labeler, identity))
}

/// `GET /.well-known/ozone-metadata.json`: `{did, url,
/// publicKey}` of this origin's labeler, from its public identity's row
/// (`publicKey` its active key's `did:key`, left out while it has none).
async fn ozone_metadata(State(st): State<AppState>) -> Response {
    let row = st
        .registry
        .entry(st.origin.labeler_id)
        .and_then(|e| e.labeler.get().identity(Side::Public).cloned());
    let Some(i) = row else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mut m = serde_json::Map::new();
    m.insert("did".into(), i.did.into());
    m.insert("url".into(), i.origin.into());
    if let Some(k) = i.active_key {
        m.insert("publicKey".into(), k.into());
    }
    axum::Json(serde_json::Value::Object(m)).into_response()
}

/// What `GET /` on a public labeler origin needs: the labeler, read live,
/// and `[service] profile_link`.
#[derive(Debug, Clone)]
struct ProfileLink {
    registry: Registry,
    labeler: i64,
    template: Arc<str>,
}

/// `s` percent-encoded as one URL path segment: unreserved characters, `:`
/// and `@` kept, every other byte `%XX`.
fn path_segment(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b':' | b'@') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0x0F)]));
        }
    }
    out
}

/// `GET /` (and `HEAD /`) on a public labeler origin: `302` to
/// `[service] profile_link` with `{actor}` its public identity's handle, else
/// its DID; `no-store`, so a changed handle or link applies at once. `404`
/// when the labeler has no public identity.
async fn profile_redirect(State(p): State<ProfileLink>) -> Response {
    let row = p
        .registry
        .entry(p.labeler)
        .and_then(|e| e.labeler.get().identity(Side::Public).cloned());
    let Some(i) = row else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let actor = i
        .handle
        .as_deref()
        .filter(|h| !h.is_empty())
        .unwrap_or(&i.did);
    let to = p.template.replacen("{actor}", &path_segment(actor), 1);
    (
        StatusCode::FOUND,
        [(axum::http::header::LOCATION, to)],
        [(axum::http::header::CACHE_CONTROL, "no-store")],
    )
        .into_response()
}

/// A public labeler origin's `/` ([`profile_redirect`]); never a twin's.
fn profile_route(state: &AppState, labeler: i64) -> Router {
    Router::new()
        .route("/", get(profile_redirect))
        .with_state(ProfileLink {
            registry: state.registry.clone(),
            labeler,
            template: state.config.service.profile_link.as_str().into(),
        })
}

/// `GET /.well-known/did.json` on a public identity's origin: as
/// [`identity_did_json`], with `Access-Control-Allow-Origin: *` so a web
/// client can resolve the `did:web` (a DID document is public). Never on a
/// kryphocron twin's origin, which serves prism only.
async fn public_did_json(state: State<IdentityRef>) -> Response {
    let mut r = identity_did_json(state).await;
    r.headers_mut().insert(
        axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN,
        axum::http::HeaderValue::from_static("*"),
    );
    r
}

/// An identity's `/.well-known/did.json`: with CORS open when `public`
/// ([`public_did_json`]), without it on a kryphocron twin's origin.
fn did_json_route(registry: &Registry, labeler: i64, identity: i64, public: bool) -> Router {
    let route = if public {
        get(public_did_json)
    } else {
        get(identity_did_json)
    };
    Router::new()
        .route("/.well-known/did.json", route)
        .with_state(IdentityRef::new(registry, labeler, identity))
}

/// A twin's origin, for every twin: `/.well-known/did.json`, its two label
/// routes and its profile's two, `auth` (prism's service JWT, `aud` the
/// twin) required on the label and profile routes; every other path is
/// `404` with an empty body.
pub fn kryphocron_twin_router(
    state: &AppState,
    labeler: i64,
    twin: &Identity,
    auth: Arc<ServiceAuth>,
) -> Router {
    // Its profile, under the same auth; never on a public
    // origin.
    let profile =
        labeler_profile::routes(&state.pool, &state.registry, labeler, twin.id, auth.clone());
    let auth = Some(auth);
    label::routes(
        label::LabelStream {
            pool: state.pool.clone(),
            sequencer: state.sequencer.clone(),
            src: twin.did.clone(),
            kind: LabelerKind::Kryphocron,
            auth: auth.clone(),
        },
        label::LabelQuery {
            pool: state.pool.clone(),
            src: twin.did.clone(),
            auth,
        },
    )
    .merge(did_json_route(&state.registry, labeler, twin.id, false))
    .merge(profile)
    .fallback(|| async { StatusCode::NOT_FOUND })
}

/// `com.atproto.moderation.createReport` on a labels-only labeler's origin:
/// `400`, nothing read or written.
async fn takes_no_reports() -> Response {
    XrpcError::invalid_request("this labeler does not take reports").into_response()
}

/// A labels-only labeler's origin: `/.well-known/did.json` and
/// its two public label routes; `createReport` answers `400
/// InvalidRequest`; every other path is `404` with an empty body.
pub fn labels_only_router(state: &AppState, labeler: i64, public: &Identity) -> Router {
    label::routes(
        label::LabelStream {
            pool: state.pool.clone(),
            sequencer: state.sequencer.clone(),
            src: public.did.clone(),
            kind: LabelerKind::Public,
            auth: None,
        },
        label::LabelQuery {
            pool: state.pool.clone(),
            src: public.did.clone(),
            auth: None,
        },
    )
    .merge(did_json_route(&state.registry, labeler, public.id, true))
    .merge(atproto_did_route(&state.registry, labeler, public.id))
    .merge(profile_route(state, labeler))
    .route(
        &format!("/xrpc/{}", create_report::CREATE_REPORT),
        any(takes_no_reports),
    )
    .fallback(|| async { StatusCode::NOT_FOUND })
}

/// Builds a verifier: `aud`, and the one issuer it accepts (`Some` for a
/// twin's label routes: `[prism] did`, [`ServiceAuth::kryphocron_labels`]).
pub type Verifier = Arc<dyn Fn(&str, Option<&str>) -> ServiceAuth + Send + Sync>;

/// The routes `cairn serve` merges onto a moderation labeler's [`router`]
/// (`createReport`, `emitEvent`, the inbox appeal, `scheduleAction`), given
/// that labeler's state and registry entry.
pub type ModerationRoutes = Arc<dyn Fn(&AppState, &Entry) -> Router + Send + Sync>;

/// What every identity's surface is built from.
pub struct Surfaces {
    /// The primary's state.
    pub primary: AppState,
    /// The primary's public origin, as `cairn serve` assembles it (the UI,
    /// `/metrics` and the intake routes included).
    pub primary_router: Router,
    /// Verifiers for the other identities.
    pub verifier: Verifier,
    /// The intake routes of a moderation labeler other than the primary.
    pub moderation_routes: Option<ModerationRoutes>,
}

impl std::fmt::Debug for Surfaces {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Surfaces").finish_non_exhaustive()
    }
}

impl Surfaces {
    /// The surface of `identity`, of `labeler`.
    pub fn build(&self, labeler: &Labeler, identity: &Identity) -> Router {
        let p = &self.primary;
        match (identity.side, labeler.kind) {
            (Side::Kryphocron, _) => {
                let auth = if labeler.is_primary {
                    p.kryphocron_auth.clone()
                } else {
                    Arc::new((self.verifier)(
                        &identity.did,
                        Some(p.config.prism.did.as_str()),
                    ))
                };
                kryphocron_twin_router(p, labeler.id, identity, auth)
            }
            (Side::Public, _) if labeler.is_primary => self.primary_router.clone(),
            (Side::Public, Kind::LabelsOnly) => labels_only_router(p, labeler.id, identity),
            (Side::Public, Kind::Moderation) => {
                let Some(entry) = p.registry.entry(labeler.id) else {
                    return Router::new().fallback(|| async { StatusCode::NOT_FOUND });
                };
                let st = AppState {
                    origin: Arc::new(Origin::of(labeler, identity)),
                    auth: Arc::new((self.verifier)(&identity.did, None)),
                    reasons: entry.reasons.clone(),
                    ..p.clone()
                };
                let r = router(st.clone());
                let r = match &self.moderation_routes {
                    Some(f) => r.merge(f(&st, &entry)),
                    None => r,
                };
                closed_while_disabled(r, entry.labeler.clone())
            }
        }
    }
}

/// What a disabled (retired) labeler's origin answers to every XRPC
/// procedure (`createReport`, `emitEvent`, the inbox appeal,
/// `scheduleAction`, the team and settings writes): `400 LabelerRetired`,
/// nothing read or written.
pub fn labeler_retired() -> XrpcError {
    XrpcError::bad_request(
        "LabelerRetired",
        "This labeler is disabled: it takes no reports and no moderation actions. Its labels stay published and verifiable.",
    )
}

/// `r` with every XRPC procedure answering [`labeler_retired`] while
/// `labeler` (the live registry slot) is retired. Queries, the label
/// stream and the DID document keep serving, so its labels stay
/// verifiable; re-enabling reopens it at once.
fn closed_while_disabled(r: Router, labeler: crate::model::labeler::Live<Labeler>) -> Router {
    r.layer(axum::middleware::from_fn(
        move |req: axum::extract::Request, next: axum::middleware::Next| {
            let labeler = labeler.clone();
            async move {
                if req.method() == axum::http::Method::POST
                    && req.uri().path().starts_with("/xrpc/")
                    && labeler.get().state == "retired"
                {
                    return labeler_retired().into_response();
                }
                next.run(req).await
            }
        },
    ))
}

async fn not_implemented(Path(_nsid): Path<String>) -> Response {
    XrpcError::method_not_implemented().into_response()
}

/// A moderation labeler's public origin: the XRPC and discovery routes, in
/// [`AppState::origin`]'s context.
pub fn router(state: AppState) -> Router {
    let public_src = state.origin.did.clone();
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
    let did_json = state
        .registry
        .entry(state.origin.labeler_id)
        .and_then(|e| e.labeler.get().identity(Side::Public).map(|i| i.id))
        .map(|id| {
            did_json_route(&state.registry, state.origin.labeler_id, id, true).merge(
                atproto_did_route(&state.registry, state.origin.labeler_id, id),
            )
        });
    let profile = profile_route(&state, state.origin.labeler_id);
    let r = pds_proxy::routes(safelink::routes(report::routes(Router::new())))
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
            &format!("/xrpc/{}", team::DELETE_MEMBER),
            post(team::delete_member),
        )
        .route(
            &format!("/xrpc/{}", cairn_team::LIST_PERMISSIONS),
            get(cairn_team::list_permissions),
        )
        .route(
            &format!("/xrpc/{}", cairn_team::LIST_ROLES),
            get(cairn_team::list_roles),
        )
        .route(
            &format!("/xrpc/{}", cairn_team::CREATE_ROLE),
            post(cairn_team::create_role),
        )
        .route(
            &format!("/xrpc/{}", cairn_team::UPDATE_ROLE),
            post(cairn_team::update_role),
        )
        .route(
            &format!("/xrpc/{}", cairn_team::REORDER_ROLES),
            post(cairn_team::reorder_roles),
        )
        .route(
            &format!("/xrpc/{}", cairn_team::DELETE_ROLE),
            post(cairn_team::delete_role),
        )
        .route(
            &format!("/xrpc/{}", cairn_team::LIST_ASSIGNMENTS),
            get(cairn_team::list_assignments),
        )
        .route(
            &format!("/xrpc/{}", cairn_team::SET_ASSIGNMENT),
            post(cairn_team::set_assignment),
        )
        .route(
            &format!("/xrpc/{}", cairn_team::SET_WIRE_DEFAULT),
            post(cairn_team::set_wire_default),
        )
        .route(
            &format!("/xrpc/{}", cairn_team::GET_VIEWER),
            get(cairn_team::get_viewer),
        )
        .route(
            &format!("/xrpc/{}", labeler_team::GET_REVEAL_HOLDERS),
            get(labeler_team::get_reveal_holders),
        )
        .route(
            &format!("/xrpc/{}", labeler_team::GET_MY_PERMISSIONS),
            get(labeler_team::get_my_permissions),
        )
        .route(
            &format!("/xrpc/{}", trusted_verifier::GET_TRUSTED_VERIFIER),
            get(trusted_verifier::get_trusted_verifier),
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
            &format!("/xrpc/{}", moderation::SEARCH_REPOS),
            get(moderation::search_repos),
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
        // The chat service's reads.
        .merge(chat::routes())
        // The AppView's.
        .merge(appview_reads::routes())
        // Scheduled actions; `scheduleAction` is merged by `cairn serve`.
        .route(
            &format!("/xrpc/{}", scheduled::LIST_SCHEDULED_ACTIONS),
            post(scheduled::list_scheduled_actions),
        )
        .route(
            &format!("/xrpc/{}", scheduled::CANCEL_SCHEDULED_ACTIONS),
            post(scheduled::cancel_scheduled_actions),
        )
        // Message templates.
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
        .route(
            &format!("/xrpc/{}", labeler_notify::NOTIFY_ACCOUNT_CREATED),
            post(labeler_notify::notify_account_created),
        )
        .route(
            &format!("/xrpc/{}", labeler_notify::NOTIFY_RECORD_WRITTEN),
            post(labeler_notify::notify_record_written),
        )
        .route(
            &format!("/xrpc/{}", labeler_notify::NOTIFY_ACCOUNT_RELEASED),
            post(labeler_notify::notify_account_released),
        )
        .route("/xrpc/{nsid}", any(not_implemented))
        .with_state(state)
        .merge(labels)
        .merge(profile);
    match did_json {
        Some(d) => r.merge(d),
        None => r.route(
            "/.well-known/did.json",
            get(|| async { StatusCode::NOT_FOUND }),
        ),
    }
}

#[cfg(test)]
mod chat_tests;
#[cfg(test)]
pub(crate) mod compat_tests;
#[cfg(test)]
mod hosts_tests;
#[cfg(test)]
mod privacy_tests;
#[cfg(test)]
pub(crate) mod tests;
#[cfg(test)]
mod umbrae_public_tests;
