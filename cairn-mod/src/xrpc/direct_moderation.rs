//! The moderation methods of the direct surface, `/direct/xrpc/`: a team
//! member moderating from a client, on any labeler cairn hosts that the
//! member holds a role on. Merged beside [`super::direct_report`], on the
//! primary's public origin only. A labeler is named in the `POST` body by its
//! public DID, or by its Umbrae id for an Umbrae labeler (which has no host or
//! DID, so its id travels only in these bodies, never in a URL or an
//! `atproto-proxy` header).
//!
//! - **`POST tools.cairn.moderation.getDirectPermissions`** `{}`: every
//!   active labeler the caller holds a role on, with its kind, layers, the
//!   caller's effective permissions there and the actions the action panel
//!   offers them there: `{labelers: [{labeler, name, kind, umbrae, did,
//!   member, layers, permissions, actions}], reveal, umbraePosts}`.
//!   `reveal` and `umbraePosts` are whether the caller holds
//!   `horizon.reveal` and `horizon.umbrae_posts` on any of them. A caller
//!   with no role gets `{labelers: []}`.
//! - **`POST tools.cairn.moderation.emitDirectEvent`** `{labeler, subject,
//!   event, audience?, subjectBlobCids?, reportAction?, scheduling?}`: one
//!   event, checked and written as the action panel writes it for that member
//!   there ([`super::emit_event::admit_parsed`], [`crate::intake::Intake::emit`]):
//!   a label, comment, escalate, acknowledge, takedown and its reversal (with
//!   one policy and a severity level, the strikes counted as the panel counts
//!   them, [`crate::ui::strikes::prepare_with`], and their follow-ups), mute
//!   and unmute (of the subject or of a reporter), tag, resolveAppeal; any of
//!   them with a `reportAction` resolves the reports it names, linked to the
//!   event. Each event written here, and each strike follow-up, is marked
//!   `from_client`, which the Activity screen shows ([`crate::ui::activity`]).
//!   A `tools.ozone.moderation.scheduleAction#takedown` with
//!   `scheduling` schedules a takedown of an account (`scheduled`); a
//!   `tools.cairn.moderation.defs#flagEvent` flags the subject from an Umbrae
//!   moderation labeler to a public one. On a labels-only labeler a label
//!   creating or negating one value is written through
//!   [`crate::model::labels::holding`], with `labels.apply`. Any other event
//!   is refused, by an Umbrae labeler's own refusal when it has one, else
//!   `400 UnsupportedEvent`.
//! - **`POST tools.cairn.moderation.getDirectSubject`** `{labeler,
//!   subject}`: the layer acting on the subject, the labels in force there
//!   (with audiences on an Umbrae layer), the subject's status, its open
//!   reports (each with its reporter's handle when it resolves), its last 20
//!   events, and the actions the panel offers on that subject.
//! - **`POST tools.cairn.moderation.getDirectLabeler`** `{labeler}`: what the
//!   client needs to draw the panel: the label values, the system values the
//!   member may apply, audiences (their members only for `labeler.setup`),
//!   reasons, policy names and severity levels, flag targets, and `actions`.
//!
//! **One labeler, three layers.** On a public moderation labeler a kryphocron
//! post is carried out by its kryphocron identity, and an Umbrae post by its
//! Umbrae layer while that is on ([`umbrae_gate::acting_for`]), exactly as the
//! UI's panel does; the member's grants are the labeler's.
//!
//! `subject` is a `com.atproto.admin.defs#repoRef`, a
//! `com.atproto.repo.strongRef` or a
//! `tools.cairn.moderation.defs#umbraePostRef`; a `umbraePostRef` while
//! Umbrae-post reads are off is `400 UmbraePostsUnavailable`.
//!
//! **Auth.** As [`super::direct_report`]: the member's own service JWT,
//! `aud` exactly `[service] did` (bare), `lxm` the method; every refusal is
//! `401 AuthenticationRequired`. A missing permission is `401
//! AuthenticationRequired` naming it, as on `emitEvent`.
//!
//! **One answer for an unavailable labeler.** The team is cairn's own
//! roster: no community membership is asked of prism. Before anything else
//! in the body is read the labeler is looked up, and a caller with no role
//! on it (and no instance role), an unknown id, a draft or disabled
//! labeler, a layer named on its own, a body with no `labeler`, and every
//! Umbrae id while Umbrae labelers are off all get the same `400
//! InvalidRequest` "labeler not available", and nothing is written.
//!
//! **CORS** as [`super::direct_report`]: any origin
//! (`Access-Control-Allow-Origin: *` on every answer, so no `Vary`), `POST`
//! with `Authorization` and `Content-Type`, no credentials, and
//! `Cache-Control: no-store` on every answer.
//!
//! Lines about these methods are at `DEBUG` with the numeric labeler id
//! only.

#![deny(clippy::wildcard_enum_match_arm)]

use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::PgConnection;

use super::AppState;
use super::compat::{status_row, status_view, time};
use super::direct::{body_json, not_available, umbrae_on};
use super::direct_report::{DirectSubject, finish, member, parse_subject, preflight_answer};
use super::emit_event::{EmitRoute, admit_parsed, event_of, run_emit_to};
use super::input::{DEFAULT_JSON_LIMIT, route_body_limit};
use crate::auth::roles::{self, Grants, Permission};
use crate::clients::pds::RecordSource;
use crate::config::Config;
use crate::error::{Error, XrpcError};
use crate::intake::AuthorResolver;
use crate::intake::emit::Emitted;
use crate::intake::flag::Flag;
use crate::model::events::{Event, EventType};
use crate::model::labeler::registry::{Kind, Labeler, Side};
use crate::model::labeler::umbrae_gate::{self, Layer};
use crate::model::labels::holding::{self, HoldError, HoldSubject};
use crate::model::labels::identity::{LabelerKind, kind_for_subject};
use crate::model::opened::{self, Reader};
use crate::model::scope::MembershipSource;
use crate::model::snapshot::chain::{AppviewSource, IndexSource};
use crate::model::snapshot::e5::RequestBudget;
use crate::model::subject::{StatusKey, Subject, SubjectKind, keys, sql};
use crate::outbox::rows::TargetResolver;
use crate::ui::actions::{ActionPanel, LabelerFacts, NO_TWIN_PANEL, SYSTEM_VALUES};

/// `tools.cairn.moderation.getDirectPermissions`.
pub const GET_DIRECT_PERMISSIONS: &str = "tools.cairn.moderation.getDirectPermissions";
/// `tools.cairn.moderation.emitDirectEvent`.
pub const EMIT_DIRECT_EVENT: &str = "tools.cairn.moderation.emitDirectEvent";
/// `tools.cairn.moderation.getDirectSubject`.
pub const GET_DIRECT_SUBJECT: &str = "tools.cairn.moderation.getDirectSubject";
/// `tools.cairn.moderation.getDirectLabeler`.
pub const GET_DIRECT_LABELER: &str = "tools.cairn.moderation.getDirectLabeler";
/// The flag event's `$type`.
pub const FLAG_EVENT: &str = "tools.cairn.moderation.defs#flagEvent";

/// The most open reports `getDirectSubject` lists (newest first); the count
/// is of all of them.
pub const MAX_REPORTS: usize = 100;

/// The most recent events `getDirectSubject` lists.
pub const MAX_EVENTS: i64 = 20;

/// The routes' state.
#[derive(Debug)]
pub struct DirectModerationRoute<M, I, R, A, D> {
    /// The `emitEvent` route the UI's action panels write through.
    pub emit: EmitRoute<M, I, R, A, D>,
}

impl<M, I, R, A, D> Clone for DirectModerationRoute<M, I, R, A, D> {
    fn clone(&self) -> Self {
        Self {
            emit: self.emit.clone(),
        }
    }
}

/// The moderation methods' routes, for the primary's public origin only.
pub fn routes<M, I, R, A, D>(route: DirectModerationRoute<M, I, R, A, D>) -> Router
where
    M: MembershipSource + 'static,
    I: IndexSource + 'static,
    R: RecordSource + 'static,
    A: AppviewSource + 'static,
    D: AuthorResolver + TargetResolver + 'static,
{
    let path = |nsid: &str| format!("/direct/xrpc/{nsid}");
    Router::new()
        .route(
            &path(GET_DIRECT_PERMISSIONS),
            post(get_direct_permissions::<M, I, R, A, D>).options(preflight::<M, I, R, A, D>),
        )
        .route(
            &path(EMIT_DIRECT_EVENT),
            post(emit_direct_event::<M, I, R, A, D>).options(preflight::<M, I, R, A, D>),
        )
        .route(
            &path(GET_DIRECT_SUBJECT),
            post(get_direct_subject::<M, I, R, A, D>).options(preflight::<M, I, R, A, D>),
        )
        .route(
            &path(GET_DIRECT_LABELER),
            post(get_direct_labeler::<M, I, R, A, D>).options(preflight::<M, I, R, A, D>),
        )
        .layer(route_body_limit(DEFAULT_JSON_LIMIT))
        .with_state(route)
}

async fn preflight<M, I, R, A, D>(
    State(route): State<DirectModerationRoute<M, I, R, A, D>>,
    headers: HeaderMap,
) -> Response {
    preflight_answer(&route.emit.app.config, &headers)
}

fn answer(config: &Config, headers: &HeaderMap, r: Result<Value, XrpcError>) -> Response {
    let r = match r {
        Ok(v) => axum::Json(v).into_response(),
        Err(e) => e.into_response(),
    };
    finish(config, headers, r)
}

fn db(e: sqlx::Error) -> XrpcError {
    Error::from(e).to_xrpc()
}

fn invalid(msg: &'static str) -> XrpcError {
    XrpcError::invalid_request(msg)
}

fn unsupported_event() -> XrpcError {
    XrpcError::bad_request("UnsupportedEvent", "this event type is not supported here")
}

fn labels_only_event() -> XrpcError {
    XrpcError::bad_request(
        "UnsupportedEvent",
        "a labels-only labeler takes label events only",
    )
}

fn kind_str(kind: Kind) -> &'static str {
    match kind {
        Kind::Moderation => "moderation",
        Kind::LabelsOnly => "labels_only",
    }
}

// --- the gate ---------------------------------------------------------------

/// A labeler the caller holds a role on, with what the caller holds there.
#[derive(Debug, Clone)]
struct Seen {
    id: i64,
    /// What the client names it by: its public DID, or its Umbrae id.
    named: String,
    name: String,
    kind: Kind,
    /// An Umbrae labeler.
    umbrae: bool,
    /// An Umbrae labeler's layer (a community labeler's communities).
    umbrae_layer: Layer,
    /// A public moderation labeler with a kryphocron identity.
    kryphocron: bool,
    /// A public moderation labeler's Umbrae layer, while it is on.
    layer: Option<i64>,
    grants: Grants,
}

impl Seen {
    /// The layers the labeler acts through.
    fn layers(&self) -> Vec<&'static str> {
        if self.umbrae {
            return vec!["umbrae"];
        }
        let mut out = vec!["public"];
        if self.kryphocron {
            out.push("kryphocron");
        }
        if self.layer.is_some() {
            out.push("umbrae");
        }
        out
    }
}

/// What the client names labeler `l` by.
fn named_by(l: &Labeler) -> Option<String> {
    l.umbrae_id
        .clone()
        .or_else(|| l.identity(Side::Public).map(|i| i.did.clone()))
}

/// The labelers a member may act on: every active one cairn hosts with a
/// public identity, and every active Umbrae labeler while Umbrae labelers
/// are on; never a moderation labeler's Umbrae layer on its own (it is
/// reached through its labeler).
fn actable(st: &AppState) -> (Vec<Arc<Labeler>>, Vec<Arc<Labeler>>) {
    let on = umbrae_on(st);
    let all = st.registry.labelers();
    let actable = all
        .iter()
        .filter(|l| {
            l.state == "active"
                && !l.hidden
                && l.umbrae_twin_of.is_none()
                && match l.umbrae_id {
                    Some(_) => on && umbrae_gate::is_umbrae(l),
                    None => l.identity(Side::Public).is_some(),
                }
        })
        .cloned()
        .collect();
    (actable, all)
}

/// Labeler `l` as the member `did` sees it: `None` unless the visibility
/// rule lets `did` see it and `did` has effective grants there, the grants
/// the UI's session on it carries.
async fn seen_by(
    conn: &mut PgConnection,
    st: &AppState,
    did: &str,
    l: &Labeler,
    all: &[Arc<Labeler>],
) -> Result<Option<Seen>, sqlx::Error> {
    let Some(named) = named_by(l) else {
        return Ok(None);
    };
    if !umbrae_gate::sees(&mut *conn, did, l.id).await? {
        return Ok(None);
    }
    let Some(grants) = roles::grants_on(&mut *conn, did, l.id).await? else {
        return Ok(None);
    };
    let umbrae = l.umbrae_id.is_some();
    let umbrae_layer = if umbrae {
        umbrae_gate::layer_of(&mut *conn, l.id).await?
    } else {
        Layer::default()
    };
    let layer = if !umbrae && l.kind == Kind::Moderation && umbrae_on(st) {
        all.iter()
            .find(|t| t.umbrae_twin_of == Some(l.id) && t.state == "active")
            .map(|t| t.id)
    } else {
        None
    };
    Ok(Some(Seen {
        id: l.id,
        named,
        name: l.display_name.clone(),
        kind: l.kind,
        umbrae,
        umbrae_layer,
        kryphocron: !umbrae && l.kind == Kind::Moderation && l.identity(Side::Kryphocron).is_some(),
        layer,
        grants,
    }))
}

/// A call that names a labeler, admitted: the member, the labeler, the body.
struct Admitted {
    did: String,
    seen: Seen,
    body: Value,
}

/// The token, then the labeler the body names, before anything else in the
/// body is read; every labeler that is not there for the caller gets the one
/// "labeler not available".
async fn admit(
    st: &AppState,
    headers: &HeaderMap,
    nsid: &str,
    body: &Bytes,
) -> Result<Admitted, XrpcError> {
    let did = member(st, headers, nsid).await?;
    let body: Value = body_json(body).map_err(|_| not_available())?;
    let named = body
        .get("labeler")
        .and_then(Value::as_str)
        .ok_or_else(not_available)?;
    let (actable, all) = actable(st);
    let Some(l) = actable
        .into_iter()
        .find(|l| named_by(l).as_deref() == Some(named))
    else {
        return Err(not_available());
    };
    let mut conn = st.pool.acquire().await.map_err(db)?;
    let seen = seen_by(&mut conn, st, &did, &l, &all)
        .await
        .map_err(db)?
        .ok_or_else(not_available)?;
    Ok(Admitted { did, seen, body })
}

/// The labeler row that carries out `seen`'s work on `subject`: itself, its
/// kryphocron identity being the same row, or its Umbrae layer for an Umbrae
/// post ([`umbrae_gate::acting_for`]).
async fn acting(
    conn: &mut PgConnection,
    seen_id: i64,
    subject: &Subject,
) -> Result<i64, XrpcError> {
    umbrae_gate::acting_for(conn, seen_id, subject.umbrae_uri().is_some())
        .await
        .map_err(db)?
        .id(seen_id)
        .ok_or_else(umbrae_gate::no_umbrae_layer)
}

/// `400 SubjectOutOfScope` for a kryphocron post on a public moderation
/// labeler with no kryphocron identity, as the panel says.
fn no_twin(seen: &Seen, subject: &Subject) -> Result<(), XrpcError> {
    if !seen.umbrae
        && seen.kind == Kind::Moderation
        && !seen.kryphocron
        && kind_for_subject(subject) == LabelerKind::Kryphocron
    {
        return Err(XrpcError::bad_request("SubjectOutOfScope", NO_TWIN_PANEL));
    }
    Ok(())
}

// --- actions ----------------------------------------------------------------

/// The actions the panel offers `seen`'s member on the labeler, by their
/// grants and the labeler's gates.
fn labeler_actions(seen: &Seen) -> Vec<&'static str> {
    let g = seen.grants;
    let mut out = Vec::new();
    if g.has(Permission::LabelsApply) {
        out.push("label");
    }
    if seen.kind != Kind::Moderation {
        return out;
    }
    if g.has(Permission::CasesTriage) {
        out.extend([
            "comment",
            "escalate",
            "acknowledge",
            "tag",
            "resolve",
            "resolveAppeal",
        ]);
    }
    // An Umbrae labeler takes nothing down but a community labeler's
    // community posts.
    if g.has(Permission::Takedowns) && (!seen.umbrae || !seen.umbrae_layer.communities.is_empty()) {
        out.extend(["takedown", "reverseTakedown"]);
    }
    if g.has(Permission::Mutes) {
        out.extend(["mute", "unmute", "muteReporter", "unmuteReporter"]);
    }
    if g.has(Permission::Scheduled) && !seen.umbrae {
        out.push("schedule");
    }
    if seen.umbrae && g.has(Permission::CasesTriage) {
        out.push("flag");
    }
    out
}

/// The actions the panel offers `seen`'s member on one subject, from the
/// panel's own flags for the acting labeler.
fn subject_actions(seen: &Seen, p: &ActionPanel) -> Vec<&'static str> {
    let g = seen.grants;
    let mut out = Vec::new();
    if seen.kind != Kind::Moderation {
        // A message takes no label; one on a conversation is the account's.
        if g.has(Permission::LabelsApply) && (!p.is_chat || p.labels_account) {
            out.push("label");
        }
        return out;
    }
    if !p.open() {
        return out;
    }
    if p.can_label {
        out.push("label");
    }
    if g.has(Permission::CasesTriage) {
        out.extend([
            "comment",
            "escalate",
            "acknowledge",
            "tag",
            "resolve",
            "resolveAppeal",
        ]);
    }
    if p.can_takedown {
        out.extend(["takedown", "reverseTakedown"]);
    }
    if p.can_mute {
        out.extend(["mute", "unmute"]);
        if p.account {
            out.extend(["muteReporter", "unmuteReporter"]);
        }
    }
    if g.has(Permission::Scheduled) && p.account && !p.umbrae {
        out.push("schedule");
    }
    if seen.umbrae && p.umbrae && g.has(Permission::CasesTriage) {
        out.push("flag");
    }
    out
}

// --- getDirectPermissions ---------------------------------------------------

async fn permissions<M, I, R, A, D>(
    route: &DirectModerationRoute<M, I, R, A, D>,
    headers: &HeaderMap,
) -> Result<Value, XrpcError> {
    let st = &route.emit.app;
    let did = member(st, headers, GET_DIRECT_PERMISSIONS).await?;
    let (actable, all) = actable(st);
    let mut seen = Vec::new();
    if !actable.is_empty() {
        let mut conn = st.pool.acquire().await.map_err(db)?;
        for l in &actable {
            if let Some(s) = seen_by(&mut conn, st, &did, l, &all).await.map_err(db)? {
                seen.push(s);
            }
        }
    }
    if seen.is_empty() {
        tracing::debug!(event = "direct_permissions_listed", labelers = 0);
        return Ok(json!({"labelers": []}));
    }
    seen.sort_by(|a, b| (&a.name, &a.named).cmp(&(&b.name, &b.named)));
    let reveal = seen.iter().any(|s| s.grants.has(Permission::HorizonReveal));
    let umbrae_posts = seen
        .iter()
        .any(|s| s.grants.has(Permission::HorizonUmbraePosts));
    let labelers: Vec<Value> = seen
        .iter()
        .map(|s| {
            let mut ids = s.grants.perms.ids();
            ids.sort_unstable();
            json!({
                "labeler": s.named,
                "name": s.name,
                "kind": kind_str(s.kind),
                "umbrae": s.umbrae,
                "did": did,
                "member": true,
                "layers": s.layers(),
                "permissions": ids,
                "actions": labeler_actions(s),
            })
        })
        .collect();
    tracing::debug!(
        event = "direct_permissions_listed",
        labelers = labelers.len()
    );
    Ok(json!({
        "labelers": labelers,
        "reveal": reveal,
        "umbraePosts": umbrae_posts,
    }))
}

/// `POST /direct/xrpc/tools.cairn.moderation.getDirectPermissions`.
pub async fn get_direct_permissions<M, I, R, A, D>(
    State(route): State<DirectModerationRoute<M, I, R, A, D>>,
    headers: HeaderMap,
) -> Response {
    let r = permissions(&route, &headers).await;
    answer(&route.emit.app.config, &headers, r)
}

// --- emitDirectEvent --------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EmitInput {
    subject: Value,
    event: Value,
    audience: Option<String>,
    #[serde(default)]
    subject_blob_cids: Vec<String>,
    report_action: Option<Value>,
    scheduling: Option<Value>,
}

/// The flag's fields.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FlagInput {
    comment: Option<String>,
    target: Option<String>,
    reason_type: Option<String>,
    escalate_target: Option<bool>,
}

/// Whether the raw event names a policy or a severity level.
fn strike_fields(e: &Value) -> bool {
    e.get("policies")
        .and_then(Value::as_array)
        .is_some_and(|p| !p.is_empty())
        || e.get("severityLevel")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty())
}

/// `400 InvalidRequest`: a policy or severity level on an event that takes
/// none.
fn strikes_refused() -> XrpcError {
    invalid("policies and severityLevel go only with a takedown or its reversal")
}

/// A text field as the UI's forms take it: trimmed, `None` when empty.
fn text(v: Option<&str>) -> Option<String> {
    v.map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
}

/// The events the action panel writes.
fn on_panel(kind: EventType) -> bool {
    matches!(
        kind,
        EventType::Label
            | EventType::Comment
            | EventType::Escalate
            | EventType::Acknowledge
            | EventType::Takedown
            | EventType::ReverseTakedown
            | EventType::Mute
            | EventType::Unmute
            | EventType::MuteReporter
            | EventType::UnmuteReporter
            | EventType::Tag
            | EventType::ResolveAppeal
    )
}

/// One event as the UI's service layer writes it
/// ([`crate::ui::service::UiService::emit_to`]): on the layer acting on its
/// subject, through the role and value checks, then the event path.
async fn emit_on<M, I, R, A, D>(
    route: &EmitRoute<M, I, R, A, D>,
    grants: Grants,
    mut ev: Event,
    raw_cids: &[String],
    audience: Option<String>,
    deadline: tokio::time::Instant,
) -> Result<Emitted, XrpcError>
where
    M: MembershipSource + 'static,
    I: IndexSource + 'static,
    R: RecordSource + 'static,
    A: AppviewSource + 'static,
    D: AuthorResolver + TargetResolver + 'static,
{
    {
        let mut conn = route.app.pool.acquire().await.map_err(db)?;
        ev.labeler_id = acting(&mut conn, ev.labeler_id, &ev.subject).await?;
    }
    admit_parsed(route, Some(grants), &mut ev, raw_cids)?;
    run_emit_to(route.clone(), ev, grants, deadline, audience).await
}

/// Mark event `id` as written from a client (`moderation_event.from_client`):
/// the Activity screen shows it so.
async fn mark_from_client(pool: &sqlx::PgPool, id: i64) -> Result<(), XrpcError> {
    sqlx::query("UPDATE moderation_event SET from_client = true WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .map_err(db)?;
    Ok(())
}

/// The strike follow-ups' writer: each follow-up through [`emit_on`] with
/// the member's grants, as the panel's are; each marked as from a client.
struct Follower<M, I, R, A, D> {
    route: EmitRoute<M, I, R, A, D>,
    grants: Grants,
}

impl<M, I, R, A, D> crate::ui::strikes::Emit for Follower<M, I, R, A, D>
where
    M: MembershipSource + 'static,
    I: IndexSource + 'static,
    R: RecordSource + 'static,
    A: AppviewSource + 'static,
    D: AuthorResolver + TargetResolver + 'static,
{
    fn emit_one(
        &self,
        ev: Event,
    ) -> impl std::future::Future<Output = Result<i64, XrpcError>> + Send {
        let route = self.route.clone();
        let grants = self.grants;
        async move {
            let deadline = RequestBudget::start().deadline();
            let id = emit_on(&route, grants, ev, &[], None, deadline)
                .await?
                .event_id;
            mark_from_client(&route.app.pool, id).await?;
            Ok(id)
        }
    }
}

async fn emit<M, I, R, A, D>(
    route: &DirectModerationRoute<M, I, R, A, D>,
    headers: &HeaderMap,
    body: &Bytes,
) -> Result<Value, XrpcError>
where
    M: MembershipSource + 'static,
    I: IndexSource + 'static,
    R: RecordSource + 'static,
    A: AppviewSource + 'static,
    D: AuthorResolver + TargetResolver + 'static,
{
    let deadline = RequestBudget::start().deadline();
    let st = &route.emit.app;
    let a = admit(st, headers, EMIT_DIRECT_EVENT, body).await?;
    let input: EmitInput = serde_json::from_value(a.body.clone())
        .map_err(|_| invalid("the body needs labeler, subject and event"))?;
    let subject = parse_subject(&input.subject, st.config.prism.umbrae_posts)?;
    let ty = input
        .event
        .get("$type")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    if ty == FLAG_EVENT {
        if input.audience.is_some() {
            return Err(invalid("an audience applies only to a label event"));
        }
        if strike_fields(&input.event) {
            return Err(strikes_refused());
        }
        let f: FlagInput = serde_json::from_value(input.event.clone())
            .map_err(|_| invalid("event must be an event object"))?;
        return flag(route, &a, &subject, &f, deadline).await;
    }
    if ty == crate::model::scheduled::TAKEDOWN_TYPE {
        return schedule(route, &a, &subject, input).await;
    }
    if input.scheduling.is_some() {
        return Err(invalid("scheduling goes only with a scheduled takedown"));
    }
    let (s, cid) = subject.subject();
    // As the action panel: a record event names the version it was shown.
    let cid = matches!(s.kind(), SubjectKind::Record(_))
        .then(|| cid.map(str::to_owned))
        .flatten();
    let mut raw = input.event.clone();
    // A label's two lists default to empty, as the panel's form sends them.
    if let Some(o) = raw.as_object_mut()
        && ty.ends_with("#modEventLabel")
    {
        for k in ["createLabelVals", "negateLabelVals"] {
            o.entry(k).or_insert_with(|| json!([]));
        }
    }
    let mut ev = event_of(raw, s.clone(), cid, &a.did)?;
    ev.labeler_id = a.seen.id;
    ev.comment = text(ev.comment.as_deref());
    let kind = ev.kind;
    let panel = on_panel(kind);
    if !panel || (a.seen.kind == Kind::LabelsOnly && kind != EventType::Label) {
        // An Umbrae labeler's own refusal when it has one.
        if a.seen.umbrae {
            umbrae_gate::admit_event(&ev)?;
        }
        return Err(if panel {
            labels_only_event()
        } else {
            unsupported_event()
        });
    }
    if input.audience.is_some() && kind != EventType::Label {
        return Err(invalid("an audience applies only to a label event"));
    }
    if strike_fields(&input.event) && !kind.carries_strikes() {
        return Err(strikes_refused());
    }
    if a.seen.kind == Kind::LabelsOnly {
        if input.report_action.as_ref().is_some_and(|v| !v.is_null()) {
            return Err(invalid("a labels-only labeler has no reports"));
        }
        return labels_only(route, &a, &ev, input.audience.as_deref()).await;
    }
    if let Some(ra) = input.report_action.as_ref().filter(|v| !v.is_null()) {
        ev.report_action = Some(crate::model::reports::action::parse(ra, &ev)?);
    }
    // An Umbrae labeler's own refusals come first: the panel never offers
    // what they refuse.
    if a.seen.umbrae {
        umbrae_gate::admit_event_as(&ev, &a.seen.umbrae_layer)?;
    }
    no_twin(&a.seen, s)?;
    {
        let mut conn = st.pool.acquire().await.map_err(db)?;
        ev.labeler_id = acting(&mut conn, a.seen.id, s).await?;
    }
    // The strikes as the panel counts them: one policy and a severity level
    // picked, the count and expiry the labeler's settings give.
    let policies = std::mem::take(&mut ev.policies);
    let severity = ev.severity_level.take();
    ev.strike_count = None;
    ev.strike_expires_at = None;
    if policies.len() > 1 {
        return Err(invalid("a takedown names one policy"));
    }
    let follow = crate::ui::strikes::prepare_with(
        &st.pool,
        st.config.service.did.as_str(),
        &st.config.strikes.suspension,
        text(policies.first().map(String::as_str)),
        text(severity.as_deref()),
        &mut ev,
    )
    .await
    .map_err(|e| e.to_xrpc())?
    .map_err(XrpcError::invalid_request)?;
    let grants = a.seen.grants;
    let written = ev.clone();
    let emitted = emit_on(
        &route.emit,
        grants,
        ev,
        &input.subject_blob_cids,
        input.audience,
        deadline,
    )
    .await?;
    mark_from_client(&st.pool, emitted.event_id).await?;
    let follower = Follower {
        route: route.emit.clone(),
        grants,
    };
    let steps = crate::ui::strikes::follow_up_with(
        &st.pool,
        &st.config.strikes.suspension,
        &follower,
        &written,
        follow,
    )
    .await
    .map_err(db)?;
    tracing::debug!(
        event = "direct_event_emitted",
        labeler_id = a.seen.id,
        event_id = emitted.event_id
    );
    let mut out = json!({"eventId": emitted.event_id, "createdAt": time(emitted.created_at)});
    if !steps.lines.is_empty() {
        out["steps"] = json!(steps.lines);
    }
    Ok(out)
}

/// A scheduled takedown of an account, as `scheduleAction` takes it
/// (`scheduled`), on a moderation labeler.
async fn schedule<M, I, R, A, D>(
    route: &DirectModerationRoute<M, I, R, A, D>,
    a: &Admitted,
    subject: &DirectSubject,
    input: EmitInput,
) -> Result<Value, XrpcError>
where
    M: MembershipSource + 'static,
    I: IndexSource + 'static,
    R: RecordSource + 'static,
    A: AppviewSource + 'static,
    D: AuthorResolver + TargetResolver + 'static,
{
    if a.seen.kind != Kind::Moderation {
        return Err(labels_only_event());
    }
    if a.seen.umbrae {
        return Err(umbrae_gate::cannot_take_down());
    }
    roles::require(Some(a.seen.grants), Permission::Scheduled)?;
    let (s, _) = subject.subject();
    if !matches!(s.kind(), SubjectKind::Account) {
        return Err(invalid("a scheduled takedown names an account"));
    }
    if input.audience.is_some() {
        return Err(invalid("an audience applies only to a label event"));
    }
    let scheduling = input
        .scheduling
        .ok_or_else(|| invalid("a scheduled takedown needs scheduling"))?;
    let mut body = json!({
        "action": input.event,
        "subjects": [s.did()],
        "createdBy": a.did,
        "scheduling": scheduling,
    });
    if let Some(ra) = input.report_action {
        body["reportAction"] = ra;
    }
    let req = super::scheduled::parse_schedule(body.to_string().as_bytes())?;
    let out = super::scheduled::run_schedule(&route.emit, a.seen.id, &a.did, req).await?;
    tracing::debug!(event = "direct_takedown_scheduled", labeler_id = a.seen.id);
    Ok(out.to_json())
}

/// A labels-only labeler's label: one value created or negated, as the
/// labels page applies or removes it, with `labels.apply`.
async fn labels_only<M, I, R, A, D>(
    route: &DirectModerationRoute<M, I, R, A, D>,
    a: &Admitted,
    ev: &Event,
    audience: Option<&str>,
) -> Result<Value, XrpcError> {
    if a.seen.umbrae {
        umbrae_gate::admit_event(ev)?;
    } else if audience.is_some() {
        return Err(umbrae_gate::audience_not_umbrae());
    }
    if !a.seen.grants.has(Permission::LabelsApply) {
        return Err(roles::not_held(Permission::LabelsApply));
    }
    let mut values = ev
        .create_label_vals
        .iter()
        .map(|v| (v, true))
        .chain(ev.negate_label_vals.iter().map(|v| (v, false)));
    let (Some((value, create)), None) = (values.next(), values.next()) else {
        return Err(invalid("a labels-only labeler takes one value per event"));
    };
    let target = ev
        .subject
        .label_target()
        .ok_or_else(|| XrpcError::bad_request("SubjectOutOfScope", holding::OUT_OF_SCOPE))?;
    let subject = HoldSubject::parse(&target).map_err(hold_error)?;
    let st = &route.emit.app;
    let written = if create {
        let hours = match ev.duration_in_hours {
            None | Some(0) => None,
            Some(h) => Some(u32::try_from(h).map_err(|_| hold_error(HoldError::BadExpiry))?),
        };
        holding::apply_to(
            &st.pool,
            &st.labelers,
            a.seen.id,
            &subject,
            value,
            hours,
            audience,
            &a.did,
        )
        .await
    } else {
        if audience.is_some() {
            return Err(invalid("an audience is given only with a created value"));
        }
        holding::remove(&st.pool, &st.labelers, a.seen.id, &subject, value, &a.did).await
    };
    written.map_err(hold_error)?;
    tracing::debug!(event = "direct_label_written", labeler_id = a.seen.id);
    Ok(json!({}))
}

fn hold_error(e: HoldError) -> XrpcError {
    match &e {
        HoldError::OutOfScope => XrpcError::bad_request("SubjectOutOfScope", holding::OUT_OF_SCOPE),
        HoldError::UnknownAudience => umbrae_gate::unknown_audience(),
        HoldError::NotLabelsOnly | HoldError::NotActive => not_available(),
        HoldError::BadSubject
        | HoldError::UnknownValue
        | HoldError::BadExpiry
        | HoldError::NotHeld
        | HoldError::UmbraeRestore => XrpcError::invalid_request(e.to_string()),
        HoldError::Route(_) | HoldError::Label(_) => {
            if e.is_refusal() {
                XrpcError::invalid_request(e.to_string())
            } else {
                tracing::debug!(event = "direct_label_write_failed", error = %e);
                XrpcError::unavailable(
                    "LabelWriteFailed",
                    "the label could not be written; try again",
                )
            }
        }
    }
}

/// A flag to a public moderation labeler, checked as the UI's flag form
/// checks it: an Umbrae moderation labeler and `cases.triage` on it, an
/// active public moderation labeler as the target, one of its reasons, and
/// the target's case escalated only where the member holds `cases.triage`
/// there too.
async fn flag<M, I, R, A, D>(
    route: &DirectModerationRoute<M, I, R, A, D>,
    a: &Admitted,
    subject: &DirectSubject,
    e: &FlagInput,
    deadline: tokio::time::Instant,
) -> Result<Value, XrpcError>
where
    M: MembershipSource,
    I: IndexSource,
    R: RecordSource,
    A: AppviewSource,
    D: AuthorResolver + TargetResolver,
{
    if a.seen.kind != Kind::Moderation {
        return Err(labels_only_event());
    }
    // Only an Umbrae labeler flags; a public one acts itself.
    if !a.seen.umbrae {
        return Err(unsupported_event());
    }
    if !a.seen.grants.has(Permission::CasesTriage) {
        return Err(roles::not_held(Permission::CasesTriage));
    }
    let target = text(e.target.as_deref()).ok_or_else(|| invalid("a flag needs target"))?;
    let reason =
        text(e.reason_type.as_deref()).ok_or_else(|| invalid("a flag needs reasonType"))?;
    let st = &route.emit.app;
    let mut conn = st.pool.acquire().await.map_err(db)?;
    let found: Option<(i64, String)> = sqlx::query_as(&format!(
        "SELECT l.id, l.display_name FROM labeler l
         JOIN labeler_identity pi ON pi.labeler_id = l.id AND pi.side = 'public'
         WHERE pi.did = $1 AND {}",
        crate::ui::flag::TARGET_SQL
    ))
    .bind(&target)
    .fetch_optional(&mut *conn)
    .await
    .map_err(db)?;
    let Some((target_id, target_name)) = found else {
        return Err(invalid("target is not an active public moderation labeler"));
    };
    crate::model::labeler::store::reasons(&mut conn, target_id)
        .await
        .map_err(db)?
        .check(&reason)?;
    let escalate_target = e.escalate_target.unwrap_or(false)
        && roles::grants_on(&mut conn, &a.did, target_id)
            .await
            .map_err(db)?
            .is_some_and(|g| g.has(Permission::CasesTriage));
    drop(conn);
    let (s, cid) = subject.subject();
    let flag = Flag {
        labeler_id: a.seen.id,
        target_id,
        target_name,
        subject: s.clone(),
        cid: cid.map(str::to_owned),
        moderator: a.did.clone(),
        reason_type: reason,
        comment: text(e.comment.as_deref()),
        escalate_target,
    };
    let done = route
        .emit
        .intake
        .file_flag(&flag, &st.labelers, &*route.emit.background, deadline)
        .await?;
    tracing::debug!(
        event = "direct_flag_filed",
        labeler_id = a.seen.id,
        target_id,
        flag_id = done.flag_id
    );
    Ok(json!({"eventId": done.escalate_event, "flagId": done.flag_id}))
}

/// `POST /direct/xrpc/tools.cairn.moderation.emitDirectEvent`.
pub async fn emit_direct_event<M, I, R, A, D>(
    State(route): State<DirectModerationRoute<M, I, R, A, D>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response
where
    M: MembershipSource + 'static,
    I: IndexSource + 'static,
    R: RecordSource + 'static,
    A: AppviewSource + 'static,
    D: AuthorResolver + TargetResolver + 'static,
{
    let r = emit(&route, &headers, &body).await;
    answer(&route.emit.app.config, &headers, r)
}

// --- getDirectSubject -------------------------------------------------------

#[derive(Debug, Deserialize)]
struct SubjectInput {
    subject: Value,
}

/// `(id, status, reportType, comment, reporter, createdAt, open)`, the last
/// how many there are in all.
type ReportRow = (
    i64,
    String,
    String,
    Option<String>,
    String,
    DateTime<Utc>,
    i64,
);

/// Labeler `labeler_id`'s newest [`MAX_REPORTS`] reports on the subject of
/// status key `key` that are not closed, newest first.
async fn open_reports(
    conn: &mut PgConnection,
    labeler_id: i64,
    key: &StatusKey,
) -> Result<Vec<ReportRow>, sqlx::Error> {
    let [did, path, convo] = key.columns();
    sqlx::query_as(&format!(
        "SELECT r.id, r.status, r.report_type, e.comment, r.reporter_did, r.created_at,
                count(*) OVER () AS open
         FROM (SELECT $2::text, $3::text, $4::text) AS k({})
         JOIN report r ON {} AND r.labeler_id = $1
         JOIN moderation_event e ON e.id = r.event_id
         WHERE r.status <> 'closed'
         ORDER BY r.id DESC LIMIT $5",
        keys::STATUS_KEY_COLUMNS,
        sql::status_report_join("k", "r")
    ))
    .bind(labeler_id)
    .bind(did)
    .bind(path)
    .bind(convo)
    .bind(i64::try_from(MAX_REPORTS).unwrap_or(i64::MAX))
    .fetch_all(conn)
    .await
}

/// `(id, action, createdBy, createdAt, comment, createLabelVals,
/// negateLabelVals, addedTags, removedTags, durationInHours)`.
type EventRow = (
    i64,
    String,
    String,
    DateTime<Utc>,
    Option<String>,
    Vec<String>,
    Vec<String>,
    Vec<String>,
    Vec<String>,
    Option<i32>,
);

/// Labeler `labeler_id`'s last [`MAX_EVENTS`] events on the subject of
/// status key `key`, newest first.
async fn recent_events(
    conn: &mut PgConnection,
    labeler_id: i64,
    key: &StatusKey,
) -> Result<Vec<EventRow>, sqlx::Error> {
    let [did, path, convo] = key.columns();
    sqlx::query_as(&format!(
        "SELECT e.id, e.action, e.created_by, e.created_at, e.comment, e.create_label_vals,
                e.negate_label_vals, e.added_tags, e.removed_tags, e.duration_in_hours
         FROM (SELECT $2::text, $3::text, $4::text) AS k({})
         JOIN moderation_event e ON e.labeler_id = $1 AND {}
         ORDER BY e.id DESC
         LIMIT $5",
        keys::STATUS_KEY_COLUMNS,
        sql::status_event_join("k", "e")
    ))
    .bind(labeler_id)
    .bind(did)
    .bind(path)
    .bind(convo)
    .bind(MAX_EVENTS)
    .fetch_all(conn)
    .await
}

/// A public labeler's labels in force on `target` (any of its identities'),
/// as the panel's negation list reads them, with `!takedown` and
/// `!suspend` too: `(val, cts, exp)`.
async fn public_labels(
    conn: &mut PgConnection,
    labeler_id: i64,
    target: &str,
) -> Result<Vec<(String, String, Option<String>)>, sqlx::Error> {
    let on = crate::model::labels::keys::uri_sql("l", target);
    on.bind(
        sqlx::query_as(&format!(
            "SELECT val, cts, exp FROM (
                 SELECT DISTINCT ON (l.src, l.cid, l.val) l.val, l.neg, l.cts, l.exp
                 FROM label l JOIN labeler_identity i ON i.did = l.src
                 WHERE i.labeler_id = $1 AND {}
                 ORDER BY l.src, l.cid, l.val, l.id DESC
             ) latest
             WHERE NOT neg AND (exp IS NULL OR {} > clock_timestamp())
             ORDER BY val",
            on.render(2),
            crate::model::labels::store::exp_time_sql("exp")
        ))
        .bind(labeler_id),
    )
    .fetch_all(conn)
    .await
}

/// `did`'s handle, when it resolves (from the cache when there).
async fn handle_of(st: &AppState, did: &str) -> Option<String> {
    st.auth
        .resolver()
        .resolve(did, crate::clients::did::Freshness::Cached)
        .await
        .ok()
        .and_then(|d| d.handle().map(str::to_owned))
}

async fn subject_read<M, I, R, A, D>(
    route: &DirectModerationRoute<M, I, R, A, D>,
    headers: &HeaderMap,
    body: &Bytes,
) -> Result<Value, XrpcError> {
    let st = &route.emit.app;
    let a = admit(st, headers, GET_DIRECT_SUBJECT, body).await?;
    // Every member there holds it, as on every UI page.
    roles::require(Some(a.seen.grants), Permission::CasesView)?;
    let input: SubjectInput = serde_json::from_value(a.body.clone())
        .map_err(|_| invalid("the body needs labeler and subject"))?;
    let subject = parse_subject(&input.subject, st.config.prism.umbrae_posts)?;
    let (s, _) = subject.subject();
    let mut conn = st.pool.acquire().await.map_err(db)?;
    // The layer acting on the subject: a labels-only labeler acts as itself.
    let acting_id = if a.seen.kind == Kind::Moderation {
        no_twin(&a.seen, s)?;
        acting(&mut conn, a.seen.id, s).await?
    } else {
        a.seen.id
    };
    let acting_umbrae = umbrae_gate::umbrae_id_of(&mut conn, acting_id)
        .await
        .map_err(db)?;
    let layer = if acting_umbrae.is_some() {
        "umbrae"
    } else if kind_for_subject(s) == LabelerKind::Kryphocron {
        "kryphocron"
    } else {
        "public"
    };
    let labels: Vec<Value> = match (s.label_target(), &acting_umbrae) {
        (None, _) => Vec::new(),
        (Some(t), Some(u)) => umbrae_gate::current_labels(&mut conn, acting_id, u, &t)
            .await
            .map_err(db)?
            .into_iter()
            .map(|l| {
                let mut v = json!({"val": l.val, "cts": l.cts});
                if let Some(e) = l.exp {
                    v["exp"] = Value::String(e);
                }
                if let Some(au) = l.audience {
                    v["audience"] = Value::String(au);
                }
                v
            })
            .collect(),
        (Some(t), None) => public_labels(&mut conn, acting_id, &t)
            .await
            .map_err(db)?
            .into_iter()
            .map(|(val, cts, exp)| {
                let mut v = json!({"val": val, "cts": cts});
                if let Some(e) = exp {
                    v["exp"] = Value::String(e);
                }
                v
            })
            .collect(),
    };
    let facts = LabelerFacts::read(&mut conn, acting_id).await.map_err(db)?;
    let panel = ActionPanel::flags(a.seen.grants, "", s, &facts);
    let mut out = json!({
        "labeler": a.seen.named,
        "subject": subject.to_json(),
        "layer": layer,
        "labels": labels,
        "reports": [],
        "openReportCount": 0,
        "events": [],
        "actions": subject_actions(&a.seen, &panel),
    });
    // A labels-only labeler has no case space.
    if a.seen.kind == Kind::Moderation {
        let key = s.status_key();
        if let Some(row) = status_row(&st.pool, acting_id, &key).await.map_err(db)? {
            let open = opened::may_read(&mut conn, Reader::Member(&a.did), s)
                .await
                .map_err(db)?;
            let mut v = status_view(&row, open);
            v["subject"] = subject.to_json();
            out["status"] = v;
        }
        let reports = open_reports(&mut conn, acting_id, &key).await.map_err(db)?;
        out["openReportCount"] = reports.first().map_or(0, |r| r.6).into();
        let events = recent_events(&mut conn, acting_id, &key)
            .await
            .map_err(db)?;
        drop(conn);
        let mut reporters: Vec<&str> = reports.iter().map(|r| r.4.as_str()).collect();
        reporters.sort_unstable();
        reporters.dedup();
        let handles: std::collections::HashMap<&str, String> = futures_util::future::join_all(
            reporters
                .iter()
                .map(|d| async move { handle_of(st, d).await.map(|h| (*d, h)) }),
        )
        .await
        .into_iter()
        .flatten()
        .collect();
        out["reports"] = reports
            .iter()
            .map(|(id, status, reason_type, comment, by, at, _)| {
                let mut v = json!({
                    "id": id,
                    "status": status,
                    "reasonType": reason_type,
                    "reportedBy": by,
                    "createdAt": time(*at),
                });
                if let Some(h) = handles.get(by.as_str()) {
                    v["reporterHandle"] = Value::String(h.clone());
                }
                if let Some(c) = comment {
                    v["reason"] = Value::String(c.clone());
                    v["comment"] = Value::String(c.clone());
                }
                v
            })
            .collect();
        out["events"] = events
            .into_iter()
            .map(
                |(id, action, by, at, comment, create, negate, add, remove, hours)| {
                    let mut v = json!({
                        "id": id,
                        "action": action,
                        "createdBy": by,
                        "createdAt": time(at),
                    });
                    if let Some(c) = comment {
                        v["comment"] = Value::String(c);
                    }
                    for (k, list) in [
                        ("createLabelVals", create),
                        ("negateLabelVals", negate),
                        ("addedTags", add),
                        ("removedTags", remove),
                    ] {
                        if !list.is_empty() {
                            v[k] = json!(list);
                        }
                    }
                    if let Some(h) = hours {
                        v["durationInHours"] = h.into();
                    }
                    v
                },
            )
            .collect();
    }
    tracing::debug!(event = "direct_subject_read", labeler_id = a.seen.id);
    Ok(out)
}

/// `POST /direct/xrpc/tools.cairn.moderation.getDirectSubject`.
pub async fn get_direct_subject<M, I, R, A, D>(
    State(route): State<DirectModerationRoute<M, I, R, A, D>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let r = subject_read(&route, &headers, &body).await;
    answer(&route.emit.app.config, &headers, r)
}

// --- getDirectLabeler -------------------------------------------------------

/// The public labelers a flag may go to, as the flag form lists them: each
/// with its public DID, name, accepted reason types, and whether `did` may
/// also escalate there.
async fn flag_targets(conn: &mut PgConnection, did: &str) -> Result<Vec<Value>, sqlx::Error> {
    let rows: Vec<(i64, String, String)> = sqlx::query_as(&format!(
        "SELECT l.id, pi.did, l.display_name FROM labeler l
         JOIN labeler_identity pi ON pi.labeler_id = l.id AND pi.side = 'public'
         WHERE {} ORDER BY l.id",
        crate::ui::flag::TARGET_SQL
    ))
    .fetch_all(&mut *conn)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for (id, target_did, name) in rows {
        let reasons = reason_types(&mut *conn, id).await?;
        let can_escalate = roles::grants_on(&mut *conn, did, id)
            .await?
            .is_some_and(|g| g.has(Permission::CasesTriage));
        out.push(json!({
            "did": target_did,
            "name": name,
            "reasonTypes": reasons,
            "canEscalate": can_escalate,
        }));
    }
    Ok(out)
}

/// Labeler `labeler_id`'s reason types a report or flag may name.
async fn reason_types(
    conn: &mut PgConnection,
    labeler_id: i64,
) -> Result<Vec<String>, sqlx::Error> {
    let list = crate::model::labeler::store::reasons(conn, labeler_id).await?;
    Ok(list
        .reasons
        .iter()
        .filter(|r| list.accepts(&r.token))
        .map(|r| r.token.clone())
        .collect())
}

/// Labeler `labeler_id`'s policy names and severity levels, as the
/// takedown's pickers and the strike count read them.
async fn pickers(
    conn: &mut PgConnection,
    labeler_id: i64,
    service_did: &str,
) -> Result<(Vec<String>, Vec<String>), sqlx::Error> {
    let policies = crate::model::settings::policy_list(&mut *conn, labeler_id, service_did)
        .await?
        .values()
        .filter_map(|v| v.get("name").and_then(Value::as_str))
        .map(str::to_owned)
        .collect();
    let severities = crate::model::settings::severity_levels(conn, labeler_id, service_did)
        .await?
        .keys()
        .cloned()
        .collect();
    Ok((policies, severities))
}

/// Labeler `labeler_id`'s audiences, their members for `members`.
async fn audiences(
    conn: &mut PgConnection,
    labeler_id: i64,
    members: bool,
) -> Result<Vec<Value>, sqlx::Error> {
    Ok(umbrae_gate::audience_rows(conn, labeler_id)
        .await?
        .into_iter()
        .map(|au| {
            let mut v = json!({"id": au.id, "name": au.name});
            if members {
                v["members"] = json!(au.members);
            }
            v
        })
        .collect())
}

async fn labeler_read<M, I, R, A, D>(
    route: &DirectModerationRoute<M, I, R, A, D>,
    headers: &HeaderMap,
    body: &Bytes,
) -> Result<Value, XrpcError> {
    let st = &route.emit.app;
    let a = admit(st, headers, GET_DIRECT_LABELER, body).await?;
    roles::require(Some(a.seen.grants), Permission::CasesView)?;
    let mut conn = st.pool.acquire().await.map_err(db)?;
    let defs = crate::model::labeler::store::definitions(&mut conn, a.seen.id)
        .await
        .map_err(db)?;
    let values: Vec<Value> = defs
        .values
        .iter()
        .map(|d| {
            json!({
                "identifier": d.identifier,
                "severity": d.severity,
                "blurs": d.blurs,
                "defaultSetting": d.default_setting,
                "adultOnly": d.adult_only,
                "locales": d.locales,
            })
        })
        .collect();
    // An audience's members are the audience settings page's, which needs
    // `labeler.setup`.
    let members = a.seen.grants.has(Permission::LabelerSetup);
    let mut out = json!({
        "labeler": a.seen.named,
        "name": a.seen.name,
        "kind": kind_str(a.seen.kind),
        "umbrae": a.seen.umbrae,
        "layers": a.seen.layers(),
        "labelValues": values,
        "audiences": [],
        "actions": labeler_actions(&a.seen),
    });
    // The takedown's pickers, as the panel reads them.
    let (policies, severities) = pickers(&mut conn, a.seen.id, st.config.service.did.as_str())
        .await
        .map_err(db)?;
    out["policies"] = json!(policies);
    out["severityLevels"] = json!(severities);
    if a.seen.umbrae {
        out["audiences"] = audiences(&mut conn, a.seen.id, members)
            .await
            .map_err(db)?
            .into();
    } else if let Some(layer) = a.seen.layer {
        // The Umbrae layer's audiences, for a label on an Umbrae post.
        out["umbraeAudiences"] = audiences(&mut conn, layer, members)
            .await
            .map_err(db)?
            .into();
    }
    // The system values, where the member may apply them.
    if a.seen.kind == Kind::Moderation
        && let Ok(me) = Subject::account(&a.did)
        && roles::authorize_label_event(Some(a.seen.grants), &me, ["!hide"], []).is_ok()
    {
        out["systemLabelValues"] = SYSTEM_VALUES
            .iter()
            .map(|(val, name)| json!({"identifier": val, "name": name}))
            .collect();
    }
    if a.seen.kind == Kind::Moderation {
        // Its reasons record as it holds them (an Umbrae labeler's).
        if a.seen.umbrae
            && let Some(mut r) = umbrae_gate::reasons_record(&mut conn, a.seen.id)
                .await
                .map_err(db)?
        {
            if let Some(m) = r.as_object_mut() {
                m.remove("$type");
            }
            out["reasons"] = r;
        }
        out["reasonTypes"] = json!(reason_types(&mut conn, a.seen.id).await.map_err(db)?);
        if a.seen.umbrae && a.seen.grants.has(Permission::CasesTriage) {
            out["flagTargets"] = flag_targets(&mut conn, &a.did).await.map_err(db)?.into();
        }
    }
    tracing::debug!(event = "direct_labeler_read", labeler_id = a.seen.id);
    Ok(out)
}

/// `POST /direct/xrpc/tools.cairn.moderation.getDirectLabeler`.
pub async fn get_direct_labeler<M, I, R, A, D>(
    State(route): State<DirectModerationRoute<M, I, R, A, D>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let r = labeler_read(&route, &headers, &body).await;
    answer(&route.emit.app.config, &headers, r)
}

#[cfg(test)]
#[path = "direct_moderation_tests.rs"]
mod tests;
