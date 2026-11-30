//! Horizon's moderation methods on the direct surface, `/direct/xrpc/`: a
//! team member moderating an Umbrae labeler from Horizon's Moderate dialog.
//! Merged beside [`super::direct_report`], on the primary's public origin
//! only. An Umbrae labeler has no host or DID, so its id travels only in
//! these `POST` bodies, never in a URL or an `atproto-proxy` header.
//!
//! - **`POST tools.cairn.moderation.getDirectPermissions`** `{}`: every
//!   active Umbrae labeler the caller sees, with its kind and the caller's
//!   effective permissions there, as `tools.cairn.team.getMyPermissions`
//!   gives them: `{labelers: [{labeler, name, kind, did, member,
//!   permissions}]}`. Anyone else gets `{labelers: []}`.
//! - **`POST tools.cairn.moderation.emitDirectEvent`** `{labeler, subject,
//!   event, audience?}`: one event on the labeler, checked and written as
//!   the UI's action panel writes it for that member there. On a moderation
//!   labeler a `modEventLabel` (with `audience` an audience's id, and
//!   `durationInHours`), `modEventComment`, `modEventEscalate` or
//!   `modEventAcknowledge` goes through
//!   [`super::emit_event::admit_parsed`] and [`crate::intake::Intake::emit`],
//!   and a `tools.cairn.moderation.defs#flagEvent` through
//!   [`crate::intake::Intake::file_flag`]. On a labels-only labeler a
//!   `modEventLabel` creating or negating one value goes through
//!   [`crate::model::labels::holding`], with `labels.apply`. Any other
//!   event is refused, by the Umbrae labeler's own refusal when it has one
//!   (`400 UmbraeLabelerCannotTakeDown`, `UmbraeLabelerNoEmail`, …), else
//!   `400 UnsupportedEvent`. An event's `policies` and `severityLevel` go
//!   only with a takedown or its reversal, as the panel's pickers put them,
//!   so on every event taken here they are `400 InvalidRequest`.
//! - **`POST tools.cairn.moderation.getDirectSubject`** `{labeler,
//!   subject}`: the labeler's labels in force on the subject, each with its
//!   audience; on a moderation labeler also the subject's status there and
//!   its open reports, with their count.
//! - **`POST tools.cairn.moderation.getDirectLabeler`** `{labeler}`: the
//!   labeler's label values (its active definitions), its audiences (their
//!   members only for a caller holding `labeler.setup`), its reasons record,
//!   the policy names and severity levels the panel's pickers offer, and, for
//!   a caller
//!   holding `cases.triage` on a moderation labeler, the public labelers a
//!   flag may go to.
//!
//! `subject` is a `com.atproto.admin.defs#repoRef`, a
//! `com.atproto.repo.strongRef` or a
//! `tools.cairn.moderation.defs#hiddenPostRef`; a `hiddenPostRef` while
//! Umbrae-post reads are off is `400 HiddenPostsUnavailable`.
//!
//! **Auth.** As [`super::direct_report`]: the member's own service JWT,
//! `aud` exactly `[service] did` (bare), `lxm` the method; every refusal is
//! `401 AuthenticationRequired`. A missing permission is `401
//! AuthenticationRequired` naming it, as on `emitEvent`.
//!
//! **One answer for an unavailable labeler.** Before anything else in the
//! body is read: the caller's community membership is asked of prism (E1),
//! then the labeler is looked up. A non-member, a member who does not see
//! the labeler (no role on it and no instance role), an unknown id, a
//! public labeler's DID, a draft or disabled labeler, a body with no
//! `labeler`, and every id while Umbrae labelers are off (no feature, or
//! `[umbrae] enabled = false`) all get the same `400 InvalidRequest`
//! "labeler not available", and nothing is written. When E1 cannot answer
//! it is `503 MembershipUnavailable`, and `getDirectPermissions` answers
//! `{labelers: []}`.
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
use super::direct_report::{
    DirectSubject, Membership, finish, member, membership, membership_unavailable, parse_subject,
    preflight_answer,
};
use super::emit_event::{EmitRoute, admit_parsed, run_emit_to};
use super::input::{DEFAULT_JSON_LIMIT, route_body_limit};
use crate::auth::roles::{self, Grants, Permission};
use crate::clients::pds::RecordSource;
use crate::config::Config;
use crate::error::{Error, XrpcError};
use crate::intake::AuthorResolver;
use crate::intake::flag::Flag;
use crate::model::events::{Event, EventType};
use crate::model::labeler::registry::{Kind, Labeler};
use crate::model::labeler::umbrae_gate;
use crate::model::labels::holding::{self, HoldError, HoldSubject};
use crate::model::scope::MembershipSource;
use crate::model::snapshot::chain::{AppviewSource, IndexSource};
use crate::model::snapshot::e5::RequestBudget;
use crate::model::subject::{StatusKey, SubjectKind, keys, sql};
use crate::outbox::rows::TargetResolver;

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

/// An Umbrae labeler the caller sees, with what the caller holds there.
#[derive(Debug, Clone)]
struct Seen {
    id: i64,
    umbrae_id: String,
    name: String,
    kind: Kind,
    grants: Grants,
}

/// The active Umbrae labelers, while Umbrae labelers are on (a build
/// without the feature loads none).
fn active_umbrae(st: &AppState) -> Vec<Arc<Labeler>> {
    if !umbrae_on(st) {
        return Vec::new();
    }
    st.registry
        .labelers()
        .into_iter()
        .filter(|l| umbrae_gate::is_umbrae(l) && l.state == "active")
        .collect()
}

/// Labeler `l` as the member `did` sees it: `None` unless the visibility
/// rule lets `did` see it and `did` has effective grants there, the grants
/// the UI's session on it carries.
async fn seen_by(
    conn: &mut PgConnection,
    did: &str,
    l: &Labeler,
) -> Result<Option<Seen>, sqlx::Error> {
    let Some(umbrae_id) = l.umbrae_id.clone() else {
        return Ok(None);
    };
    if !umbrae_gate::sees(&mut *conn, did, l.id).await? {
        return Ok(None);
    }
    Ok(roles::grants_on(conn, did, l.id).await?.map(|grants| Seen {
        id: l.id,
        umbrae_id,
        name: l.display_name.clone(),
        kind: l.kind,
        grants,
    }))
}

/// A call that names a labeler, admitted: the member, the labeler, the body.
struct Admitted {
    did: String,
    seen: Seen,
    body: Value,
}

/// The token, then membership, then the labeler the body names, before
/// anything else in the body is read; every labeler that is not there for
/// the caller gets the one "labeler not available".
async fn admit<M: MembershipSource>(
    st: &AppState,
    source: &M,
    headers: &HeaderMap,
    nsid: &str,
    body: &Bytes,
) -> Result<Admitted, XrpcError> {
    let did = member(st, headers, nsid).await?;
    match membership(source, &did).await {
        Membership::Member => {}
        Membership::NotMember => return Err(not_available()),
        Membership::Unknown => return Err(membership_unavailable()),
    }
    let body: Value = body_json(body).map_err(|_| not_available())?;
    let named = body
        .get("labeler")
        .and_then(Value::as_str)
        .ok_or_else(not_available)?;
    let Some(l) = active_umbrae(st)
        .into_iter()
        .find(|l| l.umbrae_id.as_deref() == Some(named))
    else {
        return Err(not_available());
    };
    let mut conn = st.pool.acquire().await.map_err(db)?;
    let seen = seen_by(&mut conn, &did, &l)
        .await
        .map_err(db)?
        .ok_or_else(not_available)?;
    Ok(Admitted { did, seen, body })
}

// --- getDirectPermissions ---------------------------------------------------

async fn permissions<M, I, R, A, D>(
    route: &DirectModerationRoute<M, I, R, A, D>,
    headers: &HeaderMap,
) -> Result<Value, XrpcError>
where
    M: MembershipSource,
{
    let st = &route.emit.app;
    let did = member(st, headers, GET_DIRECT_PERMISSIONS).await?;
    // Membership first: a non-member, or one whose membership cannot be
    // checked, sees no labeler here.
    if membership(&*route.emit.intake.membership, &did).await != Membership::Member {
        return Ok(json!({"labelers": []}));
    }
    let mut seen = Vec::new();
    let all = active_umbrae(st);
    if !all.is_empty() {
        let mut conn = st.pool.acquire().await.map_err(db)?;
        for l in &all {
            if let Some(s) = seen_by(&mut conn, &did, l).await.map_err(db)? {
                seen.push(s);
            }
        }
    }
    seen.sort_by(|a, b| (&a.name, &a.umbrae_id).cmp(&(&b.name, &b.umbrae_id)));
    let labelers: Vec<Value> = seen
        .iter()
        .map(|s| {
            let mut ids = s.grants.perms.ids();
            ids.sort_unstable();
            json!({
                "labeler": s.umbrae_id,
                "name": s.name,
                "kind": kind_str(s.kind),
                "did": did,
                "member": true,
                "permissions": ids,
            })
        })
        .collect();
    tracing::debug!(
        event = "direct_permissions_listed",
        labelers = labelers.len()
    );
    Ok(json!({ "labelers": labelers }))
}

/// `POST /direct/xrpc/tools.cairn.moderation.getDirectPermissions`.
pub async fn get_direct_permissions<M, I, R, A, D>(
    State(route): State<DirectModerationRoute<M, I, R, A, D>>,
    headers: HeaderMap,
) -> Response
where
    M: MembershipSource,
{
    let r = permissions(&route, &headers).await;
    answer(&route.emit.app.config, &headers, r)
}

// --- emitDirectEvent --------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EmitInput {
    subject: Value,
    event: EventInput,
    audience: Option<String>,
}

/// The fields of the events taken here; anything else is ignored.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EventInput {
    #[serde(rename = "$type")]
    kind: String,
    comment: Option<String>,
    sticky: Option<bool>,
    duration_in_hours: Option<i64>,
    create_label_vals: Option<Vec<String>>,
    negate_label_vals: Option<Vec<String>>,
    acknowledge_account_subjects: Option<bool>,
    // A takedown's or reversal's, as the panel's policy and severity
    // pickers set them.
    policies: Option<Vec<String>>,
    severity_level: Option<String>,
    // The flag's.
    target: Option<String>,
    reason_type: Option<String>,
    escalate_target: Option<bool>,
}

/// Whether the event names a policy or a severity level.
fn strike_fields(e: &EventInput) -> bool {
    e.policies.as_ref().is_some_and(|p| !p.is_empty())
        || e.severity_level
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
}

/// `400 InvalidRequest`: a policy or severity level on an event that takes
/// none.
fn strikes_refused() -> XrpcError {
    invalid(
        "policies and severityLevel go only with a takedown or its reversal, which an Umbrae \
         labeler does not take",
    )
}

/// A text field as the UI's forms take it: trimmed, `None` when empty.
fn text(v: Option<&str>) -> Option<String> {
    v.map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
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
    let a = admit(
        st,
        &*route.emit.intake.membership,
        headers,
        EMIT_DIRECT_EVENT,
        body,
    )
    .await?;
    let input: EmitInput = serde_json::from_value(a.body.clone())
        .map_err(|_| invalid("the body needs labeler, subject and event"))?;
    let subject = parse_subject(&input.subject, st.config.prism.hidden_posts)?;
    if input.event.kind == FLAG_EVENT {
        if input.audience.is_some() {
            return Err(invalid("an audience applies only to a label event"));
        }
        if strike_fields(&input.event) {
            return Err(strikes_refused());
        }
        return flag(route, &a, &subject, &input.event, deadline).await;
    }
    let e = &input.event;
    let kind = EventType::from_lexicon_type(&e.kind)?;
    let (s, cid) = subject.subject();
    let mut ev = Event::new(kind, s.clone(), &a.did);
    ev.labeler_id = a.seen.id;
    ev.comment = text(e.comment.as_deref());
    // As the action panel: a record event names the version it was shown.
    if matches!(s.kind(), SubjectKind::Record(_)) {
        ev.subject_cid = cid.map(str::to_owned);
    }
    let supported = matches!(
        kind,
        EventType::Label | EventType::Comment | EventType::Escalate | EventType::Acknowledge
    );
    if !supported || (a.seen.kind == Kind::LabelsOnly && kind != EventType::Label) {
        // The Umbrae labeler's own refusal when it has one.
        umbrae_gate::admit_event(&ev)?;
        return Err(if supported {
            labels_only_event()
        } else {
            unsupported_event()
        });
    }
    if input.audience.is_some() && kind != EventType::Label {
        return Err(invalid("an audience applies only to a label event"));
    }
    // A policy and a severity level go where the panel's pickers put them:
    // on a takedown or its reversal, which an Umbrae labeler refused above.
    if strike_fields(e) {
        if !kind.carries_strikes() {
            return Err(strikes_refused());
        }
        ev.policies = e.policies.clone().unwrap_or_default();
        ev.severity_level = text(e.severity_level.as_deref());
    }
    if kind == EventType::Label {
        ev.create_label_vals = e.create_label_vals.clone().unwrap_or_default();
        ev.negate_label_vals = e.negate_label_vals.clone().unwrap_or_default();
        ev.duration_in_hours = e
            .duration_in_hours
            .map(|h| {
                i32::try_from(h)
                    .ok()
                    .filter(|h| *h >= 0)
                    .ok_or_else(|| invalid("durationInHours must be between 0 and 2^31"))
            })
            .transpose()?;
    } else if kind == EventType::Comment {
        ev.sticky = e.sticky.unwrap_or(false);
    } else if kind == EventType::Acknowledge {
        ev.acknowledge_account_subjects = matches!(s.kind(), SubjectKind::Account)
            && e.acknowledge_account_subjects.unwrap_or(false);
    }
    if a.seen.kind == Kind::LabelsOnly {
        return labels_only(route, &a, &ev, input.audience.as_deref()).await;
    }
    // The action panel's checks and write, with the member's grants on this
    // labeler: the permission for the event type, the labeler's own values
    // and reasons, then the event path.
    let grants = a.seen.grants;
    admit_parsed(&route.emit, Some(grants), &mut ev, &[])?;
    let emitted = run_emit_to(route.emit.clone(), ev, grants, deadline, input.audience).await?;
    tracing::debug!(
        event = "direct_event_emitted",
        labeler_id = a.seen.id,
        event_id = emitted.event_id
    );
    Ok(json!({"eventId": emitted.event_id, "createdAt": time(emitted.created_at)}))
}

/// A labels-only Umbrae labeler's label: one value created or negated, as
/// the labels page applies or removes it, with `labels.apply`.
async fn labels_only<M, I, R, A, D>(
    route: &DirectModerationRoute<M, I, R, A, D>,
    a: &Admitted,
    ev: &Event,
    audience: Option<&str>,
) -> Result<Value, XrpcError> {
    umbrae_gate::admit_event(ev)?;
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
    e: &EventInput,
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

/// `(id, status, reportType, comment, reporter, createdAt)`.
type ReportRow = (i64, String, String, Option<String>, String, DateTime<Utc>);

/// Labeler `labeler_id`'s reports on the subject of status key `key` that
/// are not closed, newest first.
async fn open_reports(
    conn: &mut PgConnection,
    labeler_id: i64,
    key: &StatusKey,
) -> Result<Vec<ReportRow>, sqlx::Error> {
    let [did, path, convo] = key.columns();
    sqlx::query_as(&format!(
        "SELECT r.id, r.status, r.report_type, e.comment, r.reporter_did, r.created_at
         FROM (SELECT $2::text, $3::text, $4::text) AS k({})
         JOIN report r ON {} AND r.labeler_id = $1
         JOIN moderation_event e ON e.id = r.event_id
         WHERE r.status <> 'closed'
         ORDER BY r.id DESC",
        keys::STATUS_KEY_COLUMNS,
        sql::status_report_join("k", "r")
    ))
    .bind(labeler_id)
    .bind(did)
    .bind(path)
    .bind(convo)
    .fetch_all(conn)
    .await
}

async fn subject_read<M, I, R, A, D>(
    route: &DirectModerationRoute<M, I, R, A, D>,
    headers: &HeaderMap,
    body: &Bytes,
) -> Result<Value, XrpcError>
where
    M: MembershipSource,
{
    let st = &route.emit.app;
    let a = admit(
        st,
        &*route.emit.intake.membership,
        headers,
        GET_DIRECT_SUBJECT,
        body,
    )
    .await?;
    // Every member there holds it, as on every UI page.
    roles::require(Some(a.seen.grants), Permission::CasesView)?;
    let input: SubjectInput = serde_json::from_value(a.body.clone())
        .map_err(|_| invalid("the body needs labeler and subject"))?;
    let subject = parse_subject(&input.subject, st.config.prism.hidden_posts)?;
    let (s, _) = subject.subject();
    let mut conn = st.pool.acquire().await.map_err(db)?;
    let labels = match s.label_target() {
        Some(t) => umbrae_gate::current_labels(&mut conn, a.seen.id, &a.seen.umbrae_id, &t)
            .await
            .map_err(db)?,
        None => Vec::new(),
    };
    let labels: Vec<Value> = labels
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
        .collect();
    let mut out = json!({
        "labeler": a.seen.umbrae_id,
        "subject": subject.to_json(),
        "labels": labels,
        "reports": [],
        "openReportCount": 0,
    });
    // A labels-only labeler has no case space.
    if a.seen.kind == Kind::Moderation {
        let key = s.status_key();
        if let Some(row) = status_row(&st.pool, a.seen.id, &key).await.map_err(db)? {
            let mut v = status_view(&row);
            v["subject"] = subject.to_json();
            out["status"] = v;
        }
        let mut reports = open_reports(&mut conn, a.seen.id, &key).await.map_err(db)?;
        out["openReportCount"] = reports.len().into();
        reports.truncate(MAX_REPORTS);
        out["reports"] = reports
            .into_iter()
            .map(|(id, status, reason_type, comment, by, at)| {
                let mut v = json!({
                    "id": id,
                    "status": status,
                    "reasonType": reason_type,
                    "reportedBy": by,
                    "createdAt": time(at),
                });
                if let Some(c) = comment {
                    v["comment"] = Value::String(c);
                }
                v
            })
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
) -> Response
where
    M: MembershipSource,
{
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
        let list = crate::model::labeler::store::reasons(&mut *conn, id).await?;
        let reasons: Vec<&str> = list
            .reasons
            .iter()
            .filter(|r| list.accepts(&r.token))
            .map(|r| r.token.as_str())
            .collect();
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

/// Labeler `labeler_id`'s policy names and severity levels, read from its
/// instance settings as the action panel reads them for its pickers.
async fn pickers(
    conn: &mut PgConnection,
    labeler_id: i64,
) -> Result<(Vec<String>, Vec<String>), sqlx::Error> {
    async fn read(
        conn: &mut PgConnection,
        labeler_id: i64,
        key: &str,
    ) -> Result<serde_json::Map<String, Value>, sqlx::Error> {
        let v: Option<Value> = sqlx::query_scalar(
            "SELECT value FROM setting
             WHERE scope = 'instance' AND key = $1 AND labeler_id = $2",
        )
        .bind(key)
        .bind(labeler_id)
        .fetch_optional(conn)
        .await?;
        Ok(v.and_then(|v| v.as_object().cloned()).unwrap_or_default())
    }
    let policies = read(&mut *conn, labeler_id, crate::model::settings::POLICY_LIST)
        .await?
        .values()
        .filter_map(|v| v.get("name").and_then(Value::as_str))
        .map(str::to_owned)
        .collect();
    let severities = read(conn, labeler_id, crate::model::settings::SEVERITY_LEVELS)
        .await?
        .keys()
        .cloned()
        .collect();
    Ok((policies, severities))
}

async fn labeler_read<M, I, R, A, D>(
    route: &DirectModerationRoute<M, I, R, A, D>,
    headers: &HeaderMap,
    body: &Bytes,
) -> Result<Value, XrpcError>
where
    M: MembershipSource,
{
    let st = &route.emit.app;
    let a = admit(
        st,
        &*route.emit.intake.membership,
        headers,
        GET_DIRECT_LABELER,
        body,
    )
    .await?;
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
    let audiences: Vec<Value> = umbrae_gate::audience_rows(&mut conn, a.seen.id)
        .await
        .map_err(db)?
        .into_iter()
        .map(|au| {
            let mut v = json!({"id": au.id, "name": au.name});
            if members {
                v["members"] = json!(au.members);
            }
            v
        })
        .collect();
    let mut out = json!({
        "labeler": a.seen.umbrae_id,
        "name": a.seen.name,
        "kind": kind_str(a.seen.kind),
        "labelValues": values,
        "audiences": audiences,
    });
    // Its reasons as its reasons record holds them (a moderation labeler's).
    if let Some(mut r) = umbrae_gate::reasons_record(&mut conn, a.seen.id)
        .await
        .map_err(db)?
    {
        if let Some(m) = r.as_object_mut() {
            m.remove("$type");
        }
        out["reasons"] = r;
    }
    // The policy and severity pickers, as the action panel reads them.
    let (policies, severities) = pickers(&mut conn, a.seen.id).await.map_err(db)?;
    out["policies"] = json!(policies);
    out["severityLevels"] = json!(severities);
    if a.seen.kind == Kind::Moderation && a.seen.grants.has(Permission::CasesTriage) {
        out["flagTargets"] = flag_targets(&mut conn, &a.did).await.map_err(db)?.into();
    }
    tracing::debug!(event = "direct_labeler_read", labeler_id = a.seen.id);
    Ok(out)
}

/// `POST /direct/xrpc/tools.cairn.moderation.getDirectLabeler`.
pub async fn get_direct_labeler<M, I, R, A, D>(
    State(route): State<DirectModerationRoute<M, I, R, A, D>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response
where
    M: MembershipSource,
{
    let r = labeler_read(&route, &headers, &body).await;
    answer(&route.emit.app.config, &headers, r)
}

#[cfg(test)]
#[path = "direct_moderation_tests.rs"]
mod tests;
