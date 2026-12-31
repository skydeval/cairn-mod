//! `tools.ozone.moderation.emitEvent`.
//!
//! In this order, each refusal writing no row:
//!
//! 1. the service JWT for this method and a team member;
//! 2. the body's shape: `event` (a `$type` of Ozone's `emitEvent` union, else
//!    `400 UnsupportedEvent`), `subject` (a `repoRef`, a `strongRef` of a
//!    moderable collection, a `messageRef` or a `convoRef`; a chat subject
//!    answers `503 ContractPending` until the contract step has run),
//!    `subjectBlobCids`, `externalId`, `modTool`; a
//!    `durationInHours` that is negative or too large is `400
//!    InvalidRequest`. `createdBy` is the verified caller, never the body's;
//!    a takedown's `targetServices` narrows where it is pushed and is
//!    echoed as sent; a hosting event's fields are read;
//! 3. **the role**: triage+ for report, acknowledge, escalate,
//!    comment, tag and resolveAppeal; moderator+ for label, takedown,
//!    reverseTakedown, mute and unmute; admin for a feed generator's
//!    takedown and reversal, and for a `!` system label on one; `divert`
//!    and the follow-up takedown's own gate for a divert;
//!    `age_assurance.override` and `age_assurance.purge` for the
//!    moderator's age-assurance events and `cases.triage` for the user
//!    flow's own; `credentials.revoke` for a credential revocation;
//!    `cases.triage` for the hosting events. A role failure is `401
//!    AuthenticationRequired`, so it runs before the value checks: a triage
//!    session's label naming `!takedown` is `401`;
//! 4. the values: a label event naming `!takedown` or `!suspend` is `400
//!    UseTakedownEvent`, a created value must be configured or a system
//!    value, label values carry no space, comma, semicolon or quote; a
//!    report's `reportType` must be listed or an appeal (`400
//!    InvalidReasonType`); a non-empty `subjectBlobCids` only on a record's
//!    label, takedown, mute or unmute; no U+0000 in any string; a
//!    well-formed `modTool`; a hosting event's subject and fields
//!    ([`crate::model::hosting::check`]); a `reportAction` that is
//!    well-formed and fits the event ([`crate::model::reports::action`]);
//! 5. [`Intake::emit`] (a divert: [`Intake::emit_divert`]; a credential
//!    revocation: [`Intake::emit_revocation`]): the label hold,
//!    scope, the pre-check, the reads and the event transaction. It runs in
//!    a task on the stop's tracker that the handler awaits, so neither a
//!    client that disconnects nor a server stop cuts it short
//!    ([`crate::outside`]).
//!
//! After a commit whose outbox rows changed, the pusher is kicked. The
//! answer is the stored event's `modEventView` (`subjectBlobCids` always
//! present, `[]` when it has none), an email's body only for a caller
//! holding `privacy.view` ([`crate::auth::privacy`]).

#![deny(clippy::wildcard_enum_match_arm)]

#[cfg(test)]
mod report_action_tests;
#[cfg(test)]
mod tests;

use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde::Deserialize;
use serde_json::Value;

use super::AppState;
use super::create_report::parse_subject;
use super::input::{DEFAULT_JSON_LIMIT, read_json};
use super::moderation::{event_rows_by_ids, event_views};
use crate::auth::privacy::Privacy;
#[cfg(test)]
use crate::auth::roles::Role;
use crate::auth::roles::{self, Grants};
use crate::clients::pds::RecordSource;
use crate::communication::send::Mailer;
use crate::error::XrpcError;
use crate::intake::capture::MAX_IN_FLIGHT;
use crate::intake::emit::EmitOptions;
use crate::intake::{AuthorResolver, Intake};
use crate::model::events::{Event, EventType, mod_tool};
use crate::model::label_values::LabelValues;
use crate::model::labeler::Live;
use crate::model::opened::Reader;
use crate::model::reasons::ReasonList;
use crate::model::reports::{check_no_nul, check_no_nul_all};
use crate::model::scope::MembershipSource;
use crate::model::snapshot::chain::{AppviewSource, IndexSource};
use crate::model::snapshot::e5::RequestBudget;
use crate::model::subject::{Subject, SubjectKind};
use crate::outbox::pusher::PusherHandle;
use crate::outbox::rows::{TargetResolver, caller_blob_cids};

/// The method's NSID.
pub const EMIT_EVENT: &str = "tools.ozone.moderation.emitEvent";

/// The body bound: the default, plus room for an email's 256 KiB `content`
/// escaped in JSON (the decoded value is bounded on its own).
pub(super) const EMIT_JSON_LIMIT: usize =
    DEFAULT_JSON_LIMIT + 2 * crate::model::events::MAX_EMAIL_CONTENT_BYTES;

/// The route's state.
#[derive(Debug)]
pub struct EmitRoute<M, I, R, A, D> {
    /// The XRPC state (the verifier, the pool, both labelers).
    pub app: AppState,
    /// The intake (scope, reads, captures).
    pub intake: Arc<Intake<M, I, R, A, D>>,
    /// E5 on the background reserve, for an account capture past its first
    /// [`MAX_IN_FLIGHT`] calls.
    pub background: Arc<I>,
    /// The accepted report reasons: the primary's, live.
    pub reasons: Live<ReasonList>,
    /// The label values a label event may create: the primary's
    /// active definitions, live.
    pub label_values: Live<LabelValues>,
    /// Kicked after a commit whose outbox rows changed.
    pub pusher: Option<PusherHandle>,
    /// The send path for `modEventEmail`, shared with the
    /// UI. `None` refuses an email with `content` (`500`, nothing written).
    pub mailer: Option<Arc<dyn Mailer>>,
}

impl<M, I, R, A, D> Clone for EmitRoute<M, I, R, A, D> {
    fn clone(&self) -> Self {
        Self {
            app: self.app.clone(),
            intake: self.intake.clone(),
            background: self.background.clone(),
            reasons: self.reasons.clone(),
            label_values: self.label_values.clone(),
            pusher: self.pusher.clone(),
            mailer: self.mailer.clone(),
        }
    }
}

/// The `emitEvent` route, to merge into the public origin's router.
pub fn routes<M, I, R, A, D>(route: EmitRoute<M, I, R, A, D>) -> Router
where
    M: MembershipSource + 'static,
    I: IndexSource + 'static,
    R: RecordSource + 'static,
    A: AppviewSource + 'static,
    D: AuthorResolver + TargetResolver + 'static,
{
    Router::new()
        .route(
            &format!("/xrpc/{EMIT_EVENT}"),
            post(emit_event::<M, I, R, A, D>),
        )
        .with_state(route)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Input {
    event: EventInput,
    subject: Value,
    #[serde(default)]
    subject_blob_cids: Vec<String>,
    #[serde(default)]
    mod_tool: Option<Value>,
    #[serde(default)]
    external_id: Option<String>,
    #[serde(default)]
    report_action: Option<Value>,
}

/// The fields of the core event types; anything else is ignored.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EventInput {
    #[serde(rename = "$type")]
    kind: String,
    #[serde(default)]
    comment: Option<String>,
    #[serde(default)]
    sticky: Option<bool>,
    #[serde(default)]
    report_type: Option<String>,
    #[serde(default)]
    duration_in_hours: Option<i64>,
    #[serde(default)]
    create_label_vals: Option<Vec<String>>,
    #[serde(default)]
    negate_label_vals: Option<Vec<String>>,
    #[serde(default)]
    add: Option<Vec<String>>,
    #[serde(default)]
    remove: Option<Vec<String>>,
    #[serde(default)]
    acknowledge_account_subjects: Option<bool>,
    #[serde(default)]
    policies: Option<Vec<String>>,
    #[serde(default)]
    severity_level: Option<String>,
    #[serde(default)]
    strike_count: Option<i64>,
    #[serde(default)]
    strike_expires_at: Option<String>,
    #[serde(default)]
    score: Option<i64>,
    #[serde(default)]
    execute_at: Option<String>,
    #[serde(default)]
    execute_after: Option<String>,
    #[serde(default)]
    execute_until: Option<String>,
    // `modEventEmail`.
    #[serde(default)]
    subject_line: Option<String>,
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    is_delivered: Option<bool>,
    // `modEventTakedown.targetServices`.
    #[serde(default)]
    target_services: Option<Vec<String>>,
    // The hosting events (`status` is shared with the age-assurance types).
    #[serde(default)]
    timestamp: Option<String>,
    #[serde(default)]
    active: Option<bool>,
    #[serde(default)]
    handle: Option<String>,
    #[serde(default)]
    pds_host: Option<String>,
    #[serde(default)]
    tombstone: Option<bool>,
    #[serde(default)]
    op: Option<String>,
    #[serde(default)]
    cid: Option<String>,
    // The age-assurance types (`countryCode` and `regionCode` are not
    // stored, as Ozone drops them), and an `accountEvent`'s `status`.
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    created_at: Option<String>,
    #[serde(default)]
    attempt_id: Option<String>,
    #[serde(default)]
    access: Option<String>,
    #[serde(default)]
    init_ip: Option<String>,
    #[serde(default)]
    init_ua: Option<String>,
    #[serde(default)]
    complete_ip: Option<String>,
    #[serde(default)]
    complete_ua: Option<String>,
}

/// An optional datetime field at whole milliseconds; one
/// that is not a datetime is `400 InvalidRequest`.
fn parse_time(
    v: Option<&str>,
    msg: &'static str,
) -> Result<Option<chrono::DateTime<chrono::Utc>>, XrpcError> {
    v.map(|t| {
        chrono::DateTime::parse_from_rfc3339(t)
            .map(|t| crate::model::events::truncate_ms(t.with_timezone(&chrono::Utc)))
            .map_err(|_| invalid(msg))
    })
    .transpose()
}

/// The strike fields of a takedown or reversal. A count
/// outside `i32` is refused here and one outside ±1,000,000 by
/// [`Event::validate`]; a `strikeExpiresAt` that is not a datetime is `400
/// InvalidRequest`.
fn parse_strikes(ev: &mut Event, e: &EventInput) -> Result<(), XrpcError> {
    ev.policies = e.policies.clone().unwrap_or_default();
    ev.severity_level.clone_from(&e.severity_level);
    ev.strike_count = e
        .strike_count
        .map(|n| {
            i32::try_from(n)
                .map_err(|_| invalid("strikeCount must be between -1000000 and 1000000"))
        })
        .transpose()?;
    ev.strike_expires_at = e
        .strike_expires_at
        .as_deref()
        .map(|t| {
            chrono::DateTime::parse_from_rfc3339(t)
                .map(|t| t.with_timezone(&chrono::Utc))
                .map_err(|_| invalid("strikeExpiresAt must be a datetime"))
        })
        .transpose()?;
    Ok(())
}

fn invalid(msg: &'static str) -> XrpcError {
    XrpcError::invalid_request(msg)
}

fn required<T>(v: Option<T>, msg: &'static str) -> Result<T, XrpcError> {
    v.ok_or_else(|| invalid(msg))
}

/// Step 2: the event as cairn writes it, with `created_by` the caller and
/// the caller's raw `subjectBlobCids` left for step 4.
// Event types outside the arms carry no extra fields.
#[allow(clippy::wildcard_enum_match_arm)]
fn parse(input: Input, created_by: &str) -> Result<(Event, Vec<String>, Option<Value>), XrpcError> {
    EventType::from_lexicon_type(&input.event.kind)?;
    let (subject, cid) = parse_subject(&input.subject)?;
    let ev = build(input.event, subject, cid, input.external_id, created_by)?;
    Ok((ev, input.subject_blob_cids, input.mod_tool))
}

/// Step 2 for a subject another surface has already parsed (the direct
/// moderation surface's): the `event` object, read as this method reads
/// it, on `subject` with the version `cid`.
///
/// # Errors
///
/// `400 UnsupportedEvent` for a type outside the union, `400
/// InvalidRequest` for a malformed event.
pub(crate) fn event_of(
    event: Value,
    subject: Subject,
    cid: Option<String>,
    created_by: &str,
) -> Result<Event, XrpcError> {
    let e: EventInput =
        serde_json::from_value(event).map_err(|_| invalid("event must be an event object"))?;
    build(e, subject, cid, None, created_by)
}

// Event types outside the arms carry no extra fields.
#[allow(clippy::wildcard_enum_match_arm)]
fn build(
    e: EventInput,
    subject: Subject,
    cid: Option<String>,
    external_id: Option<String>,
    created_by: &str,
) -> Result<Event, XrpcError> {
    let kind = EventType::from_lexicon_type(&e.kind)?;
    let mut ev = Event::new(kind, subject, created_by);
    ev.subject_cid = cid;
    ev.comment.clone_from(&e.comment);
    ev.external_id = external_id;
    if kind.carries_strikes() {
        parse_strikes(&mut ev, &e)?;
    }
    match kind {
        EventType::Report => {
            ev.report_type = Some(required(e.report_type, "a report needs reportType")?);
        }
        EventType::Comment => ev.sticky = e.sticky.unwrap_or(false),
        EventType::Takedown | EventType::Mute | EventType::Label => {
            ev.duration_in_hours = e
                .duration_in_hours
                .map(|h| {
                    i32::try_from(h)
                        .ok()
                        .filter(|h| *h >= 0)
                        .ok_or_else(|| invalid("durationInHours must be between 0 and 2^31"))
                })
                .transpose()?;
        }
        // A tag's and a reporter mute's duration may be negative
        // (it lapses at once); a tag's 0 is no duration.
        EventType::Tag | EventType::MuteReporter => {
            ev.duration_in_hours = e
                .duration_in_hours
                .map(|h| i32::try_from(h).map_err(|_| invalid("durationInHours is out of range")))
                .transpose()?
                .filter(|h| kind == EventType::MuteReporter || *h != 0);
        }
        EventType::PriorityScore => {
            ev.priority_score = Some(
                i32::try_from(required(e.score, "a priority score event needs score")?)
                    .map_err(|_| invalid("score must be between 0 and 100"))?,
            );
        }
        _ => {}
    }
    match kind {
        EventType::Takedown => {
            ev.acknowledge_account_subjects = e.acknowledge_account_subjects.unwrap_or(false);
            // The services the caller names, honoured and echoed.
            ev.caller_services = e.target_services.clone().unwrap_or_default();
        }
        // The hosting events' fields (checked with the values).
        EventType::Account | EventType::Identity | EventType::Record => {
            ev.hosting = Some(crate::model::events::HostingMeta {
                timestamp: e.timestamp.clone(),
                active: e.active,
                status: e.status.clone(),
                handle: e.handle.clone(),
                pds_host: e.pds_host.clone(),
                tombstone: e.tombstone,
                op: e.op.clone(),
                cid: e.cid.clone(),
            });
        }
        EventType::Acknowledge => {
            ev.acknowledge_account_subjects = e.acknowledge_account_subjects.unwrap_or(false);
        }
        EventType::Label => {
            ev.create_label_vals = required(e.create_label_vals, "a label needs createLabelVals")?;
            ev.negate_label_vals = required(e.negate_label_vals, "a label needs negateLabelVals")?;
        }
        EventType::Tag => {
            ev.add_tags = required(e.add, "a tag event needs add")?;
            ev.remove_tags = required(e.remove, "a tag event needs remove")?;
        }
        // Logged only; it schedules nothing.
        EventType::ScheduleTakedown => {
            ev.schedule = crate::model::events::ScheduleTimes {
                execute_at: parse_time(e.execute_at.as_deref(), "executeAt must be a datetime")?,
                execute_after: parse_time(
                    e.execute_after.as_deref(),
                    "executeAfter must be a datetime",
                )?,
                execute_until: parse_time(
                    e.execute_until.as_deref(),
                    "executeUntil must be a datetime",
                )?,
            };
        }
        // `subjectLine` required (checked with the
        // bounds by `Event::validate`); `isDelivered` is the caller's only
        // when nothing is sent.
        EventType::Email => {
            ev.email_subject_line = e.subject_line;
            ev.email_content = e.content;
            ev.email_is_delivered = e.is_delivered.unwrap_or(false);
        }
        // The lexicon's required fields; the rest when sent.
        EventType::AgeAssurance => {
            ev.age_attempt = Some(crate::model::age_assurance::Attempt {
                status: required(e.status, "an age-assurance event needs status")?,
                created_at: required(e.created_at, "an age-assurance event needs createdAt")?,
                attempt_id: required(e.attempt_id, "an age-assurance event needs attemptId")?,
                access: e.access,
                init_ip: e.init_ip,
                init_ua: e.init_ua,
                complete_ip: e.complete_ip,
                complete_ua: e.complete_ua,
            });
        }
        EventType::AgeAssuranceOverride => {
            ev.age_override = Some(crate::model::age_assurance::Override {
                status: required(e.status, "an override needs status")?,
                access: e.access,
            });
        }
        _ => {}
    }
    Ok(ev)
}

/// Step 3: one permission per event type ([`roles::CALL_SITES`]).
pub(crate) fn authorize(role: Option<Grants>, ev: &Event) -> Result<Grants, XrpcError> {
    use roles::Permission as P;
    match ev.kind {
        EventType::Takedown | EventType::ReverseTakedown => {
            roles::authorize_takedown(role, &ev.subject)
        }
        EventType::Label => roles::authorize_label_event(
            role,
            &ev.subject,
            ev.create_label_vals.iter().map(String::as_str),
            ev.negate_label_vals.iter().map(String::as_str),
        ),
        EventType::Mute | EventType::Unmute => roles::require(role, P::Mutes),
        // Reporter mute and unmute need moderator+ (stricter than Ozone,
        // as the account mute is); a priority score triage+.
        EventType::MuteReporter | EventType::UnmuteReporter => roles::require(role, P::Mutes),
        EventType::PriorityScore => roles::require(role, P::CasesTriage),
        // Triage+, strike fields included, as in Ozone.
        EventType::Email => roles::require(role, P::EmailSend),
        EventType::Report
        | EventType::Acknowledge
        | EventType::Escalate
        | EventType::Comment
        | EventType::Tag
        | EventType::ResolveAppeal
        // Logged only, triage+ as in Ozone.
        | EventType::ScheduleTakedown
        | EventType::CancelScheduledTakedown => roles::require(role, P::CasesTriage),
        // `divert`, and its follow-up takedown's own check.
        EventType::Divert => roles::authorize_divert(role, &ev.subject),
        EventType::AgeAssuranceOverride => roles::require(role, P::AgeAssuranceOverride),
        EventType::AgeAssurancePurge => roles::require(role, P::AgeAssurancePurge),
        EventType::RevokeAccountCredentials => roles::require(role, P::CredentialsRevoke),
        // The user flow's own event and the hosting events: bookkeeping.
        EventType::AgeAssurance
        | EventType::Account
        | EventType::Identity
        | EventType::Record => roles::require(role, P::CasesTriage),
    }
}

/// Step 3: [`authorize`], then any type `EventType::written_live` does not
/// list refused, whoever asks. It lists every type of the union, so this
/// refuses none; it is the one place a type the log holds but cairn does
/// not write would be refused, for every caller of the service layer.
pub(super) fn authorize_live(role: Option<Grants>, ev: &Event) -> Result<Grants, XrpcError> {
    let g = authorize(role, ev)?;
    if ev.kind.written_live() {
        Ok(g)
    } else {
        Err(XrpcError::bad_request(
            "UnsupportedEvent",
            "this event type is not supported",
        ))
    }
}

/// Step 4.
pub(super) fn check_values(
    ev: &mut Event,
    raw_cids: &[String],
    mod_tool: Option<&Value>,
    reasons: &ReasonList,
    labels: &LabelValues,
) -> Result<(), XrpcError> {
    if ev.kind == EventType::Label {
        labels.check_event(&ev.create_label_vals, &ev.negate_label_vals)?;
    }
    // A reporter mute's subject is a repo, judged by the input's kind (a
    // message with an empty id, stored as the account, is still a message).
    let account = matches!(ev.subject.kind(), SubjectKind::Account);
    if matches!(ev.kind, EventType::MuteReporter | EventType::UnmuteReporter) && !account {
        return Err(invalid("Subject must be a repo when muting reporter"));
    }
    // A divert sends a record's media: on any other subject it is refused
    // (Ozone would take the account down under the divert's name).
    if ev.kind == EventType::Divert && !matches!(ev.subject.kind(), SubjectKind::Record(_)) {
        return Err(invalid("Invalid subject type"));
    }
    // A message takes no label. Its takedown needs its id: without one it is
    // stored as the account, which would then count as taken down.
    if let SubjectKind::Message { message_id, .. } = ev.subject.kind() {
        match ev.kind {
            EventType::Takedown | EventType::ReverseTakedown => {
                if message_id.is_empty() {
                    return Err(invalid("A message takedown needs the message's id"));
                }
            }
            EventType::Label => {
                return Err(invalid(
                    "Message labels are not supported; apply labels to the account instead",
                ));
            }
            EventType::RevokeAccountCredentials => return Err(invalid("Invalid subject type")),
            EventType::Report
            | EventType::Acknowledge
            | EventType::Escalate
            | EventType::Comment
            | EventType::Tag
            | EventType::Mute
            | EventType::Unmute
            | EventType::MuteReporter
            | EventType::UnmuteReporter
            | EventType::PriorityScore
            | EventType::ResolveAppeal
            | EventType::ScheduleTakedown
            | EventType::CancelScheduledTakedown
            | EventType::Email
            | EventType::Divert
            | EventType::AgeAssurance
            | EventType::AgeAssuranceOverride
            | EventType::AgeAssurancePurge
            | EventType::Account
            | EventType::Identity
            | EventType::Record => {}
        }
    }
    ev.validate()?;
    crate::model::hosting::check(ev)?;
    check_no_nul_all("targetServices", &ev.caller_services)?;
    if let Some(r) = &ev.report_type {
        check_no_nul("reportType", r)?;
        reasons.check(r)?;
    }
    if let Some(c) = &ev.comment {
        check_no_nul("comment", c)?;
    }
    if let Some(x) = &ev.external_id {
        check_no_nul("externalId", x)?;
    }
    check_no_nul_all("createLabelVals", &ev.create_label_vals)?;
    check_no_nul_all("negateLabelVals", &ev.negate_label_vals)?;
    check_no_nul_all("add", &ev.add_tags)?;
    check_no_nul_all("remove", &ev.remove_tags)?;
    check_no_nul_all("policies", &ev.policies)?;
    let record = matches!(ev.subject.kind(), SubjectKind::Record(_));
    ev.blob_cids = caller_blob_cids(ev.kind, record, raw_cids)?;
    // What the data model refuses is kept as sent.
    if let Some(t) = mod_tool {
        let (bytes, json) = mod_tool::parse_wire(t)?.into_columns();
        ev.mod_tool = bytes;
        ev.mod_tool_json = json;
    }
    Ok(())
}

/// Steps 1 to 4, with no read beyond the member lookup: the event to emit.
///
/// # Errors
///
/// Every refusal of steps 1–4.
pub async fn admit_event<M, I, R, A, D>(
    st: &EmitRoute<M, I, R, A, D>,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(Event, Grants), XrpcError> {
    let caller = super::caller(&st.app, headers, EMIT_EVENT).await?;
    let input: Input = read_json(body, EMIT_JSON_LIMIT)?;
    let raw_action = input.report_action.clone();
    let (mut ev, raw_cids, mod_tool) = parse(input, &caller.did)?;
    let role = admit_read(
        st,
        caller.role,
        &mut ev,
        &raw_cids,
        mod_tool.as_ref(),
        raw_action.as_ref(),
    )?;
    Ok((ev, role))
}

/// The chat gate and steps 3 and 4 for an event read from a request, with
/// its raw `subjectBlobCids`, `modTool` and `reportAction`.
///
/// # Errors
///
/// Every refusal of steps 3 and 4.
pub(super) fn admit_read<M, I, R, A, D>(
    st: &EmitRoute<M, I, R, A, D>,
    role: Option<Grants>,
    ev: &mut Event,
    raw_cids: &[String],
    mod_tool: Option<&Value>,
    report_action: Option<&Value>,
) -> Result<Grants, XrpcError> {
    st.app.chat_gate.check(&ev.subject)?;
    let role = authorize_live(role, ev)?;
    check_values(
        ev,
        raw_cids,
        mod_tool,
        &st.reasons.get(),
        &st.label_values.get(),
    )?;
    // The `reportAction` checks, with the value checks.
    if let Some(v) = report_action.filter(|v| !v.is_null()) {
        let ra = crate::model::reports::action::parse(v, ev)?;
        ra.check(ev, &st.app.chat_gate)?;
        ev.report_action = Some(ra);
    }
    Ok(role)
}

/// Steps 3 and 4 for an event built by another caller of the same service
/// layer (the UI's action panels): the role check, then the value
/// checks, with the caller's raw `subjectBlobCids`, and the `reportAction`
/// shape check when the event carries one. `ev.created_by` is the
/// signed-in member.
///
/// # Errors
///
/// Every refusal of steps 3–4.
pub fn admit_parsed<M, I, R, A, D>(
    st: &EmitRoute<M, I, R, A, D>,
    role: Option<Grants>,
    ev: &mut Event,
    raw_cids: &[String],
) -> Result<(), XrpcError> {
    st.app.chat_gate.check(&ev.subject)?;
    authorize_live(role, ev)?;
    // A UI event acts for its selected labeler, so its
    // values are that labeler's active definitions and reasons.
    let (reasons, values) = match st.app.registry.entry(ev.labeler_id) {
        Some(e) if ev.labeler_id != crate::model::labeler::PRIMARY => {
            (e.reasons.get(), e.definitions.get())
        }
        _ => (st.reasons.get(), st.label_values.get()),
    };
    check_values(ev, raw_cids, None, &reasons, &values)?;
    // The `reportAction` checks (the report detail's action form), as
    // `admit_event` runs them.
    if let Some(ra) = &ev.report_action {
        ra.check(ev, &st.app.chat_gate)?;
    }
    Ok(())
}

/// Step 5 and the pusher kick, in a task the caller awaits (a client that
/// disconnects does not cut it short).
///
/// # Errors
///
/// Every refusal of [`Intake::emit`], or `500`.
pub async fn run_emit<M, I, R, A, D>(
    st: EmitRoute<M, I, R, A, D>,
    ev: Event,
    role: Grants,
    deadline: tokio::time::Instant,
) -> Result<crate::intake::emit::Emitted, XrpcError>
where
    M: MembershipSource + 'static,
    I: IndexSource + 'static,
    R: RecordSource + 'static,
    A: AppviewSource + 'static,
    D: AuthorResolver + TargetResolver + 'static,
{
    run_emit_with(st, ev, role, deadline, None, None).await
}

/// [`run_emit`] with the audience a label event's labels are restricted to
/// ([`EmitOptions::audience`]; the UI's action panel on an Umbrae labeler).
///
/// # Errors
///
/// As [`run_emit`].
pub async fn run_emit_to<M, I, R, A, D>(
    st: EmitRoute<M, I, R, A, D>,
    ev: Event,
    role: Grants,
    deadline: tokio::time::Instant,
    audience: Option<String>,
) -> Result<crate::intake::emit::Emitted, XrpcError>
where
    M: MembershipSource + 'static,
    I: IndexSource + 'static,
    R: RecordSource + 'static,
    A: AppviewSource + 'static,
    D: AuthorResolver + TargetResolver + 'static,
{
    run_emit_with(st, ev, role, deadline, audience, None).await
}

/// [`run_emit_to`] with the limit on how many emails use the database at once
/// ([`OutsideCalls::email_db`](crate::intake::emit::OutsideCalls::email_db)).
///
/// # Errors
///
/// As [`run_emit`].
pub async fn run_emit_with<M, I, R, A, D>(
    st: EmitRoute<M, I, R, A, D>,
    ev: Event,
    role: Grants,
    deadline: tokio::time::Instant,
    audience: Option<String>,
    email_db: Option<Arc<tokio::sync::Semaphore>>,
) -> Result<crate::intake::emit::Emitted, XrpcError>
where
    M: MembershipSource + 'static,
    I: IndexSource + 'static,
    R: RecordSource + 'static,
    A: AppviewSource + 'static,
    D: AuthorResolver + TargetResolver + 'static,
{
    // On the stop's tracker: a stop waits for it (an outside call and its
    // recording), and a client that leaves does not cut it short.
    let stop = st.app.stop.clone();
    let task = stop.spawn(async move {
        let opts = EmitOptions {
            outside: crate::intake::emit::OutsideCalls {
                stop: st.app.stop.clone(),
                email_db,
                ..Default::default()
            },
            umbrae_evidence: None,
            labelers: &st.app.labelers,
            deadline,
            interactive_first: MAX_IN_FLIGHT,
            background: &*st.background,
            cascade: true,
            caller: Some(role),
            scheduled: None,
            mailer: st.mailer.as_deref(),
            audience: audience.as_deref(),
        };
        let emitted = if ev.kind == EventType::Divert {
            st.intake
                .emit_divert(&ev, &opts, st.app.divert.as_deref())
                .await?
        } else if ev.kind == EventType::RevokeAccountCredentials {
            st.intake
                .emit_revocation(&ev, &opts, st.app.pds_calls.as_deref())
                .await?
        } else {
            st.intake.emit(&ev, &opts).await?
        };
        if emitted.outbox_changed
            && let Some(p) = &st.pusher
        {
            p.kick();
        }
        Ok(emitted)
    });
    task.await.map_err(|e| {
        tracing::error!(event = "emit_event_task_failed", error = %e);
        XrpcError::internal()
    })?
}

async fn emit_event<M, I, R, A, D>(
    State(st): State<EmitRoute<M, I, R, A, D>>,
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
    match handle(st, &headers, &body).await {
        Ok(v) => axum::Json(v).into_response(),
        Err(e) => e.into_response(),
    }
}

async fn handle<M, I, R, A, D>(
    st: EmitRoute<M, I, R, A, D>,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Value, XrpcError>
where
    M: MembershipSource + 'static,
    I: IndexSource + 'static,
    R: RecordSource + 'static,
    A: AppviewSource + 'static,
    D: AuthorResolver + TargetResolver + 'static,
{
    let deadline = RequestBudget::start().deadline();
    let (mut ev, role) = admit_event(&st, headers, body).await?;
    let caller = ev.created_by.clone();
    // The event belongs to the origin's labeler's case
    // space and is signed by its identity for the subject.
    ev.labeler_id = st.app.origin.labeler_id;
    // The rest survives a client disconnect: axum drops this future, not
    // the task.
    let pool = st.app.pool.clone();
    let emitted = run_emit(st, ev, role, deadline).await?;
    let rows = event_rows_by_ids(&pool, &[emitted.event_id])
        .await
        .map_err(|e| crate::error::Error::from(e).to_xrpc())?;
    // The answer is an event view like any other: the caller's own email's
    // body only with `privacy.view`.
    event_views(
        &pool,
        Reader::Member(&caller),
        &rows,
        Privacy::of(Some(role)),
    )
    .await
    .map_err(|e| crate::error::Error::from(e).to_xrpc())?
    .into_iter()
    .next()
    .ok_or_else(XrpcError::internal)
}
