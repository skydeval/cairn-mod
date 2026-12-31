//! The report-ticket model:
//! pure rules, no I/O.
//!
//! - [`ReportStatus`] and [`transition`]: Ozone's state machine, ported unchanged.
//! - [`ActivityType`] and [`ActivityType::parse_caller`]: the activity
//!   types, with the `tools.ozone.report.defs#` prefix handling of
//!   `createActivity`.
//! - [`event_target`]: the report status a moderation event targets.
//! - [`closed_at_change`]: the `closed_at` rule.
//! - [`activity_metadata`], [`manual_activity_meta`], [`linked_activity_meta`]:
//!   the lifecycle-key filter and the meta builders.
//! - [`check_caller_meta`] and [`check_no_nul`]: the input bounds.
//! - [`closing`]: which reports an action closes, and the writer.
//! - [`links`]: which existing event a report may be closed with.
//! - [`router`]: the queue router's batch, the one part with
//!   I/O.
//!
//! Error messages name fields, never the value that failed.

#[cfg(test)]
mod tests;

pub mod action;
pub mod closing;
pub mod links;
pub mod router;
pub mod scheduled;
pub mod store;

use serde_json::{Map, Value};

use crate::error::XrpcError;
use crate::model::events::{APPEAL_REASONS, EventType};

/// The lexicon prefix of the report activity `$type`s.
pub const ACTIVITY_TYPE_PREFIX: &str = "tools.ozone.report.defs#";

/// The bound on a caller's activity `meta`, in bytes of its JSON form.
pub const MAX_META_BYTES: usize = 4096;

/// A report ticket's status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReportStatus {
    /// `open`: not routed to a queue, or back from a queue or a claim.
    Open,
    /// `queued`: in a queue.
    Queued,
    /// `assigned`: permanently claimed.
    Assigned,
    /// `escalated`.
    Escalated,
    /// `closed`.
    Closed,
}

impl ReportStatus {
    /// Every status.
    pub const ALL: [Self; 5] = [
        Self::Open,
        Self::Queued,
        Self::Assigned,
        Self::Escalated,
        Self::Closed,
    ];

    /// The stored and wire spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Queued => "queued",
            Self::Assigned => "assigned",
            Self::Escalated => "escalated",
            Self::Closed => "closed",
        }
    }

    /// The status for a stored spelling.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.as_str() == s)
    }

    /// The statuses this one may move to (`VALID_TRANSITIONS`).
    pub fn allowed_targets(self) -> &'static [Self] {
        match self {
            Self::Open => &[Self::Closed, Self::Escalated, Self::Queued, Self::Assigned],
            Self::Closed => &[Self::Open],
            Self::Escalated => &[Self::Open, Self::Closed],
            Self::Queued => &[Self::Assigned, Self::Open, Self::Closed],
            Self::Assigned => &[Self::Open, Self::Closed, Self::Escalated, Self::Queued],
        }
    }
}

/// A report activity type. Stored without the lexicon prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ActivityType {
    /// `queueActivity`.
    Queue,
    /// `assignmentActivity`.
    Assignment,
    /// `escalationActivity`.
    Escalation,
    /// `closeActivity`.
    Close,
    /// `reopenActivity`.
    Reopen,
    /// `noteActivity`.
    Note,
    /// `unassignmentActivity`: written only by unassignment, never
    /// accepted from `createActivity`.
    Unassignment,
}

impl ActivityType {
    /// Every type.
    pub const ALL: [Self; 7] = [
        Self::Queue,
        Self::Assignment,
        Self::Escalation,
        Self::Close,
        Self::Reopen,
        Self::Note,
        Self::Unassignment,
    ];

    /// The stored short name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queue => "queueActivity",
            Self::Assignment => "assignmentActivity",
            Self::Escalation => "escalationActivity",
            Self::Close => "closeActivity",
            Self::Reopen => "reopenActivity",
            Self::Note => "noteActivity",
            Self::Unassignment => "unassignmentActivity",
        }
    }

    /// The type for a stored short name (all seven).
    pub fn from_stored(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.as_str() == s)
    }

    /// The full lexicon `$type`.
    pub fn lexicon_type(self) -> String {
        format!("{ACTIVITY_TYPE_PREFIX}{}", self.as_str())
    }

    /// The type of a `createActivity` `activity.$type`: the prefix is
    /// removed when present, and the rest must be one of the six caller
    /// types (Ozone's).
    ///
    /// # Errors
    ///
    /// `400 InvalidActivityType` otherwise, `unassignmentActivity` included.
    pub fn parse_caller(raw: &str) -> Result<Self, XrpcError> {
        let short = raw.strip_prefix(ACTIVITY_TYPE_PREFIX).unwrap_or(raw);
        match Self::from_stored(short) {
            Some(Self::Unassignment) | None => Err(XrpcError::bad_request(
                "InvalidActivityType",
                "Unknown activity type",
            )),
            Some(t) => Ok(t),
        }
    }

    /// The status this activity moves a report to; `None` for a note and an
    /// unassignment (`ACTIVITY_TO_STATE`).
    pub fn target(self) -> Option<ReportStatus> {
        match self {
            Self::Queue => Some(ReportStatus::Queued),
            Self::Assignment => Some(ReportStatus::Assigned),
            Self::Escalation => Some(ReportStatus::Escalated),
            Self::Close => Some(ReportStatus::Closed),
            Self::Reopen => Some(ReportStatus::Open),
            Self::Note | Self::Unassignment => None,
        }
    }
}

/// The status a moderation event targets when it carries `reportAction`,
/// with the activity it writes; `None` for every type that
/// changes no report.
pub fn event_target(event: EventType) -> Option<(ReportStatus, ActivityType)> {
    match event {
        EventType::Acknowledge
        | EventType::Takedown
        | EventType::Label
        | EventType::ReverseTakedown
        | EventType::Comment => Some((ReportStatus::Closed, ActivityType::Close)),
        EventType::Escalate => Some((ReportStatus::Escalated, ActivityType::Escalation)),
        EventType::Report
        | EventType::ResolveAppeal
        | EventType::Mute
        | EventType::Unmute
        | EventType::Tag
        | EventType::PriorityScore
        | EventType::MuteReporter
        | EventType::UnmuteReporter
        | EventType::ScheduleTakedown
        | EventType::CancelScheduledTakedown
        // An email only links report ids, never changes a
        // status ([`action`]'s email branch).
        | EventType::Email
        // None of these closes or escalates a report in Ozone.
        | EventType::Divert
        | EventType::AgeAssurance
        | EventType::AgeAssuranceOverride
        | EventType::AgeAssurancePurge
        | EventType::RevokeAccountCredentials
        | EventType::Account
        | EventType::Identity
        | EventType::Record => None,
    }
}

/// What changes a report's status (`ReportUpdateAction`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportAction {
    /// An activity, from `createActivity` or a claim.
    Activity(ActivityType),
    /// A moderation event carrying `reportAction`.
    Event(EventType),
    /// Routing into a queue.
    Route,
}

/// A status change: the new status and the activity recording it (whose
/// `previous_status` is `from`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Transition {
    /// The status before.
    pub from: ReportStatus,
    /// The status after.
    pub to: ReportStatus,
    /// The activity type that records it.
    pub activity: ActivityType,
}

/// A refused transition; callers decide whether it is an error or a
/// silent skip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransitionError {
    /// The report already has the target status.
    AlreadyInTargetState {
        /// The current and target status.
        status: ReportStatus,
    },
    /// The transition is not in the table.
    InvalidStateTransition {
        /// The current status.
        from: ReportStatus,
        /// The target status.
        to: ReportStatus,
    },
}

impl TransitionError {
    /// The `400` answer, named as Ozone names it.
    pub fn to_xrpc(self) -> XrpcError {
        match self {
            Self::AlreadyInTargetState { status } => XrpcError::bad_request(
                "AlreadyInTargetState",
                format!("Report is already in '{}' status", status.as_str()),
            ),
            Self::InvalidStateTransition { from, to } => XrpcError::bad_request(
                "InvalidStateTransition",
                format!(
                    "Cannot transition report from '{}' to '{}'",
                    from.as_str(),
                    to.as_str()
                ),
            ),
        }
    }
}

/// Ozone's `handleReportUpdate`: the status change `action` makes on a
/// report in `current`, `Ok(None)` when it changes nothing (a note, an
/// unassignment, an event type that changes no report, routing of a report
/// that is not `open`).
///
/// # Errors
///
/// [`TransitionError`] when the target is the current status, or the
/// transition is not in the table (`reopenActivity` only from `closed`).
pub fn transition(
    current: ReportStatus,
    action: ReportAction,
) -> Result<Option<Transition>, TransitionError> {
    let (to, activity) = match action {
        ReportAction::Activity(a) => {
            let Some(to) = a.target() else {
                return Ok(None);
            };
            if a == ActivityType::Reopen && current != ReportStatus::Closed {
                return Err(TransitionError::InvalidStateTransition { from: current, to });
            }
            (to, a)
        }
        ReportAction::Event(e) => {
            let Some(target) = event_target(e) else {
                return Ok(None);
            };
            target
        }
        ReportAction::Route => {
            if current != ReportStatus::Open {
                return Ok(None);
            }
            (ReportStatus::Queued, ActivityType::Queue)
        }
    };
    if current == to {
        return Err(TransitionError::AlreadyInTargetState { status: current });
    }
    if !current.allowed_targets().contains(&to) {
        return Err(TransitionError::InvalidStateTransition { from: current, to });
    }
    Ok(Some(Transition {
        from: current,
        to,
        activity,
    }))
}

/// What a status change does to `closed_at`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClosedAtChange {
    /// Set it to the transaction's report time.
    Set,
    /// Clear it.
    Clear,
    /// Leave it.
    Keep,
}

/// The `closed_at` rule: set on every move to `closed`; cleared on a
/// move to `open`; cleared on any other move made by an event, since Ozone's
/// bulk update writes `closedAt = null` for every non-closed target;
/// otherwise kept.
pub fn closed_at_change(to: ReportStatus, by_event: bool) -> ClosedAtChange {
    match to {
        ReportStatus::Closed => ClosedAtChange::Set,
        ReportStatus::Open => ClosedAtChange::Clear,
        _ if by_event => ClosedAtChange::Clear,
        _ => ClosedAtChange::Keep,
    }
}

/// Whether a report type is an appeal: either appeal token.
pub fn is_appeal(report_type: &str) -> bool {
    APPEAL_REASONS.contains(&report_type)
}

/// The keys the activity writer owns (Ozone's); they
/// are removed from any caller or tool `meta`.
pub const LIFECYCLE_KEYS: [&str; 14] = [
    "resolution",
    "actionEventId",
    "scheduledActionId",
    "appealOutcome",
    "createdBy",
    "isAutomated",
    "reportId",
    "activityType",
    "status",
    "previousStatus",
    "nextStatus",
    "createdAt",
    "updatedAt",
    "closedAt",
];

/// `getActivityMetadata`: `meta` without the lifecycle keys; `None` when no
/// `meta` was given (an empty result stays `Some({})`).
pub fn activity_metadata(meta: Option<&Map<String, Value>>) -> Option<Map<String, Value>> {
    meta.map(|m| {
        m.iter()
            .filter(|(k, _)| !LIFECYCLE_KEYS.contains(&k.as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    })
}

/// The `meta` of an activity written by `createActivity` or `closeReports`:
/// the caller's `meta` with lifecycle keys removed,
/// plus, for a `closeActivity`, `resolution: "noAction"` and, on an appeal
/// report, `appealOutcome: "denied"`. Null only when the caller sent no
/// `meta` and the activity is not a close.
pub fn manual_activity_meta(
    activity: ActivityType,
    caller_meta: Option<&Map<String, Value>>,
    report_type: &str,
) -> Option<Value> {
    if activity != ActivityType::Close {
        return activity_metadata(caller_meta).map(Value::Object);
    }
    Some(close_meta(caller_meta, report_type, None))
}

/// The `meta` of a close by hand on a report of `report_type`: the caller's
/// `meta` with lifecycle keys removed, plus `resolution: "linked"` with the
/// event it names, or [`manual_activity_meta`]'s `noAction`.
pub fn close_meta(
    caller_meta: Option<&Map<String, Value>>,
    report_type: &str,
    action_event_id: Option<i64>,
) -> Value {
    let mut meta = activity_metadata(caller_meta).unwrap_or_default();
    if let Some(id) = action_event_id {
        meta.insert("resolution".into(), Value::from("linked"));
        meta.insert("actionEventId".into(), Value::from(id));
        return Value::Object(meta);
    }
    meta.insert("resolution".into(), Value::from("noAction"));
    if is_appeal(report_type) {
        meta.insert("appealOutcome".into(), Value::from("denied"));
    }
    Value::Object(meta)
}

/// An event's `modTool`, as the activity meta builder reads it.
#[derive(Debug, Clone, Copy)]
pub struct ModToolRef<'a> {
    /// `modTool.name`.
    pub name: &'a str,
    /// `modTool.meta`, when present.
    pub meta: Option<&'a Map<String, Value>>,
}

/// `getEventActivityMetadata`: the tool's `meta` plus `source` (its
/// `meta.source`, or its `name` when that is absent or null), with lifecycle
/// keys removed; `None` without a `modTool`.
pub fn event_activity_metadata(mod_tool: Option<ModToolRef<'_>>) -> Option<Map<String, Value>> {
    let tool = mod_tool?;
    let mut meta = tool.meta.cloned().unwrap_or_default();
    let source = match meta.get("source") {
        Some(v) if !v.is_null() => v.clone(),
        _ => Value::from(tool.name),
    };
    meta.insert("source".into(), source);
    activity_metadata(Some(&meta))
}

/// The `meta` of an activity written for a `reportAction`:
/// for a `closeActivity`, the tool metadata (when the event has a `modTool`)
/// plus `resolution: "linked"` and `actionEventId`; for any other activity,
/// the tool metadata, or null without a `modTool`.
pub fn linked_activity_meta(
    activity: ActivityType,
    mod_tool: Option<ModToolRef<'_>>,
    action_event_id: i64,
) -> Option<Value> {
    let tool_meta = event_activity_metadata(mod_tool);
    if activity != ActivityType::Close {
        return tool_meta.map(Value::Object);
    }
    let mut meta = tool_meta.unwrap_or_default();
    meta.insert("resolution".into(), Value::from("linked"));
    meta.insert("actionEventId".into(), Value::from(action_event_id));
    Some(Value::Object(meta))
}

/// Check a caller's activity `meta` (`createActivity`, `closeReports`):
/// an object whose JSON form is at most [`MAX_META_BYTES`]
/// and holds no U+0000 in any key or string.
///
/// # Errors
///
/// `400 InvalidRequest`.
pub fn check_caller_meta(meta: &Value) -> Result<&Map<String, Value>, XrpcError> {
    let Value::Object(map) = meta else {
        return Err(XrpcError::invalid_request("meta must be an object"));
    };
    let len = serde_json::to_vec(meta)
        .map(|v| v.len())
        .unwrap_or(usize::MAX);
    if len > MAX_META_BYTES {
        return Err(XrpcError::invalid_request("meta is too large"));
    }
    if contains_nul(meta) {
        return Err(XrpcError::invalid_request("meta must not contain U+0000"));
    }
    Ok(map)
}

/// Whether a JSON value holds U+0000 in any key or string.
pub fn contains_nul(v: &Value) -> bool {
    match v {
        Value::String(s) => s.contains('\0'),
        Value::Array(a) => a.iter().any(contains_nul),
        Value::Object(m) => m.iter().any(|(k, v)| k.contains('\0') || contains_nul(v)),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

/// Refuse a caller string Postgres `text` cannot hold: any U+0000.
///
/// # Errors
///
/// `400 InvalidRequest` naming the field.
pub fn check_no_nul(field: &'static str, value: &str) -> Result<(), XrpcError> {
    if value.contains('\0') {
        return Err(XrpcError::invalid_request(format!(
            "{field} must not contain U+0000"
        )));
    }
    Ok(())
}

/// [`check_no_nul`] over every element of a caller string list.
///
/// # Errors
///
/// `400 InvalidRequest` naming the field.
pub fn check_no_nul_all(field: &'static str, values: &[String]) -> Result<(), XrpcError> {
    values.iter().try_for_each(|v| check_no_nul(field, v))
}
