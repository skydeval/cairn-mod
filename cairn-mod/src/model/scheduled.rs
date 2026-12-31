//! Scheduled actions, ported
//! from Ozone's scheduled-action service and its three endpoints.
//!
//! - [`TakedownAction`] and [`Scheduling`]: `scheduleAction`'s `action` and
//!   `scheduling`, validated as an `emitEvent` takedown's fields would be
//!   so a fire never fails on them; every incoming time is
//!   truncated to whole milliseconds.
//! - [`TakedownAction::event_data`]: the stored `event_data`, built by the
//!   server in a fixed key set and no other (unknown keys dropped, a
//!   `durationInHours` of 0 dropped: 0 is permanent).
//! - [`schedule`]: the per-DID transactions (the request-level
//!   checks are the caller's, [`schedule::schedule`]).
//! - [`list`]: `listScheduledActions` and [`view`]
//!   (`scheduledActionView`).
//! - [`cancel`]: `cancelScheduledActions`, one transaction per DID.
//! - A schedule made with a `reportAction` closes reports of the account in
//!   its own transaction, and a cancel or a failure opens them again in its
//!   ([`crate::model::reports::scheduled`]).
//! - [`claim_for_fire`], [`mark_executed`] and [`mark_failed`]: the
//!   scheduler's row steps.
//!
//! `scheduled_action` is not chained: the chain covers the
//! `scheduleTakedownEvent` and the fired takedown. **One clock:** every
//! stamp is the transaction's [`OrderedTx::db_now`], read after its locks.

pub mod schedule;

/// Whether event `e` (a table alias) was written by a schedule when it ran:
/// its takedown, or that takedown's email. Its `created_by` is whoever
/// scheduled it.
#[must_use]
pub fn fired_sql(e: &str) -> String {
    format!(
        "(({e}.action = 'modEventTakedown' AND EXISTS (
             SELECT 1 FROM scheduled_action fired WHERE fired.execution_event_id = {e}.id))
          OR ({e}.action = 'modEventEmail' AND coalesce({e}.comment, '') IN ('{}', '{}')))",
        crate::workers::scheduler::EMAIL_DELIVERED,
        crate::workers::scheduler::EMAIL_FAILED,
    )
}

#[cfg(test)]
mod tests;

use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sqlx::{PgPool, Postgres, QueryBuilder};

use crate::db::{OrderedTx, RowLock, TxError};
use crate::error::XrpcError;
use crate::model::events::{
    Event, EventError, EventType, ScheduleTimes, lock_for_event, mod_tool, truncate_ms, write_event,
};
use crate::model::reports::check_no_nul;
use crate::model::reports::scheduled::{self as reports, Undone, Why};
use crate::model::reports::store::check_notes;
use crate::model::subject::Subject;

use self::schedule::Request;

/// The one scheduled action type's `$type` (Ozone's).
pub const TAKEDOWN_TYPE: &str = "tools.ozone.moderation.scheduleAction#takedown";
/// The stored `action` of a scheduled takedown.
pub const ACTION_TAKEDOWN: &str = "takedown";
/// The tag a scheduled takedown adds (Ozone's).
pub const SCHEDULED_TAG: &str = "scheduled-takedown";
/// At most this many subjects per call (the lexicons).
pub const MAX_SUBJECTS: usize = 100;
/// The built `event_data`'s bound as JSON, in bytes (cairn's own bound).
pub const MAX_EVENT_DATA_BYTES: usize = 64 * 1024;
/// The four statuses.
pub const STATUSES: [&str; 4] = ["pending", "executed", "cancelled", "failed"];

/// The comment prefix of a fired takedown (Ozone's).
pub const FIRED_PREFIX: &str = "[SCHEDULED_ACTION] ";
/// A fired takedown's comment when the schedule has none (Ozone's `||`).
pub const FIRED_DEFAULT: &str = "Scheduled takedown executed";

/// The duplicate refusal (Ozone's).
pub const ALREADY_PENDING: &str = "A pending scheduled action already exists for this subject";
/// The window refusal (Ozone's).
pub const BAD_WINDOW: &str = "executeAfter must be before executeUntil";
/// The cancel refusal when nothing is pending.
pub const NOTHING_PENDING: &str = "No pending scheduled actions found for subject";
/// What a database error lists (a deliberate divergence from Ozone: never
/// the database's text).
pub const UNKNOWN_ERROR: &str = "Unknown error";

fn invalid(msg: &'static str) -> XrpcError {
    XrpcError::invalid_request(msg)
}

/// `scheduleAction`'s `action`, as sent: only the stored keys are read;
/// anything else is dropped.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawAction {
    /// `$type`.
    #[serde(rename = "$type", default)]
    pub kind: Option<String>,
    /// `comment`.
    #[serde(default)]
    pub comment: Option<String>,
    /// `durationInHours`.
    #[serde(default)]
    pub duration_in_hours: Option<i64>,
    /// `acknowledgeAccountSubjects`.
    #[serde(default)]
    pub acknowledge_account_subjects: Option<bool>,
    /// `policies`.
    #[serde(default)]
    pub policies: Option<Vec<String>>,
    /// `severityLevel`.
    #[serde(default)]
    pub severity_level: Option<String>,
    /// `strikeCount`.
    #[serde(default)]
    pub strike_count: Option<i64>,
    /// `strikeExpiresAt`.
    #[serde(default)]
    pub strike_expires_at: Option<String>,
    /// `emailSubject`.
    #[serde(default)]
    pub email_subject: Option<String>,
    /// `emailContent`.
    #[serde(default)]
    pub email_content: Option<String>,
}

/// A validated scheduled takedown: the fields its fire passes to the
/// takedown.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TakedownAction {
    /// `comment`, kept when empty (the fire treats empty as none).
    pub comment: Option<String>,
    /// A positive `durationInHours` (0 and absent are permanent: `None`).
    pub duration_in_hours: Option<i32>,
    /// `acknowledgeAccountSubjects`, when sent.
    pub acknowledge_account_subjects: Option<bool>,
    /// `policies`, when sent.
    pub policies: Option<Vec<String>>,
    /// `severityLevel`, when sent.
    pub severity_level: Option<String>,
    /// `strikeCount`, when sent.
    pub strike_count: Option<i32>,
    /// `strikeExpiresAt`, when sent, at whole milliseconds.
    pub strike_expires_at: Option<DateTime<Utc>>,
    /// `emailSubject`, when sent.
    pub email_subject: Option<String>,
    /// `emailContent`, when sent.
    pub email_content: Option<String>,
    /// `modTool`: its canonical DAG-CBOR bytes and JSON, when sent.
    pub mod_tool: Option<(Vec<u8>, Value)>,
}

/// An RFC 3339 datetime at whole milliseconds.
///
/// # Errors
///
/// `400 InvalidRequest` with `msg`.
pub fn parse_time(t: &str, msg: &'static str) -> Result<DateTime<Utc>, XrpcError> {
    DateTime::parse_from_rfc3339(t)
        .map(|t| truncate_ms(t.with_timezone(&Utc)))
        .map_err(|_| invalid(msg))
}

impl TakedownAction {
    /// Validate `raw` (with the request's `modTool`) as scheduling does.
    ///
    /// # Errors
    ///
    /// `400 InvalidRequest`: a `$type` other than [`TAKEDOWN_TYPE`]
    /// ("Invalid scheduled action type"), or a field an `emitEvent`
    /// takedown would refuse.
    pub fn parse(raw: &RawAction, mod_tool_input: Option<&Value>) -> Result<Self, XrpcError> {
        if raw.kind.as_deref() != Some(TAKEDOWN_TYPE) {
            return Err(invalid("Invalid scheduled action type"));
        }
        let duration = raw
            .duration_in_hours
            .map(|h| {
                i32::try_from(h)
                    .ok()
                    .filter(|h| *h >= 0)
                    .ok_or_else(|| invalid("durationInHours must be between 0 and 2^31"))
            })
            .transpose()?;
        let strike_count = raw
            .strike_count
            .map(|n| {
                i32::try_from(n)
                    .map_err(|_| invalid("strikeCount must be between -1000000 and 1000000"))
            })
            .transpose()?;
        let strike_expires_at = raw
            .strike_expires_at
            .as_deref()
            .map(|t| parse_time(t, "strikeExpiresAt must be a datetime"))
            .transpose()?;
        // The takedown's own bounds, through the event
        // validator a fire would meet.
        let mut probe = Event::new(
            EventType::Takedown,
            Subject::account("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa").expect("a DID"),
            "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa",
        );
        probe.policies = raw.policies.clone().unwrap_or_default();
        probe.severity_level.clone_from(&raw.severity_level);
        probe.strike_count = strike_count;
        probe.validate()?;
        for (field, v) in [
            ("comment", &raw.comment),
            ("emailSubject", &raw.email_subject),
            ("emailContent", &raw.email_content),
        ] {
            if let Some(v) = v {
                check_no_nul(field, v)?;
            }
        }
        let mod_tool = mod_tool_input
            .map(|v| mod_tool::parse(v).map(|t| (t.bytes().to_vec(), t.json().clone())))
            .transpose()?;
        let action = Self {
            comment: raw.comment.clone(),
            duration_in_hours: duration.filter(|h| *h > 0),
            acknowledge_account_subjects: raw.acknowledge_account_subjects,
            policies: raw.policies.clone(),
            severity_level: raw.severity_level.clone(),
            strike_count,
            strike_expires_at,
            email_subject: raw.email_subject.clone(),
            email_content: raw.email_content.clone(),
            mod_tool,
        };
        let size = serde_json::to_vec(&action.event_data()).map_or(usize::MAX, |b| b.len());
        if size > MAX_EVENT_DATA_BYTES {
            return Err(invalid("the scheduled action must be at most 64 KiB"));
        }
        Ok(action)
    }

    /// The stored `event_data`: `$type`, then each field only when
    /// sent (`durationInHours` only when non-zero), then `modTool`, in that
    /// order (the order is not kept by `jsonb`).
    pub fn event_data(&self) -> Value {
        let mut m = Map::new();
        m.insert("$type".into(), TAKEDOWN_TYPE.into());
        let mut put = |k: &str, v: Option<Value>| {
            if let Some(v) = v {
                m.insert(k.to_owned(), v);
            }
        };
        put("comment", self.comment.clone().map(Value::from));
        put("durationInHours", self.duration_in_hours.map(Value::from));
        put(
            "acknowledgeAccountSubjects",
            self.acknowledge_account_subjects.map(Value::from),
        );
        put("policies", self.policies.clone().map(|p| json!(p)));
        put(
            "severityLevel",
            self.severity_level.clone().map(Value::from),
        );
        put("strikeCount", self.strike_count.map(Value::from));
        put(
            "strikeExpiresAt",
            self.strike_expires_at
                .map(|t| crate::xrpc::compat::time(t).into()),
        );
        put("emailSubject", self.email_subject.clone().map(Value::from));
        put("emailContent", self.email_content.clone().map(Value::from));
        put("modTool", self.mod_tool.as_ref().map(|(_, j)| j.clone()));
        Value::Object(m)
    }

    /// The fields read back from a stored `event_data` (the fire's input).
    pub fn from_event_data(v: &Value, mod_tool_bytes: Option<Vec<u8>>) -> Self {
        let s = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned);
        let n = |k: &str| {
            v.get(k)
                .and_then(Value::as_i64)
                .and_then(|n| i32::try_from(n).ok())
        };
        Self {
            comment: s("comment"),
            duration_in_hours: n("durationInHours")
                .filter(|h| *h > 0)
                .map(|h| h.min(crate::model::events::MAX_DURATION_HOURS)),
            acknowledge_account_subjects: v
                .get("acknowledgeAccountSubjects")
                .and_then(Value::as_bool),
            policies: v.get("policies").and_then(Value::as_array).map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            }),
            severity_level: s("severityLevel"),
            strike_count: n("strikeCount"),
            strike_expires_at: s("strikeExpiresAt")
                .and_then(|t| DateTime::parse_from_rfc3339(&t).ok())
                .map(|t| t.with_timezone(&Utc)),
            email_subject: s("emailSubject"),
            email_content: s("emailContent"),
            mod_tool: mod_tool_bytes.map(|b| {
                let j = mod_tool::decode(&b).unwrap_or(Value::Null);
                (b, j)
            }),
        }
    }

    /// The fired `modEventTakedown` on `did` by `created_by`: the prefixed
    /// comment, the stored fields, the stored `modTool` bytes, no
    /// `targetServices` (set from the target match).
    pub fn takedown_event(&self, subject: Subject, created_by: &str) -> Event {
        let mut ev = Event::new(EventType::Takedown, subject, created_by);
        let body = self
            .comment
            .as_deref()
            .filter(|c| !c.is_empty())
            .unwrap_or(FIRED_DEFAULT);
        ev.comment = Some(format!("{FIRED_PREFIX}{body}"));
        ev.duration_in_hours = self.duration_in_hours;
        ev.acknowledge_account_subjects = self.acknowledge_account_subjects == Some(true);
        ev.policies = self.policies.clone().unwrap_or_default();
        ev.severity_level.clone_from(&self.severity_level);
        ev.strike_count = self.strike_count;
        ev.strike_expires_at = self.strike_expires_at;
        ev.mod_tool = self.mod_tool.as_ref().map(|(b, _)| b.clone());
        ev
    }

    /// Whether the fire sends an email: both fields non-empty.
    pub fn has_email(&self) -> bool {
        self.email_subject.as_deref().is_some_and(|s| !s.is_empty())
            && self.email_content.as_deref().is_some_and(|s| !s.is_empty())
    }
}

/// `scheduling`, as sent.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawScheduling {
    /// `executeAt`.
    #[serde(default)]
    pub execute_at: Option<String>,
    /// `executeAfter`.
    #[serde(default)]
    pub execute_after: Option<String>,
    /// `executeUntil`.
    #[serde(default)]
    pub execute_until: Option<String>,
}

/// A validated schedule: the three times as given (the logged event's), at
/// whole milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scheduling {
    /// The times as given.
    pub given: ScheduleTimes,
}

impl Scheduling {
    /// Validate `raw`.
    ///
    /// # Errors
    ///
    /// `400 InvalidRequest`: neither `executeAt` nor `executeAfter` ("Must
    /// specify an execution schedule"), or a time that is not a datetime.
    pub fn parse(raw: &RawScheduling) -> Result<Self, XrpcError> {
        let t = |v: &Option<String>, msg| v.as_deref().map(|s| parse_time(s, msg)).transpose();
        let given = ScheduleTimes {
            execute_at: t(&raw.execute_at, "executeAt must be a datetime")?,
            execute_after: t(&raw.execute_after, "executeAfter must be a datetime")?,
            execute_until: t(&raw.execute_until, "executeUntil must be a datetime")?,
        };
        if given.execute_at.is_none() && given.execute_after.is_none() {
            return Err(invalid("Must specify an execution schedule"));
        }
        Ok(Self { given })
    }

    /// The row's columns: `executeAt` wins, with no window;
    /// else the window, randomized.
    pub fn row(&self) -> (ScheduleTimes, bool) {
        match self.given.execute_at {
            Some(at) => (
                ScheduleTimes {
                    execute_at: Some(at),
                    ..ScheduleTimes::default()
                },
                false,
            ),
            None => (
                ScheduleTimes {
                    execute_at: None,
                    execute_after: self.given.execute_after,
                    execute_until: self.given.execute_until,
                },
                true,
            ),
        }
    }
}

/// One DID's failure in a per-DID answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    /// The DID.
    pub subject: String,
    /// The message.
    pub error: String,
    /// The code, when there is one.
    pub error_code: Option<String>,
}

/// A per-DID answer (`scheduleAction`, `cancelScheduledActions`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Outcome {
    /// The DIDs whose transaction committed, in order.
    pub succeeded: Vec<String>,
    /// The others, in order.
    pub failed: Vec<Failure>,
}

impl Outcome {
    /// The answer's JSON (`errorCode` only when set).
    pub fn to_json(&self) -> Value {
        let failed: Vec<Value> = self
            .failed
            .iter()
            .map(|f| {
                let mut v = json!({"subject": f.subject, "error": f.error});
                if let Some(c) = &f.error_code {
                    v["errorCode"] = c.clone().into();
                }
                v
            })
            .collect();
        json!({"succeeded": self.succeeded, "failed": failed})
    }

    /// List `subject` as failed.
    pub fn fail(&mut self, subject: &str, error: &str, code: Option<&str>) {
        self.failed.push(Failure {
            subject: subject.to_owned(),
            error: error.to_owned(),
            error_code: code.map(str::to_owned),
        });
    }
}

fn subject_of(did: &str) -> Result<Subject, XrpcError> {
    Subject::account(did).map_err(|_| invalid("subjects must be DIDs"))
}

/// Why one DID's schedule transaction did not commit.
enum DidRefusal {
    /// Listed with this message and `InvalidRequest`.
    Invalid(&'static str),
    /// Listed with this message and no code (Ozone's for its
    /// `reportAction`).
    Reports(String),
    /// A database error: "Unknown error".
    Db(String),
}

impl DidRefusal {
    /// A refusal of the report closing.
    fn reports(e: &XrpcError) -> Self {
        match (e.status().as_u16(), &e.body().message) {
            (400, Some(m)) => Self::Reports(m.to_string()),
            _ => Self::Db(e.to_string()),
        }
    }
}

impl From<EventError> for DidRefusal {
    fn from(e: EventError) -> Self {
        match e {
            EventError::Refused(x) => Self::Db(x.to_string()),
            EventError::Tx(t) => Self::Db(t.to_string()),
        }
    }
}

impl From<TxError> for DidRefusal {
    fn from(e: TxError) -> Self {
        match e {
            TxError::Db(d) => d.into(),
            TxError::Order(o) => Self::Db(o.to_string()),
        }
    }
}

impl From<sqlx::Error> for DidRefusal {
    fn from(e: sqlx::Error) -> Self {
        Self::Db(crate::error::Error::from(e).to_string())
    }
}

/// The per-DID transaction for `did` (scope and any snapshot already
/// done by the caller): the event path's locks (`tracked_account`, the
/// chain-tip lock), the DID's pending rows, the clock; the duplicate and
/// window refusals; the row; the `scheduleTakedownEvent` with the times as
/// given and the tag event, both by `caller`, through the common event path
/// (no label, outbox row, notification, auto-tagger or protected-tag check).
/// Between the two, the reports of its `reportAction` close.
async fn schedule_one(
    pool: &PgPool,
    labeler_id: i64,
    caller: &str,
    did: &str,
    req: &Request,
) -> Result<(), DidRefusal> {
    let Request {
        action, scheduling, ..
    } = req;
    let subject = subject_of(did).map_err(|_| DidRefusal::Invalid("subjects must be DIDs"))?;
    let mut tx = OrderedTx::begin(pool).await?;
    lock_for_event(&mut tx, did).await?;
    let pending = tx.lock_pending_scheduled(labeler_id, did).await?;
    let now = tx.db_now().await?;
    if !pending.is_empty() {
        return Err(DidRefusal::Invalid(ALREADY_PENDING));
    }
    let (times, randomize) = scheduling.row();
    if let (Some(after), Some(until)) = (times.execute_after, times.execute_until)
        && after >= until
    {
        return Err(DidRefusal::Invalid(BAD_WINDOW));
    }
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO scheduled_action
             (action, event_data, mod_tool, did, execute_at, execute_after, execute_until,
              randomize_execution, created_by, created_at, updated_at, status, labeler_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $10, 'pending', $11)
         RETURNING id",
    )
    .bind(ACTION_TAKEDOWN)
    .bind(action.event_data())
    .bind(action.mod_tool.as_ref().map(|(b, _)| b.clone()))
    .bind(did)
    .bind(times.execute_at)
    .bind(times.execute_after)
    .bind(times.execute_until)
    .bind(randomize)
    .bind(caller)
    .bind(now)
    .bind(labeler_id)
    .fetch_one(tx.conn())
    .await?;
    let mut ev = Event::new(EventType::ScheduleTakedown, subject.clone(), caller);
    ev.labeler_id = labeler_id;
    ev.comment.clone_from(&action.comment);
    ev.schedule = scheduling.given;
    ev.mod_tool = action.mod_tool.as_ref().map(|(b, _)| b.clone());
    let written = write_event(&mut tx, &ev).await?;
    if let Some(spec) = &req.report_action {
        let schedule = reports::Schedule {
            labeler_id,
            account: &subject,
            id,
            event_id: written.event_id,
            mod_tool: action.mod_tool.as_ref().map(|(_, j)| j),
            by: caller,
        };
        reports::close(&mut tx, &schedule, spec)
            .await
            .map_err(|e| DidRefusal::reports(&e))?;
    }
    let mut tag = Event::new(EventType::Tag, subject, caller);
    tag.labeler_id = labeler_id;
    tag.add_tags = vec![SCHEDULED_TAG.to_owned()];
    write_event(&mut tx, &tag).await?;
    tx.commit().await?;
    Ok(())
}

/// Run [`schedule_one`] for `did` in labeler `labeler_id`'s case space
/// and list its result in `out`.
pub(crate) async fn schedule_did(
    pool: &PgPool,
    labeler_id: i64,
    caller: &str,
    did: &str,
    req: &Request,
    out: &mut Outcome,
) {
    match schedule_one(pool, labeler_id, caller, did, req).await {
        Ok(()) => out.succeeded.push(did.to_owned()),
        Err(DidRefusal::Invalid(m)) => out.fail(did, m, Some("InvalidRequest")),
        Err(DidRefusal::Reports(m)) => out.fail(did, &m, None),
        Err(DidRefusal::Db(detail)) => {
            tracing::error!(event = "schedule_action_failed", did, error = %detail);
            out.fail(did, UNKNOWN_ERROR, None);
        }
    }
}

/// `cancelScheduledActions`: per DID in order, one transaction.
/// A DID with no `tracked_account` row fails `NoPendingActions` at once
/// (no lock, no row created); else the event path's locks, the DID's
/// pending rows, the clock, every pending row `cancelled`, then the
/// `cancelScheduledTakedownEvent {comment}` and the tag removal by
/// `caller`, with no `modTool`, past the protected-tag check. The reports the
/// rows closed open again, with `comment` in their internal note. No E1 call:
/// a cancel is restorative, open in every mode and during either hold.
///
/// # Errors
///
/// A refused `comment` ([`check_notes`]), before the first DID; every DID's
/// failure is listed.
pub async fn cancel(
    pool: &PgPool,
    labeler_id: i64,
    caller: &str,
    subjects: &[String],
    comment: Option<&str>,
) -> Result<Outcome, XrpcError> {
    check_notes(pool, labeler_id, &[("comment", comment)]).await?;
    let mut out = Outcome::default();
    for did in subjects {
        match cancel_one(pool, labeler_id, caller, did, comment).await {
            Ok(true) => out.succeeded.push(did.clone()),
            Ok(false) => out.fail(did, NOTHING_PENDING, Some("NoPendingActions")),
            Err(detail) => {
                tracing::error!(event = "cancel_scheduled_failed", did = %did, error = %detail);
                out.fail(did, UNKNOWN_ERROR, Some("DatabaseError"));
            }
        }
    }
    Ok(out)
}

async fn cancel_one(
    pool: &PgPool,
    labeler_id: i64,
    caller: &str,
    did: &str,
    comment: Option<&str>,
) -> Result<bool, String> {
    let db = |e: sqlx::Error| crate::error::Error::from(e).to_string();
    let known: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM tracked_account WHERE did = $1)")
            .bind(did)
            .fetch_one(pool)
            .await
            .map_err(db)?;
    let Ok(subject) = Subject::account(did) else {
        return Ok(false);
    };
    if !known {
        return Ok(false);
    }
    let mut tx = OrderedTx::begin(pool).await.map_err(db)?;
    let r = async {
        lock_for_event(&mut tx, did)
            .await
            .map_err(|e| e.to_string())?;
        let ids = tx
            .lock_pending_scheduled(labeler_id, did)
            .await
            .map_err(|e| e.to_string())?;
        let now = tx.db_now().await.map_err(db)?;
        if ids.is_empty() {
            return Ok(false);
        }
        sqlx::query(
            "UPDATE scheduled_action SET status = 'cancelled', updated_at = $2
             WHERE id = ANY($1) AND status = 'pending'",
        )
        .bind(&ids)
        .bind(now)
        .execute(tx.conn())
        .await
        .map_err(db)?;
        let undone: Vec<Undone> = sqlx::query_as(
            "SELECT id, report_event_id, mod_tool FROM scheduled_action
             WHERE id = ANY($1) AND report_event_id IS NOT NULL ORDER BY id",
        )
        .bind(&ids)
        .fetch_all(tx.conn())
        .await
        .map_err(db)?;
        reports::reopen(&mut tx, &undone, Why::Cancelled(comment), caller)
            .await
            .map_err(|e| e.to_string())?;
        let mut ev = Event::new(EventType::CancelScheduledTakedown, subject.clone(), caller);
        ev.labeler_id = labeler_id;
        ev.comment = comment.map(str::to_owned);
        write_event(&mut tx, &ev).await.map_err(|e| e.to_string())?;
        let mut tag = Event::new(EventType::Tag, subject, caller);
        tag.labeler_id = labeler_id;
        tag.remove_tags = vec![SCHEDULED_TAG.to_owned()];
        write_event(&mut tx, &tag)
            .await
            .map_err(|e| e.to_string())?;
        Ok(true)
    }
    .await;
    match r {
        Ok(true) => {
            tx.commit().await.map_err(db)?;
            Ok(true)
        }
        other => {
            let _ = tx.rollback().await;
            other
        }
    }
}

/// A `scheduled_action` row.
#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
pub struct Row {
    /// `id`.
    pub id: i64,
    /// `action`.
    pub action: String,
    /// `event_data`.
    pub event_data: Option<Value>,
    /// `mod_tool`.
    pub mod_tool: Option<Vec<u8>>,
    /// `did`.
    pub did: String,
    /// `execute_at`.
    pub execute_at: Option<DateTime<Utc>>,
    /// `execute_after`.
    pub execute_after: Option<DateTime<Utc>>,
    /// `execute_until`.
    pub execute_until: Option<DateTime<Utc>>,
    /// `randomize_execution`.
    pub randomize_execution: bool,
    /// `created_by`.
    pub created_by: String,
    /// `created_at`.
    pub created_at: DateTime<Utc>,
    /// `updated_at`.
    pub updated_at: DateTime<Utc>,
    /// `status`.
    pub status: String,
    /// `last_executed_at`.
    pub last_executed_at: Option<DateTime<Utc>>,
    /// `last_failure_reason`.
    pub last_failure_reason: Option<String>,
    /// `execution_event_id`.
    pub execution_event_id: Option<i64>,
    /// `labeler_id`: the case space it was scheduled in, and the labeler its
    /// fire acts as.
    pub labeler_id: i64,
    /// `report_event_id`: the scheduling event, when the schedule was asked
    /// to close reports.
    pub report_event_id: Option<i64>,
}

/// The columns of [`Row`].
pub const COLUMNS: &str = "id, action, event_data, mod_tool, did, execute_at, execute_after, \
     execute_until, randomize_execution, created_by, created_at, updated_at, status, \
     last_executed_at, last_failure_reason, execution_event_id, labeler_id, report_event_id";

impl Row {
    /// The stored action, read back.
    pub fn takedown(&self) -> TakedownAction {
        TakedownAction::from_event_data(
            self.event_data.as_ref().unwrap_or(&Value::Null),
            self.mod_tool.clone(),
        )
    }
}

/// `scheduledActionView` (Ozone's) for a reader of `privacy`:
/// optional fields only when set; datetimes at millisecond precision in
/// UTC; `eventData.emailContent` only with `privacy.view`, and
/// `eventData.reportEventId` when the schedule closed reports.
pub fn view(r: &Row, privacy: crate::auth::privacy::Privacy) -> Value {
    let t = crate::xrpc::compat::time;
    let mut data = r.event_data.clone().unwrap_or_else(|| json!({}));
    crate::auth::privacy::redact_event_data(privacy, &mut data);
    if let (Some(id), Some(o)) = (r.report_event_id, data.as_object_mut()) {
        o.insert("reportEventId".into(), id.into());
    }
    let mut v = json!({
        "id": r.id,
        "action": r.action,
        "eventData": data,
        "did": r.did,
        "randomizeExecution": r.randomize_execution,
        "createdBy": r.created_by,
        "createdAt": t(r.created_at),
        "updatedAt": t(r.updated_at),
        "status": r.status,
    });
    for (k, x) in [
        ("executeAt", r.execute_at),
        ("executeAfter", r.execute_after),
        ("executeUntil", r.execute_until),
        ("lastExecutedAt", r.last_executed_at),
    ] {
        if let Some(x) = x {
            v[k] = t(x).into();
        }
    }
    if let Some(m) = &r.last_failure_reason {
        v["lastFailureReason"] = m.clone().into();
    }
    if let Some(id) = r.execution_event_id {
        v["executionEventId"] = id.into();
    }
    v
}

/// `listScheduledActions`' filters, validated.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListQuery {
    /// `statuses`, each one of [`STATUSES`].
    pub statuses: Vec<String>,
    /// `subjects`.
    pub subjects: Vec<String>,
    /// `startsAfter`.
    pub starts_after: Option<DateTime<Utc>>,
    /// `endsBefore`.
    pub ends_before: Option<DateTime<Utc>>,
    /// `limit`, 1–100.
    pub limit: i64,
    /// `cursor`: the last row's id.
    pub cursor: Option<i64>,
}

/// The raw input of `listScheduledActions`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawList {
    /// `statuses`.
    #[serde(default)]
    pub statuses: Vec<String>,
    /// `subjects`.
    #[serde(default)]
    pub subjects: Vec<String>,
    /// `startsAfter`.
    #[serde(default)]
    pub starts_after: Option<String>,
    /// `endsBefore`.
    #[serde(default)]
    pub ends_before: Option<String>,
    /// `limit`.
    #[serde(default)]
    pub limit: Option<i64>,
    /// `cursor`.
    #[serde(default)]
    pub cursor: Option<String>,
}

impl ListQuery {
    /// Validate `raw`.
    ///
    /// # Errors
    ///
    /// `400 InvalidRequest`: no status, an unknown status ("Invalid
    /// scheduled action status"), more than 100 subjects or one that is not
    /// a DID, a bad time, a `limit` outside 1–100, a cursor that is not a
    /// decimal integer.
    pub fn parse(raw: &RawList) -> Result<Self, XrpcError> {
        if raw.statuses.is_empty() {
            return Err(invalid("statuses is required"));
        }
        if raw.statuses.iter().any(|s| !STATUSES.contains(&s.as_str())) {
            return Err(invalid("Invalid scheduled action status"));
        }
        if raw.subjects.len() > MAX_SUBJECTS {
            return Err(invalid("at most 100 subjects"));
        }
        for s in &raw.subjects {
            subject_of(s)?;
        }
        let limit = raw.limit.unwrap_or(50);
        if !(1..=100).contains(&limit) {
            return Err(invalid("limit must be 1 to 100"));
        }
        let cursor = raw
            .cursor
            .as_deref()
            .map(|c| {
                if !c.is_empty() && c.bytes().all(|b| b.is_ascii_digit()) {
                    c.parse::<i64>().map_err(|_| invalid("Malformed cursor"))
                } else {
                    Err(invalid("Malformed cursor"))
                }
            })
            .transpose()?;
        let t = |v: &Option<String>, msg| v.as_deref().map(|s| parse_time(s, msg)).transpose();
        Ok(Self {
            statuses: raw.statuses.clone(),
            subjects: raw.subjects.clone(),
            starts_after: t(&raw.starts_after, "startsAfter must be a datetime")?,
            ends_before: t(&raw.ends_before, "endsBefore must be a datetime")?,
            limit,
            cursor,
        })
    }
}

/// The rows `q` selects, `id DESC`, and the cursor: the last row's
/// id on every non-empty page.
///
/// # Errors
///
/// A database error.
pub async fn list(
    pool: &PgPool,
    labeler_id: i64,
    q: &ListQuery,
) -> Result<(Vec<Row>, Option<String>), sqlx::Error> {
    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(format!(
        "SELECT {COLUMNS} FROM scheduled_action WHERE labeler_id = "
    ));
    qb.push_bind(labeler_id).push(" AND status = ANY(");
    qb.push_bind(q.statuses.clone()).push(")");
    if !q.subjects.is_empty() {
        qb.push(" AND did = ANY(")
            .push_bind(q.subjects.clone())
            .push(")");
    }
    if let Some(t) = q.starts_after {
        qb.push(" AND (execute_at >= ")
            .push_bind(t)
            .push(" OR execute_after >= ")
            .push_bind(t)
            .push(")");
    }
    if let Some(t) = q.ends_before {
        qb.push(" AND (execute_at <= ")
            .push_bind(t)
            .push(" OR execute_until <= ")
            .push_bind(t)
            .push(" OR (execute_until IS NULL AND execute_after <= ")
            .push_bind(t)
            .push("))");
    }
    if let Some(c) = q.cursor {
        qb.push(" AND id < ").push_bind(c);
    }
    qb.push(" ORDER BY id DESC LIMIT ").push_bind(q.limit);
    let rows: Vec<Row> = qb.build_query_as().fetch_all(pool).await?;
    let cursor = rows.last().map(|r| r.id.to_string());
    Ok((rows, cursor))
}

/// `did`'s pending row in labeler `labeler_id`, if any (the account screen
/// and the workspace).
///
/// # Errors
///
/// A database error.
pub async fn pending_for(
    pool: &PgPool,
    labeler_id: i64,
    did: &str,
) -> Result<Option<Row>, sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT {COLUMNS} FROM scheduled_action
         WHERE did = $1 AND status = 'pending' AND labeler_id = $2
         ORDER BY id LIMIT 1"
    ))
    .bind(did)
    .bind(labeler_id)
    .fetch_optional(pool)
    .await
}

/// The internal refusal name of a fire whose row is no longer pending (a
/// cancel or another fire won): the scheduler skips it.
pub const NOT_PENDING: &str = "ScheduledActionNotPending";
/// The internal refusal name of a fire whose due test fails at its
/// after-lock clock read (a backward database clock step): it stays
/// pending.
pub const NOT_DUE: &str = "ScheduledActionNotDue";

/// The fire's row step inside the takedown's event transaction: the event
/// path's locks for `did`, then the row `FOR UPDATE`, then the clock; the
/// row must still be `pending` and due at
/// that read. Never sent to a caller.
///
/// # Errors
///
/// [`NOT_PENDING`] or [`NOT_DUE`] as `400`s, a lock-order or database
/// error; the caller rolls back.
pub async fn claim_for_fire(tx: &mut OrderedTx, id: i64, did: &str) -> Result<(), EventError> {
    lock_for_event(tx, did).await?;
    let status = tx.lock_scheduled_action(id).await?;
    let now = tx.db_now().await?;
    if status.as_deref() != Some("pending") {
        return Err(
            XrpcError::bad_request(NOT_PENDING, "the scheduled action is not pending").into(),
        );
    }
    let due: Option<bool> = sqlx::query_scalar(
        "SELECT coalesce(execute_at, execute_after) <= $2 FROM scheduled_action WHERE id = $1",
    )
    .bind(id)
    .bind(now)
    .fetch_one(tx.conn())
    .await?;
    if due != Some(true) {
        return Err(XrpcError::bad_request(NOT_DUE, "the scheduled action is not due").into());
    }
    Ok(())
}

/// Mark the row executed by `event_id` at the transaction's clock, in the
/// takedown's transaction, and its email, when it has one, due.
///
/// # Errors
///
/// A database error.
pub async fn mark_executed(tx: &mut OrderedTx, id: i64, event_id: i64) -> Result<(), EventError> {
    let now = tx.db_now().await?;
    sqlx::query(
        "UPDATE scheduled_action
         SET status = 'executed', last_executed_at = $2, updated_at = $2, execution_event_id = $3,
             email_due = coalesce(event_data ->> 'emailSubject', '') <> ''
                 AND coalesce(event_data ->> 'emailContent', '') <> ''
         WHERE id = $1",
    )
    .bind(id)
    .bind(now)
    .bind(event_id)
    .execute(tx.conn())
    .await?;
    Ok(())
}

/// The failure mark: its own transaction, the row alone `FOR
/// UPDATE`, nothing when it is no longer `pending`, then one clock read and
/// the update. Returns whether it marked the row.
///
/// A row that closed reports opens them again in the same transaction, by
/// its creator. That one takes the account's row and the chain-tip lock
/// first, and stops a running purge of the account as any reopening does; it
/// writes no event, so an account purged already stays so.
///
/// # Errors
///
/// A database error.
pub async fn mark_failed(pool: &PgPool, id: i64, reason: &str) -> Result<bool, TxError> {
    let mut tx = OrderedTx::begin(pool).await?;
    // Set when the row is made, or never.
    let closed: Option<(String, String, i64, Option<Vec<u8>>)> = sqlx::query_as(
        "SELECT did, created_by, report_event_id, mod_tool FROM scheduled_action
         WHERE id = $1 AND report_event_id IS NOT NULL",
    )
    .bind(id)
    .fetch_optional(tx.conn())
    .await?;
    if let Some((did, ..)) = &closed {
        tx.lock_tracked_account(did, RowLock::Update, false).await?;
        sqlx::query(
            "UPDATE tracked_account SET purging_at = NULL
             WHERE did = $1 AND purging_at IS NOT NULL",
        )
        .bind(did)
        .execute(tx.conn())
        .await?;
        tx.lock_chain_tip().await?;
    }
    let status = tx.lock_scheduled_action(id).await?;
    if status.as_deref() != Some("pending") {
        tx.rollback().await?;
        return Ok(false);
    }
    let now = tx.db_now().await?;
    sqlx::query(
        "UPDATE scheduled_action
         SET status = 'failed', last_executed_at = $2, updated_at = $2, last_failure_reason = $3
         WHERE id = $1",
    )
    .bind(id)
    .bind(now)
    .bind(reason)
    .execute(tx.conn())
    .await?;
    if let Some((_, by, report_event_id, mod_tool)) = closed {
        let undone = Undone {
            id,
            report_event_id,
            mod_tool,
        };
        reports::reopen(&mut tx, &[undone], Why::Failed(reason), &by).await?;
    }
    tx.commit().await?;
    Ok(true)
}
