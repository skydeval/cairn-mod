//! `reportAction` on `emitEvent` (ported from Ozone's `emitEvent` and
//! its report service).
//!
//! - [`parse`]: the shape (an unknown key is refused by name), and
//!   [`ReportActionSpec::check`]: the rest of the stateless checks, on the
//!   event it comes with: what widens it past the event's subject needs an
//!   account event that closes reports, and it must select something.
//! - [`precheck`]: the same `ids` check as [`apply_step`], with no lock, run
//!   before the event path's external reads to spare them on a request
//!   that will fail; only [`apply_step`]'s check decides.
//! - [`apply_step`]: inside the event transaction, after the event is written
//!   and folded (so after the chain-tip lock) and before label, outbox and
//!   notification rows: the subject's matching reports locked `FOR UPDATE`
//!   in ascending id (closing or not, a deliberate divergence from Ozone),
//!   the `ids` check
//!   (either error fails the whole event transaction), the event rule per
//!   report (refused transitions skipped silently), and per updated report
//!   the event id appended to `action_event_ids`, `action_note` set (null
//!   without a `note`), the status columns, and one activity with the linked
//!   meta, all stamped with the report clock (never earlier than the
//!   event's `created_at`). [`super::closing`] writes them.
//!
//! **Which reports**: the event's subject's. An account event that *closes*
//! reports also reaches the reports of the account's records named in `ids`,
//! those on the listed `subjects` or of the listed `subjectTypes`, and with
//! `allOwned` every report on the account's DID ([`super::closing`] has the
//! test). The union of the `ids` among the non-closed reports and, with
//! `all`, `allOwned` or `types`, the non-closed reports that are not
//! `assigned` or `escalated` and have no permanent claim (of a listed type
//! unless `all` or `allOwned`). An event that does not close reaches its own
//! subject's non-closed reports only, in Ozone's precedence: `all`, else
//! `ids`, else `types`. A subject or type no report is on is no error, and
//! the answer does not mention it.
//!
//! An event type that changes no report (a mute, a tag) has its `ids`
//! checked and does nothing else. A divert's `reportAction` is its follow-up
//! takedown's, so it is checked as a takedown's.

#![deny(clippy::wildcard_enum_match_arm)]

use serde_json::{Map, Value};
use sqlx::{PgConnection, Postgres, QueryBuilder};

use super::closing::{
    self, ActionNote, Ahead, Among, Asked, Link, Part, Row, Scope, Target, Timed, row_columns,
    would_change,
};
use super::{
    ModToolRef, ReportAction, ReportStatus, check_no_nul, check_no_nul_all, event_target,
    linked_activity_meta, scheduled,
};
use crate::db::OrderedTx;
use crate::error::{Error, XrpcError};
use crate::model::events::{Event, EventType, mod_tool};
use crate::model::labeler::umbrae_gate;
use crate::model::subject::{Subject, SubjectKind, SubjectType};
use crate::xrpc::ChatGate;
use crate::xrpc::input::unknown_field;

/// A `reportAction` input.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReportActionSpec {
    /// Report ids.
    pub ids: Vec<i64>,
    /// Report types.
    pub types: Vec<String>,
    /// Every report on the subject.
    pub all: bool,
    /// Every report on the account, its records and its chats.
    pub all_owned: bool,
    /// Other subjects of the account.
    pub subjects: Vec<Subject>,
    /// Kinds of the account's subjects.
    pub subject_types: Vec<SubjectType>,
    /// The note (to the reporter).
    pub note: Option<String>,
    /// Automated.
    pub is_automated: bool,
}

impl ReportActionSpec {
    /// The checks on event `ev` that carries it, in order.
    ///
    /// # Errors
    ///
    /// `400 InvalidRequest`, or the chat gate's refusal of one of `subjects`.
    pub fn check(&self, ev: &Event, gate: &ChatGate) -> Result<(), XrpcError> {
        self.check_owned(ev)?;
        for s in &self.subjects {
            gate.check(s)?;
        }
        if self.subjects.iter().any(|s| s.did() != ev.subject.did()) {
            return Err(XrpcError::invalid_request(
                "report subjects must belong to the actioned account",
            ));
        }
        if self.widens(ev) {
            if !on_account(ev) {
                return Err(XrpcError::invalid_request(
                    "additional report subjects require an account event",
                ));
            }
            if !closes(ev) {
                return Err(XrpcError::invalid_request(
                    "additional report subjects require an event that closes reports",
                ));
            }
        }
        if self.ids.is_empty() && self.types.is_empty() && !self.all && !self.all_owned {
            return Err(XrpcError::invalid_request(
                "reportAction must specify ids, types, all, or allOwned",
            ));
        }
        if let Some(n) = &self.note {
            check_no_nul("reportAction.note", n)?;
        }
        check_no_nul_all("reportAction.types", &self.types)
    }

    /// `allOwned` goes with an account event that closes reports.
    fn check_owned(&self, ev: &Event) -> Result<(), XrpcError> {
        if !self.all_owned {
            return Ok(());
        }
        if !on_account(ev) {
            return Err(XrpcError::invalid_request(
                "allOwned requires an account subject",
            ));
        }
        if !closes(ev) {
            return Err(XrpcError::invalid_request(
                "allOwned requires an event that closes reports",
            ));
        }
        Ok(())
    }

    /// Whether `subjects` or `subjectTypes` name more than `ev`'s subject.
    fn widens(&self, ev: &Event) -> bool {
        let own = ev.subject.report_key();
        self.subjects.iter().any(|s| s.report_key() != own)
            || self
                .subject_types
                .iter()
                .any(|t| !on_account(ev) || *t != SubjectType::Account)
    }

    /// The reports it reaches on `ev`, which closes reports.
    fn target(&self, ev: &Event) -> Target {
        let key = ev.subject.report_key();
        let scope = if self.all_owned {
            Scope::AllOwned
        } else if self.widens(ev) {
            Scope::Wider {
                key,
                subjects: self.subjects.iter().map(Subject::report_key).collect(),
                kinds: self.subject_types.clone(),
            }
        } else {
            Scope::Exact(key)
        };
        Target {
            owned_record_ids: on_account(ev),
            ids: self.ids.clone(),
            types: self.types.clone(),
            all: self.all || self.all_owned,
            ..Target::new(ev.labeler_id, ev.subject.did(), scope)
        }
    }
}

/// Whether `ev` is an account's, judged by the input's kind.
fn on_account(ev: &Event) -> bool {
    matches!(ev.subject.kind(), SubjectKind::Account)
}

fn db(e: sqlx::Error) -> XrpcError {
    Error::from(e).to_xrpc()
}

/// Whether events of `ev`'s type close reports, a divert through its
/// follow-up takedown.
fn closes(ev: &Event) -> bool {
    ev.kind == EventType::Divert
        || event_target(ev.kind).is_some_and(|(s, _)| s == ReportStatus::Closed)
}

/// The reports of `ev`'s subject in `ev`'s labeler's case space (another
/// labeler's report ids match nothing) that `spec` reaches, by ascending id.
async fn matching(
    conn: &mut PgConnection,
    ev: &Event,
    spec: &ReportActionSpec,
    among: Among<'_>,
) -> Result<Vec<Row>, sqlx::Error> {
    if closes(ev) {
        return closing::matching(conn, &spec.target(ev), among).await;
    }
    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(format!(
        "SELECT {} FROM report r WHERE r.labeler_id = ",
        row_columns()
    ));
    // The subject's reports by its kind (a message's under its convo id,
    // a conversation's without a message, the account's by the account key).
    qb.push_bind(ev.labeler_id).push(" AND ");
    ev.subject.report_key().push_where(&mut qb, "r");
    qb.push(" AND r.status <> 'closed'");
    if !spec.all {
        if spec.ids.is_empty() {
            qb.push(" AND r.report_type = ANY(")
                .push_bind(spec.types.clone())
                .push(")");
        } else {
            qb.push(" AND r.id = ANY(")
                .push_bind(spec.ids.clone())
                .push(")");
        }
    }
    closing::push_among(&mut qb, among);
    qb.build_query_as().fetch_all(conn).await
}

/// The `ids` check over the matched reports.
pub(super) fn check_ids(spec: &ReportActionSpec, matched: &[Row]) -> Result<(), XrpcError> {
    if spec.ids.is_empty() {
        return Ok(());
    }
    if matched.is_empty() {
        return Err(XrpcError::invalid_request(
            "No matching reports found for the specified report IDs on this subject",
        ));
    }
    let mut missing: Vec<i64> = spec
        .ids
        .iter()
        .copied()
        .filter(|id| !matched.iter().any(|m| m.id == *id))
        .collect();
    missing.sort_unstable();
    missing.dedup();
    if !missing.is_empty() {
        let list: Vec<String> = missing.iter().map(i64::to_string).collect();
        return Err(XrpcError::invalid_request(format!(
            "Report IDs {} do not exist, are already closed, do not belong to this subject, \
             or are excluded from this action",
            list.join(", ")
        )));
    }
    Ok(())
}

/// The email branch acts only on a non-empty `ids` with no
/// `types` and no `all` (Ozone's); the ids, deduplicated, in
/// ascending order.
fn email_ids(spec: &ReportActionSpec) -> Option<Vec<i64>> {
    if spec.ids.is_empty() || !spec.types.is_empty() || spec.all {
        return None;
    }
    let mut ids = spec.ids.clone();
    ids.sort_unstable();
    ids.dedup();
    Some(ids)
}

/// The listed reports on the email's subject DID in labeler `labeler_id`'s
/// case space, whatever their `record_path` and status
/// (Ozone's), ascending.
async fn email_matching(
    conn: &mut PgConnection,
    labeler_id: i64,
    did: &str,
    ids: &[i64],
) -> Result<Vec<i64>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT id FROM report WHERE did = $1 AND id = ANY($2) AND labeler_id = $3 ORDER BY id",
    )
    .bind(did)
    .bind(ids)
    .bind(labeler_id)
    .fetch_all(conn)
    .await
}

/// The email branch's id check (Ozone's).
fn check_email_ids(ids: &[i64], found: &[i64]) -> Result<(), XrpcError> {
    if found.is_empty() {
        return Err(XrpcError::invalid_request(
            "No matching reports found for the specified report IDs on this subject",
        ));
    }
    let missing: Vec<String> = ids
        .iter()
        .filter(|id| !found.contains(id))
        .map(i64::to_string)
        .collect();
    if !missing.is_empty() {
        return Err(XrpcError::invalid_request(format!(
            "Report IDs {} do not exist or do not belong to this subject",
            missing.join(", ")
        )));
    }
    Ok(())
}

/// An email's `reportAction`, in the event transaction after the chain-tip
/// lock: the listed reports locked `FOR UPDATE` in ascending id, checked again, and
/// the event's id appended to each one's `action_event_ids` in one
/// statement. No status, `updated_at`, `action_note`, activity or reporter
/// notification changes: an email never reopens or closes a report.
async fn apply_email(
    tx: &mut OrderedTx,
    ev: &Event,
    spec: &ReportActionSpec,
    event_id: i64,
) -> Result<usize, XrpcError> {
    let Some(ids) = email_ids(spec) else {
        return Ok(0);
    };
    let did = ev.subject.did();
    let candidates = email_matching(tx.conn(), ev.labeler_id, did, &ids)
        .await
        .map_err(db)?;
    tx.lock_report_rows(&candidates)
        .await
        .map_err(crate::intake::tx_error)?;
    let found = email_matching(tx.conn(), ev.labeler_id, did, &candidates)
        .await
        .map_err(db)?;
    check_email_ids(&ids, &found)?;
    let n = sqlx::query(
        "UPDATE report SET action_event_ids = coalesce(action_event_ids, '{}') || $2::bigint
         WHERE id = ANY($1)",
    )
    .bind(&found)
    .bind(event_id)
    .execute(tx.conn())
    .await
    .map_err(db)?;
    Ok(usize::try_from(n.rows_affected()).unwrap_or(usize::MAX))
}

/// The lock-free checks: an Umbrae labeler closes no report past the event's
/// own subject, and the `ids` (module docs). On the caller's connection: one
/// that holds a connection and waits for a second can wait for itself.
///
/// # Errors
///
/// `400 UmbraeLabelerUnsupported`, the `ids` errors, or `500`.
pub async fn precheck(conn: &mut PgConnection, ev: &Event) -> Result<(), XrpcError> {
    let Some(spec) = &ev.report_action else {
        return Ok(());
    };
    if (spec.all_owned || spec.widens(ev))
        && umbrae_gate::umbrae_id_of(&mut *conn, ev.labeler_id)
            .await
            .map_err(db)?
            .is_some()
    {
        return Err(umbrae_gate::unsupported());
    }
    // The email branch's id test, before the send.
    if ev.kind == EventType::Email {
        let Some(ids) = email_ids(spec) else {
            return Ok(());
        };
        let found = email_matching(&mut *conn, ev.labeler_id, ev.subject.did(), &ids)
            .await
            .map_err(db)?;
        return check_email_ids(&ids, &found);
    }
    if spec.ids.is_empty() {
        return Ok(());
    }
    let matched = matching(conn, ev, spec, Among::Any).await.map_err(db)?;
    check_ids(spec, &matched)
}

/// The reports `ev`'s `reportAction` would change once `ahead` has happened,
/// ascending, read with no lock: what a preview shows. None for an event that
/// changes no report.
///
/// # Errors
///
/// A database error; inside, the `ids` errors the event would meet.
pub async fn reach(
    conn: &mut PgConnection,
    ev: &Event,
    ahead: &Ahead,
) -> Result<Result<Vec<i64>, XrpcError>, sqlx::Error> {
    let Some(spec) = &ev.report_action else {
        return Ok(Ok(Vec::new()));
    };
    if event_target(ev.kind).is_none() {
        return Ok(Ok(Vec::new()));
    }
    let rows = matching(conn, ev, spec, Among::Any).await?;
    let asked = Asked {
        ids: &spec.ids,
        types: &spec.types,
        all: spec.all || spec.all_owned,
        // Only a closing event leaves reports under active review alone.
        any_review: !closes(ev),
        key: ev.subject.report_key(),
    };
    let rows = ahead.apply(rows, &asked);
    if let Err(e) = check_ids(spec, &rows) {
        return Ok(Err(e));
    }
    Ok(Ok(would_change(&rows, ReportAction::Event(ev.kind))))
}

/// The event's `modTool`, decoded, as the meta builder reads it.
fn tool_json(ev: &Event) -> Option<Value> {
    mod_tool::view(ev.mod_tool.as_deref(), ev.mod_tool_json.as_ref())
}

/// A `modTool`'s JSON, as the meta builder reads it.
pub(super) fn tool_ref(tool: &Value) -> Option<ModToolRef<'_>> {
    Some(ModToolRef {
        name: tool.get("name")?.as_str()?,
        meta: tool.get("meta").and_then(Value::as_object),
    })
}

/// What the report-row step does past the event's own `reportAction`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Step {
    /// The caller runs the `acknowledgeAccountSubjects` cascade.
    pub cascade: bool,
    /// The scheduled action whose fire the event is.
    pub fired: Option<i64>,
}

/// Whether `ev`'s cascade closes reports: an acknowledge or a takedown of an
/// account with `acknowledgeAccountSubjects`, on a public labeler (an Umbrae
/// labeler's reports are never an account's).
async fn cascades(conn: &mut PgConnection, ev: &Event) -> Result<bool, sqlx::Error> {
    if !ev.acknowledge_account_subjects
        || !matches!(ev.kind, EventType::Acknowledge | EventType::Takedown)
        || !on_account(ev)
    {
        return Ok(false);
    }
    Ok(umbrae_gate::umbrae_id_of(conn, ev.labeler_id)
        .await?
        .is_none())
}

/// [`apply_step`] with nothing past `ev`'s `reportAction`.
///
/// # Errors
///
/// As [`apply_step`].
pub async fn apply(tx: &mut OrderedTx, ev: &Event, event_id: i64) -> Result<usize, XrpcError> {
    apply_step(tx, ev, event_id, Step::default()).await
}

/// The report-row step of `ev` (written as `event_id`) in `tx`, which holds
/// the chain-tip lock: the reports `ev`'s `reportAction` reaches, then, when
/// it cascades, every other eligible report on the account. All are locked
/// once, together, and read again under their locks. A report both reach
/// belongs to the `reportAction`, so it keeps that note; one the cascade
/// closes has none. A fire then links the reports its schedule closed
/// ([`super::scheduled`]); its schedule must be marked executed by now, or
/// their reporters are not told. Returns the number of reports updated.
///
/// # Errors
///
/// The `ids` errors (`400 InvalidRequest`), or `500`; the caller rolls the
/// whole event transaction back.
pub async fn apply_step(
    tx: &mut OrderedTx,
    ev: &Event,
    event_id: i64,
    step: Step,
) -> Result<usize, XrpcError> {
    let spec = ev.report_action.as_ref();
    if ev.kind == EventType::Email {
        return match spec {
            Some(spec) => apply_email(tx, ev, spec, event_id).await,
            None => Ok(0),
        };
    }
    let cascade = step.cascade && cascades(tx.conn(), ev).await.map_err(db)?;
    if spec.is_none() && !cascade && step.fired.is_none() {
        return Ok(0);
    }
    let owned = Target {
        all: true,
        ..Target::new(ev.labeler_id, ev.subject.did(), Scope::AllOwned)
    };
    let timed = Timed::start();
    let mut candidates = Vec::new();
    if let Some(spec) = spec {
        let rows = matching(tx.conn(), ev, spec, Among::Any)
            .await
            .map_err(db)?;
        candidates.extend(closing::ids_of(&rows));
    }
    if cascade {
        let rows = closing::matching(tx.conn(), &owned, Among::Any)
            .await
            .map_err(db)?;
        candidates.extend(closing::ids_of(&rows));
    }
    if let Some(id) = step.fired {
        candidates.extend(scheduled::closed_by(tx.conn(), id).await.map_err(db)?);
    }
    if candidates.is_empty() && spec.is_none() {
        timed.done(0);
        return Ok(0);
    }
    candidates.sort_unstable();
    candidates.dedup();
    tx.lock_report_rows(&candidates)
        .await
        .map_err(crate::intake::tx_error)?;
    // Under the lock: each set as it now stands.
    let mut named = Vec::new();
    if let Some(spec) = spec {
        named = matching(tx.conn(), ev, spec, Among::Ids(&candidates))
            .await
            .map_err(db)?;
        check_ids(spec, &named)?;
    }
    let mut others = Vec::new();
    if cascade {
        others = closing::matching(tx.conn(), &owned, Among::Ids(&candidates))
            .await
            .map_err(db)?;
        // Both ascend.
        others.retain(|r| named.binary_search_by_key(&r.id, |n| n.id).is_err());
    }
    let now = tx.report_now().await.map_err(db)?;
    let Some((_, activity)) = event_target(ev.kind) else {
        return Ok(0);
    };
    let tool = tool_json(ev);
    let meta = linked_activity_meta(activity, tool.as_ref().and_then(tool_ref), event_id);
    let note = spec.and_then(|s| s.note.as_deref());
    let part = Part {
        action: ReportAction::Event(ev.kind),
        link: Link::Append(event_id),
        action_note: ActionNote::Set(note),
        internal_note: None,
        public_note: note,
        appeal_meta: meta.clone(),
        meta,
        is_automated: step.fired.is_some() || spec.is_some_and(|s| s.is_automated),
        created_by: &ev.created_by,
        schedule: None,
    };
    // A closeActivity's reporter notification is written with it, in the
    // event transaction.
    let mut updated = closing::write(tx.conn(), &named, &part, now)
        .await
        .map_err(db)?
        .len();
    let part = Part {
        action_note: ActionNote::Set(None),
        public_note: None,
        ..part
    };
    updated += closing::write(tx.conn(), &others, &part, now)
        .await
        .map_err(db)?
        .len();
    if let Some(id) = step.fired {
        updated += scheduled::executed(tx.conn(), id, &candidates, event_id, now)
            .await
            .map_err(db)?;
    }
    timed.done(updated);
    Ok(updated)
}

/// The keys of a `reportAction`.
const KEYS: [&str; 8] = [
    "ids",
    "types",
    "all",
    "allOwned",
    "subjects",
    "subjectTypes",
    "note",
    "isAutomated",
];

/// The most `subjects` (the lexicon's).
pub const MAX_SUBJECTS: usize = 100;

/// A `subjectTypes` value.
fn subject_type(v: &str) -> Option<SubjectType> {
    match v {
        "account" => Some(SubjectType::Account),
        "record" => Some(SubjectType::Record),
        "message" => Some(SubjectType::Message),
        "conversation" => Some(SubjectType::Convo),
        _ => None,
    }
}

/// `scheduleAction`'s `reportAction`: which of an account's own reports the
/// schedule closes when it is made.
///
/// # Errors
///
/// As [`parse`], and `400 InvalidRequest` when it selects nothing or more
/// than the account's own reports.
pub fn parse_scheduled(v: &Value) -> Result<ReportActionSpec, XrpcError> {
    const ANY: &str = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa";
    // Read as the takedown's own would be; what a schedule can't do is refused
    // below, in its own words.
    let ev = Event::new(
        EventType::Takedown,
        Subject::account(ANY).expect("a DID"),
        ANY,
    );
    let spec = parse(v, &ev)?;
    if spec.ids.is_empty() && spec.types.is_empty() && !spec.all {
        return Err(XrpcError::invalid_request(
            "reportAction must specify ids, types, or all",
        ));
    }
    let sent = |k: &str| v.get(k).is_some_and(|x| !x.is_null());
    if spec.all_owned || sent("subjects") || sent("subjectTypes") {
        return Err(XrpcError::invalid_request(
            "Scheduled report closure supports account reports only",
        ));
    }
    check_no_nul_all("reportAction.types", &spec.types)?;
    Ok(spec)
}

/// A `reportAction` JSON object, as `emitEvent` receives it on event `ev`;
/// [`ReportActionSpec::check`] checks the rest.
///
/// # Errors
///
/// `400 InvalidRequest` for a value of the wrong shape, or a subject the
/// event itself could not name.
pub fn parse(v: &Value, ev: &Event) -> Result<ReportActionSpec, XrpcError> {
    let bad = || XrpcError::invalid_request("reportAction is malformed");
    let o: &Map<String, Value> = v.as_object().ok_or_else(bad)?;
    if let Some(k) = unknown_field(o, &KEYS) {
        return Err(XrpcError::invalid_request(format!(
            "reportAction is malformed: unknown field {k}"
        )));
    }
    let list = |k: &str| match o.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(a)) => Ok(Some(a)),
        Some(_) => Err(bad()),
    };
    let strings = |k: &str| {
        list(k)?
            .into_iter()
            .flatten()
            .map(|t| t.as_str().ok_or_else(bad))
            .collect::<Result<Vec<&str>, _>>()
    };
    let flag = |k: &str| match o.get(k) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(bad()),
    };
    let ids = list("ids")?
        .into_iter()
        .flatten()
        .map(|i| i.as_i64().ok_or_else(bad))
        .collect::<Result<_, _>>()?;
    let types = strings("types")?.into_iter().map(str::to_owned).collect();
    let note = match o.get("note") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return Err(bad()),
    };
    let mut spec = ReportActionSpec {
        ids,
        types,
        all: flag("all")?,
        all_owned: flag("allOwned")?,
        note,
        is_automated: flag("isAutomated")?,
        ..Default::default()
    };
    let subjects = list("subjects")?;
    let kinds = strings("subjectTypes")?;
    if subjects.is_some_and(|s| s.len() > MAX_SUBJECTS) {
        return Err(XrpcError::invalid_request(
            "reportAction.subjects must not have more than 100 elements",
        ));
    }
    if kinds.len() > 4 {
        return Err(XrpcError::invalid_request(
            "reportAction.subjectTypes must not have more than 4 elements",
        ));
    }
    spec.subject_types = kinds
        .into_iter()
        .map(|t| {
            subject_type(t).ok_or_else(|| {
                XrpcError::invalid_request(
                    "reportAction.subjectTypes must be account, record, message or conversation",
                )
            })
        })
        .collect::<Result<_, _>>()?;
    if subjects.is_some() && list("subjectTypes")?.is_some() {
        return Err(XrpcError::invalid_request(
            "reportAction subjects and subjectTypes are mutually exclusive",
        ));
    }
    spec.check_owned(ev)?;
    // Parsed as the event's own subject is, and nothing more: no lookup says
    // whether one exists.
    spec.subjects = subjects
        .into_iter()
        .flatten()
        .map(|s| crate::xrpc::create_report::parse_subject(s).map(|(s, _)| s))
        .collect::<Result<_, _>>()?;
    Ok(spec)
}
