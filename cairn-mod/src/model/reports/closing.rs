//! Closing reports: the one test of which reports an action reaches
//! ([`Target`], [`matching`]) and the one writer that changes their status
//! ([`write()`]), shared by `reportAction` ([`super::action`]) and
//! `closeReports` ([`crate::xrpc::report::close`]).
//!
//! **Which reports.** A report matches a [`Target`] when all of these hold:
//!
//! 1. it is not `closed`, in the target's labeler and on its DID;
//! 2. it is in the [`Scope`], or its id is listed, it is on a record and the
//!    target takes the DID's record ids
//!    ([`owned_record_ids`](Target::owned_record_ids));
//! 3. its id is listed, or it passes [`BULK_ELIGIBLE`] and every type or its
//!    own is asked for;
//! 4. its type is not excluded, listed or not;
//! 5. it is not on an Umbrae record, unless the scope is exactly that record:
//!    an Umbrae post belongs to its own layer's labeler, never to its
//!    author's account.
//!
//! **The writer** takes rows the caller has locked and read again under the
//! lock, and writes them 500 at a time ([`BATCH`]) in ascending id: one
//! update of the reports, one insert of their activities, one pass of the
//! notification producer. The number of statements follows the batches, not
//! the reports: an event writes under the chain-tip lock, which every other
//! event waits for.
//!
//! **Pending closures.** A report a schedule closed ([`super::scheduled`])
//! is closed for the team at once, and for its reporter only when the
//! takedown happens. [`PENDING_CLOSURE`] is that test, everywhere.

#![deny(clippy::wildcard_enum_match_arm)]

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::{PgConnection, Postgres, QueryBuilder};

use super::store::BULK_ELIGIBLE;
use super::{
    ClosedAtChange, ReportAction, ReportStatus, Transition, closed_at_change, is_appeal, transition,
};
use crate::model::subject::sql::{
    account_report_sql, convo_report_sql, message_report_sql, record_report_sql, umbrae_report_sql,
};
use crate::model::subject::{ReportKey, SubjectType};
use crate::xrpc::report::views::{ACTIVITY_COLUMNS, ActivityRow};

/// The SQL test, on `report r`, for a closure whose schedule has not taken
/// effect: its reporter still sees the report as pending. An imported
/// schedule can be `executed` with no event, and nothing to show for it.
pub const PENDING_CLOSURE: &str = "(r.status = 'closed' AND EXISTS (\
     SELECT 1 FROM scheduled_action sa WHERE sa.id = r.closing_schedule_id \
     AND (sa.status <> 'executed' OR sa.execution_event_id IS NULL)))";

/// The most reports one statement writes.
pub const BATCH: usize = 500;

/// The subjects a [`Target`] covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    /// One subject's reports.
    Exact(ReportKey),
    /// One subject's reports, and those of other subjects of its DID: the
    /// ones listed, and every one of the kinds listed.
    Wider {
        /// The subject.
        key: ReportKey,
        /// Other subjects.
        subjects: Vec<ReportKey>,
        /// Whole kinds.
        kinds: Vec<SubjectType>,
    },
    /// Every report on the DID.
    AllOwned,
}

/// The reports an action reaches (module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// The labeler whose case space it is in.
    pub labeler_id: i64,
    /// The DID.
    pub did: String,
    /// The subjects.
    pub scope: Scope,
    /// A listed id may also name a report on one of the DID's records.
    pub owned_record_ids: bool,
    /// Reports named by id, active reviews included.
    pub ids: Vec<i64>,
    /// Every eligible report of these types.
    pub types: Vec<String>,
    /// Every eligible report.
    pub all: bool,
    /// Never these types.
    pub excluded_types: Vec<String>,
}

impl Target {
    /// Nothing selected yet in `scope` of `did` in labeler `labeler_id`.
    pub fn new(labeler_id: i64, did: &str, scope: Scope) -> Self {
        Self {
            labeler_id,
            did: did.to_owned(),
            scope,
            owned_record_ids: false,
            ids: Vec::new(),
            types: Vec::new(),
            all: false,
            excluded_types: Vec::new(),
        }
    }

    /// Append the module docs' conditions over `report r` to `qb`.
    fn push_where(&self, qb: &mut QueryBuilder<'_, Postgres>) {
        qb.push("r.labeler_id = ")
            .push_bind(self.labeler_id)
            .push(" AND r.did = ")
            .push_bind(self.did.clone())
            .push(" AND r.status <> 'closed'");
        self.push_scope(qb);
        qb.push(" AND (false");
        if !self.ids.is_empty() {
            qb.push(" OR r.id = ANY(")
                .push_bind(self.ids.clone())
                .push(")");
        }
        if self.all || !self.types.is_empty() {
            qb.push(format!(" OR ({BULK_ELIGIBLE}"));
            if !self.all {
                qb.push(" AND r.report_type = ANY(")
                    .push_bind(self.types.clone())
                    .push(")");
            }
            qb.push(")");
        }
        qb.push(")");
        if !self.excluded_types.is_empty() {
            qb.push(" AND NOT (r.report_type = ANY(")
                .push_bind(self.excluded_types.clone())
                .push("))");
        }
    }

    /// Conditions 2 and 5.
    fn push_scope(&self, qb: &mut QueryBuilder<'_, Postgres>) {
        let exact = matches!(self.scope, Scope::Exact(_));
        match &self.scope {
            Scope::AllOwned => {}
            Scope::Exact(key) | Scope::Wider { key, .. } => {
                qb.push(" AND ((");
                key.push_where(qb, "r");
                qb.push(")");
                if let Scope::Wider {
                    subjects, kinds, ..
                } = &self.scope
                {
                    for s in subjects {
                        qb.push(" OR (");
                        s.push_where(qb, "r");
                        qb.push(")");
                    }
                    for k in kinds {
                        let kind = match k {
                            SubjectType::Account => account_report_sql("r"),
                            SubjectType::Record => record_report_sql("r"),
                            SubjectType::Message => message_report_sql("r"),
                            SubjectType::Convo => convo_report_sql("r"),
                        };
                        qb.push(format!(" OR ({kind})"));
                    }
                }
                if self.owned_record_ids && !self.ids.is_empty() {
                    qb.push(format!(" OR ({} AND r.id = ANY(", record_report_sql("r")))
                        .push_bind(self.ids.clone())
                        .push("))");
                }
                qb.push(")");
            }
        }
        if !exact || self.owned_record_ids {
            qb.push(format!(" AND NOT {}", umbrae_report_sql("r")));
        }
    }
}

/// Which of a target's reports to read.
#[derive(Debug, Clone, Copy)]
pub enum Among<'a> {
    /// All of them.
    Any,
    /// Those among these ids: the check again under their locks.
    Ids(&'a [i64]),
    /// The first `limit` above `id`.
    After {
        /// The highest id already examined.
        id: i64,
        /// At most this many.
        limit: i64,
    },
}

/// A report as the writer needs it.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct Row {
    /// Its id.
    pub id: i64,
    /// Its stored status.
    pub status: String,
    /// Its reason.
    pub report_type: String,
    /// Closed by a schedule that has not taken effect.
    pub closure_pending: bool,
}

/// The [`Row`] columns of `report r`.
pub fn row_columns() -> String {
    format!("r.id, r.status, r.report_type, {PENDING_CLOSURE} AS closure_pending")
}

/// The reports of `target` among `among`, ascending.
///
/// # Errors
///
/// A database error.
pub async fn matching(
    conn: &mut PgConnection,
    target: &Target,
    among: Among<'_>,
) -> Result<Vec<Row>, sqlx::Error> {
    let mut qb: QueryBuilder<Postgres> =
        QueryBuilder::new(format!("SELECT {} FROM report r WHERE ", row_columns()));
    target.push_where(&mut qb);
    push_among(&mut qb, among);
    qb.build_query_as().fetch_all(conn).await
}

/// Append `among` and the ascending order to `qb`.
pub fn push_among(qb: &mut QueryBuilder<'_, Postgres>, among: Among<'_>) {
    match among {
        Among::Any => {
            qb.push(" ORDER BY r.id");
        }
        Among::Ids(ids) => {
            qb.push(" AND r.id = ANY(")
                .push_bind(ids.to_vec())
                .push(") ORDER BY r.id");
        }
        Among::After { id, limit } => {
            qb.push(" AND r.id > ")
                .push_bind(id)
                .push(" ORDER BY r.id LIMIT ")
                .push_bind(limit);
        }
    }
}

/// The ids of `rows`.
pub fn ids_of(rows: &[Row]) -> Vec<i64> {
    rows.iter().map(|r| r.id).collect()
}

/// What a close or a `reportAction` asks for, past its subjects.
#[derive(Debug, Clone)]
pub struct Asked<'a> {
    /// Report ids.
    pub ids: &'a [i64],
    /// Report types.
    pub types: &'a [String],
    /// Every type.
    pub all: bool,
    /// Reports under active review are taken by type too.
    pub any_review: bool,
    /// The subject.
    pub key: ReportKey,
}

/// The report a preview is made from, as it is stored.
#[derive(Debug, Clone)]
pub struct Current {
    /// Its id, status and reason.
    pub row: Row,
    /// What it is on.
    pub key: ReportKey,
    /// Somebody holds a permanent claim on it.
    pub claimed: bool,
}

/// What the steps before one of a plan will have done to reports: the
/// statuses they leave. Nothing is written.
#[derive(Debug, Clone)]
pub struct Ahead {
    current: Current,
    statuses: BTreeMap<i64, ReportStatus>,
}

impl Ahead {
    /// Before the first step, on report `current`.
    pub fn new(current: Current) -> Self {
        let status = ReportStatus::parse(&current.row.status).unwrap_or(ReportStatus::Open);
        Self {
            statuses: BTreeMap::from([(current.row.id, status)]),
            current,
        }
    }

    /// The report's own status at this step.
    pub fn status(&self) -> ReportStatus {
        self.statuses[&self.current.row.id]
    }

    /// The report was stored as closed, not closed by a step.
    pub fn was_closed(&self) -> bool {
        self.current.row.status == ReportStatus::Closed.as_str()
    }

    /// The reports `ids` will have become `to`.
    pub fn after(&mut self, ids: &[i64], to: ReportStatus) {
        self.statuses.extend(ids.iter().map(|id| (*id, to)));
    }

    /// `rows`, the reports `asked` finds now, as it will find them at this
    /// step.
    pub fn apply(&self, rows: Vec<Row>, asked: &Asked<'_>) -> Vec<Row> {
        let by_id = |id: i64| asked.ids.contains(&id);
        let takes = |id: i64, status: ReportStatus| match status {
            ReportStatus::Closed => false,
            ReportStatus::Open | ReportStatus::Queued => true,
            ReportStatus::Assigned | ReportStatus::Escalated => by_id(id) || asked.any_review,
        };
        let mut out: Vec<Row> = rows
            .into_iter()
            .filter_map(|mut r| match self.statuses.get(&r.id) {
                None => Some(r),
                Some(s) if takes(r.id, *s) => {
                    s.as_str().clone_into(&mut r.status);
                    Some(r)
                }
                Some(_) => None,
            })
            .collect();
        // The report itself, stored closed and opened by a step: the read
        // could not find it.
        let c = &self.current;
        let typed = asked.key == c.key
            && (asked.any_review || !c.claimed)
            && (asked.all || asked.types.contains(&c.row.report_type));
        if self.was_closed() && (by_id(c.row.id) || typed) && takes(c.row.id, self.status()) {
            let mut row = c.row.clone();
            self.status().as_str().clone_into(&mut row.status);
            out.push(row);
            out.sort_unstable_by_key(|r| r.id);
        }
        out
    }
}

/// The ids of those of `rows` whose status `action` changes; [`write()`]
/// leaves the others out.
pub fn would_change(rows: &[Row], action: ReportAction) -> Vec<i64> {
    rows.iter()
        .filter(|r| {
            let from = ReportStatus::parse(&r.status).unwrap_or(ReportStatus::Open);
            matches!(transition(from, action), Ok(Some(_)))
        })
        .map(|r| r.id)
        .collect()
}

/// How an event joins a report's `action_event_ids`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Link {
    /// None does.
    None,
    /// Appended always (`reportAction`).
    Append(i64),
    /// Appended unless it is the last one already.
    AppendOnce(i64),
}

/// What happens to a report's `action_note`, the note its reporter sees.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionNote<'a> {
    /// It stays.
    Keep,
    /// It becomes this one, or none.
    Set(Option<&'a str>),
}

/// What [`write()`] does to each report.
#[derive(Debug, Clone)]
pub struct Part<'a> {
    /// The change, which gives the new status and the activity.
    pub action: ReportAction,
    /// The event it is linked to.
    pub link: Link,
    /// The note to the reporter on the report.
    pub action_note: ActionNote<'a>,
    /// The activity's internal note.
    pub internal_note: Option<&'a str>,
    /// The activity's public note.
    pub public_note: Option<&'a str>,
    /// The activity's `meta`, already built by the meta rules.
    pub meta: Option<Value>,
    /// The `meta` on an appeal report.
    pub appeal_meta: Option<Value>,
    /// Automated.
    pub is_automated: bool,
    /// Who did it.
    pub created_by: &'a str,
    /// The schedule whose closure it is; the report leaves any other.
    pub schedule: Option<i64>,
}

/// The report rows' part of a transaction, timed in the debug log: from
/// before its candidates are read to its last write.
pub struct Timed(std::time::Instant);

impl Timed {
    /// It starts now.
    pub fn start() -> Self {
        tracing::debug!(event = "report_rows_started");
        Self(std::time::Instant::now())
    }

    /// It wrote `reports` rows and ends now.
    pub fn done(self, reports: usize) {
        let ms = u64::try_from(self.0.elapsed().as_millis()).unwrap_or(u64::MAX);
        tracing::debug!(event = "report_rows_written", reports, ms);
    }
}

/// Write `part` on `rows` at `now` (module docs). The caller holds their
/// locks and read them under it. A report whose status does not allow the
/// change is left out. Returns the ids changed, ascending.
///
/// # Errors
///
/// A database error, a notification's included.
pub async fn write(
    conn: &mut PgConnection,
    rows: &[Row],
    part: &Part<'_>,
    now: DateTime<Utc>,
) -> Result<Vec<i64>, sqlx::Error> {
    let mut changes: Vec<(&Row, Transition)> = rows
        .iter()
        .filter_map(|r| {
            let from = ReportStatus::parse(&r.status).unwrap_or(ReportStatus::Open);
            match transition(from, part.action) {
                Ok(Some(t)) => Some((r, t)),
                Ok(None) | Err(_) => None,
            }
        })
        .collect();
    changes.sort_unstable_by_key(|(r, _)| r.id);
    for batch in changes.chunks(BATCH) {
        write_batch(conn, batch, part, now).await?;
    }
    Ok(changes.iter().map(|(r, _)| r.id).collect())
}

/// Append the update of `action_event_ids` by `link` to `qb`.
fn push_link(qb: &mut QueryBuilder<'_, Postgres>, link: Link) {
    let id = match link {
        Link::None => return,
        Link::Append(id) | Link::AppendOnce(id) => id,
    };
    qb.push(", action_event_ids = ");
    if matches!(link, Link::AppendOnce(_)) {
        qb.push("CASE WHEN action_event_ids[array_upper(action_event_ids, 1)] = ")
            .push_bind(id)
            .push(" THEN action_event_ids ELSE ");
    }
    qb.push("coalesce(action_event_ids, '{}') || ")
        .push_bind(id)
        .push("::bigint");
    if matches!(link, Link::AppendOnce(_)) {
        qb.push(" END");
    }
}

/// One batch of [`write()`]; every change has the one target `part` gives.
async fn write_batch(
    conn: &mut PgConnection,
    batch: &[(&Row, Transition)],
    part: &Part<'_>,
    now: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    let Some((_, first)) = batch.first() else {
        return Ok(());
    };
    let ids: Vec<i64> = batch.iter().map(|(r, _)| r.id).collect();
    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new("UPDATE report SET status = ");
    qb.push_bind(first.to.as_str())
        .push(", updated_at = ")
        .push_bind(now);
    match closed_at_change(first.to, true) {
        ClosedAtChange::Set => {
            qb.push(", closed_at = ").push_bind(now);
        }
        ClosedAtChange::Clear => {
            qb.push(", closed_at = NULL");
        }
        ClosedAtChange::Keep => {}
    }
    qb.push(", closing_schedule_id = ").push_bind(part.schedule);
    push_link(&mut qb, part.link);
    if let ActionNote::Set(note) = part.action_note {
        qb.push(", action_note = ").push_bind(note);
    }
    qb.push(" WHERE id = ANY(").push_bind(ids.clone()).push(")");
    qb.build().execute(&mut *conn).await?;

    let previous: Vec<&str> = batch.iter().map(|(_, t)| t.from.as_str()).collect();
    let appeals: Vec<bool> = batch
        .iter()
        .map(|(r, _)| is_appeal(&r.report_type))
        .collect();
    let activities: Vec<ActivityRow> = sqlx::query_as(&format!(
        "INSERT INTO report_activity
             (report_id, activity_type, previous_status, internal_note, public_note, meta,
              is_automated, created_by, created_at, labeler_id)
         SELECT r.id, $4, u.previous, $5, $6,
                CASE WHEN u.appeal THEN $7::jsonb ELSE $8::jsonb END, $9, $10, $11, r.labeler_id
         FROM unnest($1::bigint[], $2::text[], $3::boolean[]) AS u(id, previous, appeal)
         JOIN report r ON r.id = u.id
         ORDER BY r.id
         RETURNING {ACTIVITY_COLUMNS}"
    ))
    .bind(&ids)
    .bind(&previous)
    .bind(&appeals)
    .bind(first.activity.as_str())
    .bind(part.internal_note)
    .bind(part.public_note)
    .bind(&part.appeal_meta)
    .bind(&part.meta)
    .bind(part.is_automated)
    .bind(part.created_by)
    .bind(now)
    .fetch_all(&mut *conn)
    .await?;
    // The reporters' notifications, in the same transaction.
    let were_pending: Vec<i64> = batch
        .iter()
        .filter(|(r, _)| r.closure_pending)
        .map(|(r, _)| r.id)
        .collect();
    // Only `reportAction` appends its own event always.
    let by_event = match part.link {
        Link::Append(id) => Some(id),
        Link::None | Link::AppendOnce(_) => None,
    };
    crate::model::inbox::producer::after_activities(conn, &activities, &were_pending, by_event)
        .await?;
    Ok(())
}
