//! The report rows' writes shared by every report-layer path: a status
//! change on a locked report and the activity row.
//!
//! Callers lock the report row first (`OrderedTx::lock_report_rows`) and
//! stamp every time with the transaction's report clock
//! (`OrderedTx::report_now`).

use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::PgConnection;

use super::closing::PENDING_CLOSURE;
use super::{
    ActivityType, ClosedAtChange, ReportStatus, Transition, check_no_nul, closed_at_change,
};
use crate::error::{Error, XrpcError};
use crate::model::labeler::umbrae_gate;
use crate::xrpc::report::views::{ACTIVITY_COLUMNS, ActivityRow};

/// The SQL test, on `report r`, for a report a bulk close may take
/// (`closeReports`, and `reportAction`'s `all`/`types` on a closing event):
/// not `closed`, `assigned` or `escalated`, and no permanent claim
/// (Ozone's `protectActiveReview`).
pub const BULK_ELIGIBLE: &str = "r.status NOT IN ('closed', 'assigned', 'escalated') \
     AND NOT EXISTS (SELECT 1 FROM moderator_assignment ma \
                     WHERE ma.report_id = r.id AND ma.end_at IS NULL)";

/// A locked report's current state.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct ReportState {
    /// The report id.
    pub id: i64,
    /// Its report event.
    pub event_id: i64,
    /// The stored status.
    pub status: String,
    /// The reason.
    pub report_type: String,
    /// The subject DID.
    pub did: String,
    /// A queue id, or `-1`.
    pub queue_id: i32,
    /// Its labeler.
    pub labeler_id: i64,
    /// The schedule that made its current closure.
    pub closing_schedule_id: Option<i64>,
    /// That schedule has not taken effect ([`PENDING_CLOSURE`]).
    pub closure_pending: bool,
}

impl ReportState {
    /// The status, parsed (the CHECK constraint keeps it valid).
    pub fn status(&self) -> ReportStatus {
        ReportStatus::parse(&self.status).unwrap_or(ReportStatus::Open)
    }
}

/// The state of report `id` (read under the caller's lock).
///
/// # Errors
///
/// A database error.
pub async fn report_state(
    conn: &mut PgConnection,
    id: i64,
) -> Result<Option<ReportState>, sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT r.id, r.event_id, r.status, r.report_type, r.did, r.queue_id, r.labeler_id,
                r.closing_schedule_id, {PENDING_CLOSURE} AS closure_pending
         FROM report r WHERE r.id = $1"
    ))
    .bind(id)
    .fetch_optional(conn)
    .await
}

/// The report id and subject DID for a `reportId` or an `eventId` in labeler
/// `labeler_id`'s case space, read without a lock (neither ever changes).
/// Another labeler's report is `None`, as a missing one.
///
/// # Errors
///
/// A database error.
pub async fn find_report(
    conn: &mut PgConnection,
    labeler_id: i64,
    by: ReportRef,
) -> Result<Option<(i64, String)>, sqlx::Error> {
    let (sql, key) = match by {
        ReportRef::Id(id) => (
            "SELECT id, did FROM report WHERE id = $1 AND labeler_id = $2",
            id,
        ),
        ReportRef::Event(ev) => (
            "SELECT id, did FROM report WHERE event_id = $1 AND labeler_id = $2",
            ev,
        ),
    };
    sqlx::query_as(sql)
        .bind(key)
        .bind(labeler_id)
        .fetch_optional(conn)
        .await
}

/// The check of the notes a caller puts on activities of labeler
/// `labeler_id`, `(field, note)`: no U+0000, and on a public labeler no
/// Umbrae post named, since its moderators read them through their PDS (an
/// Umbrae labeler's notes are its own).
///
/// # Errors
///
/// `400 InvalidRequest`, `400 UmbraePostUriInText`, or `500`.
pub async fn check_notes(
    pool: &sqlx::PgPool,
    labeler_id: i64,
    notes: &[(&'static str, Option<&str>)],
) -> Result<(), XrpcError> {
    for (field, note) in notes {
        if let Some(n) = note {
            check_no_nul(field, n)?;
        }
    }
    if umbrae_gate::check_public_text(notes.iter().filter_map(|(_, n)| *n)).is_ok() {
        return Ok(());
    }
    let db = |e: sqlx::Error| Error::from(e).to_xrpc();
    let mut c = pool.acquire().await.map_err(db)?;
    match umbrae_gate::umbrae_id_of(&mut c, labeler_id)
        .await
        .map_err(db)?
    {
        Some(_) => Ok(()),
        None => Err(umbrae_gate::umbrae_uri_in_text()),
    }
}

/// How a caller names a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportRef {
    /// `reportId`.
    Id(i64),
    /// `eventId`: the report materialized from that event.
    Event(i64),
}

/// Write `t` on report `id`: `status`, `updated_at = now`, `closed_at` by
/// [`closed_at_change`] (`by_event` for a `reportAction`), and no schedule:
/// a closure undone or made by hand is no schedule's.
///
/// # Errors
///
/// A database error.
pub async fn apply_transition(
    conn: &mut PgConnection,
    id: i64,
    t: &Transition,
    now: DateTime<Utc>,
    by_event: bool,
) -> Result<(), sqlx::Error> {
    let closed = match closed_at_change(t.to, by_event) {
        ClosedAtChange::Set => "$3",
        ClosedAtChange::Clear => "NULL",
        ClosedAtChange::Keep => "closed_at",
    };
    sqlx::query(&format!(
        "UPDATE report SET status = $2, updated_at = $3, closed_at = {closed},
                closing_schedule_id = NULL WHERE id = $1"
    ))
    .bind(id)
    .bind(t.to.as_str())
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

/// An activity row to write.
#[derive(Debug, Clone, PartialEq)]
pub struct NewActivity<'a> {
    /// The report.
    pub report_id: i64,
    /// Its type.
    pub activity: ActivityType,
    /// The status before (null for a note).
    pub previous_status: Option<ReportStatus>,
    /// The internal note.
    pub internal_note: Option<&'a str>,
    /// The public note.
    pub public_note: Option<&'a str>,
    /// The `meta` (already built by the meta rules).
    pub meta: Option<Value>,
    /// Automated.
    pub is_automated: bool,
    /// The creator.
    pub created_by: &'a str,
    /// The transaction's report time.
    pub created_at: DateTime<Utc>,
    /// The report was closed by a schedule that had not taken effect, as
    /// read under its lock before the change
    /// ([`ReportState::closure_pending`]): its reporter never saw it
    /// resolved, so a reopening tells them nothing.
    pub closure_was_pending: bool,
}

/// Insert `a` and return the stored row. A `closeActivity` or
/// `reopenActivity` also writes its reporter notification, in the same
/// transaction (every closing and reopening path of the
/// report layer comes through here).
///
/// # Errors
///
/// A database error, the notification's included.
pub async fn insert_activity(
    conn: &mut PgConnection,
    a: &NewActivity<'_>,
) -> Result<ActivityRow, sqlx::Error> {
    let row: ActivityRow = sqlx::query_as(&format!(
        "INSERT INTO report_activity
             (report_id, activity_type, previous_status, internal_note, public_note, meta,
              is_automated, created_by, created_at, labeler_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9,
                 (SELECT labeler_id FROM report WHERE id = $1))
         RETURNING {ACTIVITY_COLUMNS}"
    ))
    .bind(a.report_id)
    .bind(a.activity.as_str())
    .bind(a.previous_status.map(ReportStatus::as_str))
    .bind(a.internal_note)
    .bind(a.public_note)
    .bind(&a.meta)
    .bind(a.is_automated)
    .bind(a.created_by)
    .bind(a.created_at)
    .fetch_one(&mut *conn)
    .await?;
    let was: &[i64] = if a.closure_was_pending {
        &[a.report_id]
    } else {
        &[]
    };
    crate::model::inbox::producer::after_activity(conn, &row, was).await?;
    Ok(row)
}
