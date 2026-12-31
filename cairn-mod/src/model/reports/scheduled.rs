//! The reports a scheduled takedown closes (`reportAction` on
//! `scheduleAction`), from the scheduling to what becomes of it. Only the
//! account's own reports, never an appeal.
//!
//! - [`close`]: made with the schedule. The reports close, linked to the
//!   scheduling event and to the schedule
//!   (`report.closing_schedule_id`). For their reporters they stay pending
//!   ([`super::closing::PENDING_CLOSURE`]).
//! - [`executed`]: the takedown happened. Its id joins each report, and the
//!   reporters are told now.
//! - [`reopen`]: the schedule was cancelled or failed. The reports open again
//!   for review, with a note that says why; the reporters, who never saw them
//!   resolved, hear nothing.
//!
//! A report that anyone reopened in between has left the schedule, and none
//! of these touches it, closed again or not.

use chrono::{DateTime, Utc};
use serde_json::{Map, Value};
use sqlx::PgConnection;

use super::action::{ReportActionSpec, check_ids, tool_ref};
use super::closing::{self, ActionNote, Among, BATCH, Link, Part, Row, Scope, Target, row_columns};
use super::{
    APPEAL_REASONS, ActivityType, ReportAction, event_activity_metadata, linked_activity_meta,
};
use crate::db::{OrderedTx, TxError};
use crate::error::{Error, XrpcError};
use crate::model::events::mod_tool;
use crate::model::subject::Subject;

/// The schedule that closes reports.
#[derive(Debug, Clone, Copy)]
pub struct Schedule<'a> {
    /// The labeler.
    pub labeler_id: i64,
    /// The account.
    pub account: &'a Subject,
    /// The `scheduled_action` row.
    pub id: i64,
    /// Its `scheduleTakedownEvent`.
    pub event_id: i64,
    /// The request's `modTool`.
    pub mod_tool: Option<&'a Value>,
    /// Who scheduled it.
    pub by: &'a str,
}

/// Close `spec`'s reports for `s`, in the transaction that writes `s`, which
/// holds the chain-tip lock. Returns how many.
///
/// # Errors
///
/// The `ids` errors (`400 InvalidRequest`), or `500`; the caller rolls back.
pub async fn close(
    tx: &mut OrderedTx,
    s: &Schedule<'_>,
    spec: &ReportActionSpec,
) -> Result<usize, XrpcError> {
    let db = |e: sqlx::Error| Error::from(e).to_xrpc();
    let target = Target {
        ids: spec.ids.clone(),
        types: spec.types.clone(),
        all: spec.all,
        excluded_types: APPEAL_REASONS.map(str::to_owned).to_vec(),
        ..Target::new(
            s.labeler_id,
            s.account.did(),
            Scope::Exact(s.account.report_key()),
        )
    };
    sqlx::query("UPDATE scheduled_action SET report_event_id = $2 WHERE id = $1")
        .bind(s.id)
        .bind(s.event_id)
        .execute(tx.conn())
        .await
        .map_err(db)?;
    let candidates = closing::ids_of(
        &closing::matching(tx.conn(), &target, Among::Any)
            .await
            .map_err(db)?,
    );
    tx.lock_report_rows(&candidates)
        .await
        .map_err(crate::intake::tx_error)?;
    let rows = closing::matching(tx.conn(), &target, Among::Ids(&candidates))
        .await
        .map_err(db)?;
    check_ids(spec, &rows)?;
    let now = tx.report_now().await.map_err(db)?;
    let mut meta = linked_activity_meta(
        ActivityType::Close,
        s.mod_tool.and_then(tool_ref),
        s.event_id,
    );
    if let Some(m) = &mut meta {
        m["scheduledActionId"] = s.id.into();
    }
    let note = spec.note.as_deref();
    let closed = closing::write(
        tx.conn(),
        &rows,
        &Part {
            action: ReportAction::Activity(ActivityType::Close),
            link: Link::Append(s.event_id),
            action_note: ActionNote::Set(note),
            internal_note: None,
            public_note: note,
            appeal_meta: meta.clone(),
            meta,
            is_automated: spec.is_automated,
            created_by: s.by,
            schedule: Some(s.id),
        },
        now,
    )
    .await
    .map_err(db)?;
    Ok(closed.len())
}

/// The reports whose current closure is schedule `id`'s, ascending.
///
/// # Errors
///
/// A database error.
pub async fn closed_by(conn: &mut PgConnection, id: i64) -> Result<Vec<i64>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT id FROM report WHERE closing_schedule_id = $1 AND status = 'closed' ORDER BY id",
    )
    .bind(id)
    .fetch_all(conn)
    .await
}

/// Schedule `id` ran as takedown `event_id`, and is marked so: link the
/// reports it closed, of the locked `among`, at `now`, and tell their
/// reporters. `closed_at` stays the scheduling's. Returns how many.
///
/// # Errors
///
/// A database error.
pub async fn executed(
    conn: &mut PgConnection,
    id: i64,
    among: &[i64],
    event_id: i64,
    now: DateTime<Utc>,
) -> Result<usize, sqlx::Error> {
    let mut linked = 0;
    for batch in among.chunks(BATCH) {
        let ids: Vec<i64> = sqlx::query_scalar(
            "UPDATE report SET action_event_ids = coalesce(action_event_ids, '{}') || $3::bigint,
                    updated_at = $4
             WHERE id = ANY($2) AND closing_schedule_id = $1 AND status = 'closed'
             RETURNING id",
        )
        .bind(id)
        .bind(batch)
        .bind(event_id)
        .bind(now)
        .fetch_all(&mut *conn)
        .await?;
        if ids.is_empty() {
            continue;
        }
        let closures: Vec<(i64, i64)> = sqlx::query_as(
            "SELECT report_id, max(id) FROM report_activity
             WHERE report_id = ANY($1) AND activity_type = 'closeActivity'
             GROUP BY report_id ORDER BY report_id",
        )
        .bind(&ids)
        .fetch_all(&mut *conn)
        .await?;
        crate::model::inbox::producer::after_execution(conn, &closures, now).await?;
        linked += ids.len();
    }
    Ok(linked)
}

/// A schedule that closed reports and will not run.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Undone {
    /// The `scheduled_action` row.
    pub id: i64,
    /// Its `scheduleTakedownEvent`.
    pub report_event_id: i64,
    /// Its `modTool`.
    pub mod_tool: Option<Vec<u8>>,
}

/// Why it will not run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why<'a> {
    /// Cancelled, with this comment.
    Cancelled(Option<&'a str>),
    /// Failed, for this reason.
    Failed(&'a str),
}

impl Why<'_> {
    /// The internal note on each report (Ozone's text).
    fn note(self, event_id: i64) -> String {
        let (what, reason) = match self {
            Self::Cancelled(c) => ("Scheduled takedown cancelled", c.unwrap_or_default()),
            Self::Failed(r) => ("Scheduled takedown failed", r),
        };
        let first = if reason.is_empty() {
            format!("{what}.")
        } else {
            format!("{what}: {reason}")
        };
        format!(
            "{first}\nThis report was reopened for review. Check the account's current status and \
             retry or reschedule if appropriate.\nOriginal scheduling event: {event_id}."
        )
    }
}

#[derive(sqlx::FromRow)]
struct Closed {
    #[sqlx(flatten)]
    row: Row,
    closing_schedule_id: i64,
}

/// Open again, by `by`, the reports whose current closure is one of
/// `schedules`', in the transaction that settles them, which holds the
/// chain-tip lock and the schedules' rows. Returns how many.
///
/// # Errors
///
/// A lock-order or database error; the caller rolls back, and the schedule
/// stays as it was.
pub async fn reopen(
    tx: &mut OrderedTx,
    schedules: &[Undone],
    why: Why<'_>,
    by: &str,
) -> Result<usize, TxError> {
    let mut candidates = Vec::new();
    for s in schedules {
        candidates.extend(closed_by(tx.conn(), s.id).await?);
    }
    if candidates.is_empty() {
        return Ok(0);
    }
    tx.lock_report_rows(&candidates).await?;
    let ids: Vec<i64> = schedules.iter().map(|s| s.id).collect();
    let closed: Vec<Closed> = sqlx::query_as(&format!(
        "SELECT {}, r.closing_schedule_id FROM report r
         WHERE r.id = ANY($1) AND r.closing_schedule_id = ANY($2) AND r.status = 'closed'
         ORDER BY r.id",
        row_columns()
    ))
    .bind(&candidates)
    .bind(&ids)
    .fetch_all(tx.conn())
    .await?;
    let now = tx.report_now().await?;
    let mut reopened = 0;
    for s in schedules {
        let rows: Vec<Row> = closed
            .iter()
            .filter(|c| c.closing_schedule_id == s.id)
            .map(|c| c.row.clone())
            .collect();
        let tool = s.mod_tool.as_deref().and_then(mod_tool::decode);
        let mut meta: Map<String, Value> =
            event_activity_metadata(tool.as_ref().and_then(tool_ref)).unwrap_or_default();
        meta.insert("scheduledActionId".into(), s.id.into());
        meta.insert("schedulingEventId".into(), s.report_event_id.into());
        if let Why::Failed(reason) = why {
            meta.insert("failureReason".into(), reason.into());
        }
        let meta = Some(Value::Object(meta));
        let note = why.note(s.report_event_id);
        let part = Part {
            action: ReportAction::Activity(ActivityType::Reopen),
            link: Link::None,
            action_note: ActionNote::Keep,
            internal_note: Some(&note),
            public_note: None,
            appeal_meta: meta.clone(),
            meta,
            is_automated: true,
            created_by: by,
            schedule: None,
        };
        reopened += closing::write(tx.conn(), &rows, &part, now).await?.len();
    }
    Ok(reopened)
}
