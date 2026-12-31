//! Reading `report_stat` (Ozone's):
//! a group's row for today, a group's rows by `(computed_at, id)` keyset,
//! and today's queue rows. "Today" is the UTC date of `clock_timestamp()`
//! read in the query. `finalized` is never read.
//!
//! [`breakdown`] alone reads `report`: a group's reports by reason, counted
//! when asked.

use chrono::{DateTime, NaiveDate, Utc};
use sqlx::PgPool;

use super::compute::day_bounds;
use super::groups::Group;
use super::view::StatRow;

/// The value columns, every count cast to `bigint`.
const COLUMNS: &str = "s.id, s.date, s.queue_id, s.moderator_did, s.report_types,
     s.inbound_count::bigint, s.pending_count::bigint, s.closure_target_overdue_count::bigint,
     s.closure_target_met_count::bigint, s.closure_target_missed_count::bigint,
     s.closed_count::bigint, s.actioned_count::bigint, s.acknowledged_count::bigint,
     s.escalated_count::bigint, s.label_action_count::bigint, s.tag_action_count::bigint,
     s.takedown_action_count::bigint, s.aht_duration_sec, s.aht_sample_count::bigint,
     s.resolution_duration_sec, s.resolution_sample_count::bigint, s.action_rate::bigint,
     s.avg_handling_time_sec::bigint, s.avg_resolution_time_sec::bigint, s.computed_at";

/// Today's UTC date on the database clock.
pub const TODAY: &str = "(clock_timestamp() AT TIME ZONE 'UTC')::date";

/// One stored row with its id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    /// `id`.
    pub id: i64,
    /// The row.
    pub row: StatRow,
}

fn from_row(r: &sqlx::postgres::PgRow) -> Result<Stored, sqlx::Error> {
    use sqlx::Row;
    let g = |i: usize| -> Result<Option<i64>, sqlx::Error> { r.try_get(i) };
    Ok(Stored {
        id: r.try_get(0)?,
        row: StatRow {
            date: r.try_get(1)?,
            group: Group {
                queue_id: r.try_get(2)?,
                moderator_did: r.try_get(3)?,
                report_types: r.try_get(4)?,
            },
            inbound_count: g(5)?,
            pending_count: g(6)?,
            closure_target_overdue_count: g(7)?,
            closure_target_met_count: g(8)?,
            closure_target_missed_count: g(9)?,
            closed_count: g(10)?,
            actioned_count: g(11)?,
            acknowledged_count: g(12)?,
            escalated_count: g(13)?,
            label_action_count: g(14)?,
            tag_action_count: g(15)?,
            takedown_action_count: g(16)?,
            aht_duration_sec: g(17)?,
            aht_sample_count: g(18)?,
            resolution_duration_sec: g(19)?,
            resolution_sample_count: g(20)?,
            action_rate: g(21)?,
            avg_handling_time_sec: g(22)?,
            avg_resolution_time_sec: g(23)?,
            computed_at: r.try_get(24)?,
        },
    })
}

/// Today's UTC date on the database clock.
///
/// # Errors
///
/// A database error.
pub async fn today(pool: &PgPool) -> Result<NaiveDate, sqlx::Error> {
    sqlx::query_scalar(&format!("SELECT {TODAY}"))
        .fetch_one(pool)
        .await
}

/// Labeler `labeler_id`'s row of `group` for today (`getLiveStats`;
/// every read below is one labeler's).
///
/// # Errors
///
/// A database error.
pub async fn live(
    pool: &PgPool,
    labeler_id: i64,
    group: &Group,
) -> Result<Option<StatRow>, sqlx::Error> {
    let row = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM report_stat s
         WHERE s.group_key = $1 AND s.date = {TODAY} AND s.labeler_id = $2"
    ))
    .bind(group.key())
    .bind(labeler_id)
    .fetch_optional(pool)
    .await?;
    row.map(|r| from_row(&r).map(|s| s.row)).transpose()
}

/// Labeler `labeler_id`'s row of `group` for `date`.
///
/// # Errors
///
/// A database error.
pub async fn on_date(
    pool: &PgPool,
    labeler_id: i64,
    group: &Group,
    date: NaiveDate,
) -> Result<Option<StatRow>, sqlx::Error> {
    let row = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM report_stat s
         WHERE s.group_key = $1 AND s.date = $2 AND s.labeler_id = $3"
    ))
    .bind(group.key())
    .bind(date)
    .bind(labeler_id)
    .fetch_optional(pool)
    .await?;
    row.map(|r| from_row(&r).map(|s| s.row)).transpose()
}

/// A page of `getHistoricalStats`.
#[derive(Debug, Clone, Default)]
pub struct HistoryQuery {
    /// Inclusive first date.
    pub start: Option<NaiveDate>,
    /// Inclusive last date.
    pub end: Option<NaiveDate>,
    /// Rows after this `(computed_at, id)` in descending order.
    pub after: Option<(DateTime<Utc>, i64)>,
    /// 1..=100.
    pub limit: i64,
}

/// `group`'s rows for `q`, ordered by `(computed_at, id)` descending.
///
/// # Errors
///
/// A database error.
pub async fn history(
    pool: &PgPool,
    labeler_id: i64,
    group: &Group,
    q: &HistoryQuery,
) -> Result<Vec<Stored>, sqlx::Error> {
    let (after_t, after_id) = q.after.map_or((None, None), |(t, i)| (Some(t), Some(i)));
    let rows = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM report_stat s
         WHERE s.group_key = $1 AND s.labeler_id = $7
           AND ($2::date IS NULL OR s.date >= $2)
           AND ($3::date IS NULL OR s.date <= $3)
           AND ($4::timestamptz IS NULL OR (s.computed_at, s.id) < ($4, $5))
         ORDER BY s.computed_at DESC, s.id DESC
         LIMIT $6"
    ))
    .bind(group.key())
    .bind(q.start)
    .bind(q.end)
    .bind(after_t)
    .bind(after_id)
    .bind(q.limit)
    .bind(labeler_id)
    .fetch_all(pool)
    .await?;
    rows.iter().map(from_row).collect()
}

/// Every group's rows for dates in `[start, end]` whose key is in `keys`,
/// ordered by date (the UI's windows).
///
/// # Errors
///
/// A database error.
pub async fn range(
    pool: &PgPool,
    labeler_id: i64,
    keys: &[String],
    start: NaiveDate,
    end: NaiveDate,
) -> Result<Vec<StatRow>, sqlx::Error> {
    let rows = sqlx::query(&format!(
        "SELECT {COLUMNS}, s.group_key FROM report_stat s
         WHERE s.group_key = ANY($1) AND s.date >= $2 AND s.date <= $3 AND s.labeler_id = $4
         ORDER BY s.date, s.id"
    ))
    .bind(keys)
    .bind(start)
    .bind(end)
    .bind(labeler_id)
    .fetch_all(pool)
    .await?;
    rows.iter().map(|r| from_row(r).map(|s| s.row)).collect()
}

/// Today's rows of the queue groups `(id, null, null)` for `ids`, in one
/// query (`listQueues`).
///
/// # Errors
///
/// A database error.
pub async fn queues_today(
    pool: &PgPool,
    labeler_id: i64,
    ids: &[i32],
) -> Result<Vec<StatRow>, sqlx::Error> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let keys: Vec<String> = ids
        .iter()
        .map(|id| {
            Group {
                queue_id: Some(*id),
                ..Group::aggregate()
            }
            .key()
        })
        .collect();
    let rows = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM report_stat s
         WHERE s.group_key = ANY($1) AND s.date = {TODAY} AND s.labeler_id = $2"
    ))
    .bind(keys)
    .bind(labeler_id)
    .fetch_all(pool)
    .await?;
    rows.iter().map(|r| from_row(r).map(|s| s.row)).collect()
}

/// Whether labeler `labeler_id` has the queue `id`, not deleted.
///
/// # Errors
///
/// A database error.
pub async fn queue_exists(pool: &PgPool, labeler_id: i64, id: i32) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM report_queue
                        WHERE id = $1 AND labeler_id = $2 AND deleted_at IS NULL)",
    )
    .bind(id)
    .bind(labeler_id)
    .fetch_one(pool)
    .await
}

/// Labeler `labeler_id`'s live queue `id`: its name and the reasons it takes.
///
/// # Errors
///
/// A database error.
pub async fn queue(
    pool: &PgPool,
    labeler_id: i64,
    id: i32,
) -> Result<Option<(String, Vec<String>)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT name, report_types FROM report_queue
         WHERE id = $1 AND labeler_id = $2 AND deleted_at IS NULL",
    )
    .bind(id)
    .bind(labeler_id)
    .fetch_optional(pool)
    .await
}

/// What [`breakdown`] counts.
#[derive(Debug, Clone, Copy)]
pub struct BreakdownQuery<'a> {
    /// The group: its reports' current queue, assignee or reasons.
    pub group: &'a Group,
    /// The queues whose reports are left out.
    pub hidden: &'a [i32],
    /// The first UTC day.
    pub start: NaiveDate,
    /// The last UTC day, inclusive.
    pub end: NaiveDate,
}

/// Labeler `labeler_id`'s unmuted reports received in `q`'s days, in any
/// status, counted by reason: the most first, then by reason.
///
/// # Errors
///
/// A database error.
pub async fn breakdown(
    pool: &PgPool,
    labeler_id: i64,
    q: &BreakdownQuery<'_>,
) -> Result<Vec<(String, i64)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT r.report_type, count(*) FROM report r
         WHERE r.labeler_id = $1 AND NOT r.is_muted
           AND r.created_at >= $2 AND r.created_at < $3
           AND NOT (r.queue_id = ANY($4))
           AND ($5::int IS NULL OR r.queue_id = $5)
           AND ($6::text IS NULL OR r.assigned_to = $6)
           AND ($7::text[] IS NULL OR r.report_type = ANY($7))
         GROUP BY r.report_type
         ORDER BY count(*) DESC, r.report_type",
    )
    .bind(labeler_id)
    .bind(day_bounds(q.start).0)
    .bind(day_bounds(q.end).1)
    .bind(q.hidden)
    .bind(q.group.queue_id)
    .bind(q.group.moderator_did.as_deref())
    .bind(q.group.report_types.as_deref())
    .fetch_all(pool)
    .await
}
