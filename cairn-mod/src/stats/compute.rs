//! One stats computation and its guarded write
//! (Ozone's).
//!
//! **Snapshot.** A computation opens a `READ ONLY` transaction at
//! `REPEATABLE READ` whose first statement is `SELECT
//! date_trunc('milliseconds', clock_timestamp())`: that statement takes the
//! snapshot and its value is `computed_at` (T) for every row written. The
//! group enumeration, the existing-row read and the four queries all run in
//! that snapshot, in order (Ozone runs the four concurrently; a
//! deliberate divergence from Ozone). Day bounds are bound as `timestamptz`
//! built from the date in UTC, never through the session time zone, and
//! every duration is a difference of `extract(epoch …)` on `timestamptz`
//! (never a `::timestamp` cast).
//!
//! **Modes.** [`Mode::Today`] (the computer's non-forced run) writes nothing
//! when D is not T's UTC date (D has become yesterday, and only the
//! gated finalization writes it), and otherwise drops each group whose row
//! is younger than Ozone's 15-minute TTL. [`Mode::Finalize`] and
//! [`Mode::Refresh`] are forced: every group (or, for a refresh with queue
//! ids, `(id, null, null)` per listed id, queue or not).
//!
//! **Write.** One `READ COMMITTED` transaction per computation
//! upserts its rows de-duplicated by `group_key` and in ascending byte order
//! of it (sorted in Rust), each an insert or, for a row that exists (per
//! labeler), an update `… WHERE computed_at <= T`, so an older
//! computation
//! committing after a newer one leaves the newer row, and two stats writers
//! lock their common rows in one order. A row keeps its `id`. The
//! `finalized` mark is the one thing exclusive to finalization: only
//! [`Mode::Finalize`] writes `true`, every writer keeps an existing `true`
//! (`report_stat.finalized OR EXCLUDED.finalized`), and a finalization whose
//! rows lose to a newer refresh leaves the mark unset, so the next cycle
//! tries again. Row locks on `report_stat` are the only locks a stats writer
//! takes; no other path touches the table.

use std::collections::HashMap;
use std::time::Duration;

use chrono::{DateTime, NaiveDate, Utc};
use sqlx::{PgConnection, PgPool};

use super::groups::{Group, enumerate_groups_on};
use super::view::{Batched, Counts, StatKey, StatRow, resolve_group};

#[cfg(test)]
mod tests;

/// Ozone's `REPORT_STAT_LIVE_TTL`: a live row younger than this is not
/// recomputed by the computer.
pub const LIVE_TTL: Duration = Duration::from_secs(15 * 60);

/// What a computation computes and writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    /// The computer's computation of today: not forced.
    Today,
    /// The gated finalization of yesterday: forced; sets `finalized`.
    Finalize,
    /// `refreshStats`: forced; with queue ids, only those queue groups.
    Refresh {
        /// The listed queue ids (empty: every group).
        queue_ids: Vec<i32>,
    },
}

/// What one computation did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// The snapshot's `computed_at`.
    pub computed_at: DateTime<Utc>,
    /// Groups computed.
    pub computed: usize,
    /// Rows inserted or replaced (a row a newer one kept is not counted).
    pub written: u64,
    /// The aggregate row was among the rows written.
    pub aggregate_written: bool,
}

/// `[dayStart, dayEnd)` of `d` in UTC.
pub fn day_bounds(d: NaiveDate) -> (DateTime<Utc>, DateTime<Utc>) {
    let start = d.and_time(chrono::NaiveTime::MIN).and_utc();
    (start, start + chrono::TimeDelta::days(1))
}

const METRICS: [&str; 16] = [
    "inbound",
    "pending",
    "overdue",
    "met",
    "missed",
    "closed",
    "actioned",
    "acknowledged",
    "escalated",
    "label_n",
    "tag_n",
    "takedown_n",
    "aht_sum",
    "aht_n",
    "res_sum",
    "res_n",
];

/// The 16 metric columns, `given` ones from their expressions and the rest
/// zero.
fn metrics(given: &[(&str, &str)]) -> String {
    METRICS
        .iter()
        .map(|m| match given.iter().find(|(k, _)| k == m) {
            Some((_, e)) if m.ends_with("_sum") => format!("coalesce(({e}), 0)::float8 AS {m}"),
            Some((_, e)) => format!("({e})::bigint AS {m}"),
            None if m.ends_with("_sum") => format!("0::float8 AS {m}"),
            None => format!("0::bigint AS {m}"),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// The group columns of a query grouped by `()`, `(queue_id)`,
/// `(report_type)` and `(assigned_to)`.
const GROUP4: &str = "CASE WHEN GROUPING(r.queue_id) = 0 THEN 'queue'
          WHEN GROUPING(r.report_type) = 0 THEN 'reportType'
          WHEN GROUPING(r.assigned_to) = 0 THEN 'moderator'
          ELSE 'aggregate' END AS g_kind,
     CASE WHEN GROUPING(r.queue_id) = 0 THEN r.queue_id END AS g_queue,
     CASE WHEN GROUPING(r.report_type) = 0 THEN r.report_type END AS g_type,
     CASE WHEN GROUPING(r.assigned_to) = 0 THEN r.assigned_to END AS g_moderator";
const SETS4: &str = "GROUP BY GROUPING SETS ((), (r.queue_id), (r.report_type), (r.assigned_to))";

/// The same without the moderator set (pending).
const GROUP3: &str = "CASE WHEN GROUPING(r.queue_id) = 0 THEN 'queue'
          WHEN GROUPING(r.report_type) = 0 THEN 'reportType'
          ELSE 'aggregate' END AS g_kind,
     CASE WHEN GROUPING(r.queue_id) = 0 THEN r.queue_id END AS g_queue,
     CASE WHEN GROUPING(r.report_type) = 0 THEN r.report_type END AS g_type,
     NULL::text AS g_moderator";
const SETS3: &str = "GROUP BY GROUPING SETS ((), (r.queue_id), (r.report_type))";

#[derive(Debug, sqlx::FromRow)]
struct GroupedRow {
    g_kind: String,
    g_queue: Option<i32>,
    g_type: Option<String>,
    g_moderator: Option<String>,
    inbound: i64,
    pending: i64,
    overdue: i64,
    met: i64,
    missed: i64,
    closed: i64,
    actioned: i64,
    acknowledged: i64,
    escalated: i64,
    label_n: i64,
    tag_n: i64,
    takedown_n: i64,
    aht_sum: f64,
    aht_n: i64,
    res_sum: f64,
    res_n: i64,
}

impl GroupedRow {
    fn key(&self) -> Option<StatKey> {
        match self.g_kind.as_str() {
            "aggregate" => Some(StatKey::Aggregate),
            "queue" => self.g_queue.map(StatKey::Queue),
            "reportType" => self.g_type.clone().map(StatKey::ReportType),
            // The unassigned reports' set is no group.
            "moderator" => self.g_moderator.clone().map(StatKey::Moderator),
            _ => None,
        }
    }

    fn add_to(&self, c: &mut Counts) {
        c.inbound += self.inbound;
        c.pending += self.pending;
        c.closure_target_overdue += self.overdue;
        c.closure_target_met += self.met;
        c.closure_target_missed += self.missed;
        c.closed += self.closed;
        c.actioned += self.actioned;
        c.acknowledged += self.acknowledged;
        c.escalated += self.escalated;
        c.label_action += self.label_n;
        c.tag_action += self.tag_n;
        c.takedown_action += self.takedown_n;
        c.aht_duration_sec += self.aht_sum;
        c.aht_sample += self.aht_n;
        c.resolution_duration_sec += self.res_sum;
        c.resolution_sample += self.res_n;
    }
}

fn inbound_sql() -> String {
    format!(
        "SELECT {GROUP4}, {}
         FROM report r
         WHERE r.created_at >= $1 AND r.created_at < $2 AND NOT r.is_muted
           AND r.labeler_id = $3
         {SETS4}",
        metrics(&[("inbound", "count(*)")])
    )
}

/// Pending as of `$2`; for a past day (`$3`) reconstructed at `dayEnd`
/// (`$1`) from the transitions since.
fn pending_sql() -> String {
    format!(
        "WITH subsequent AS (
             SELECT DISTINCT ON (report_id) report_id, activity_type
             FROM report_activity
             WHERE created_at >= $1 AND activity_type IN ('closeActivity', 'reopenActivity')
             ORDER BY report_id, created_at, id
         ), candidates AS (
             SELECT id, queue_id, report_type, created_at, priority_target_minutes
             FROM report
             WHERE $3 AND status <> 'closed' AND NOT is_muted AND created_at < $1
               AND labeler_id = $4
             UNION ALL
             SELECT id, queue_id, report_type, created_at, priority_target_minutes
             FROM report
             WHERE $3 AND status = 'closed' AND closed_at >= $1 AND NOT is_muted
               AND created_at < $1 AND labeler_id = $4
         ), pending AS (
             SELECT c.queue_id, c.report_type, c.created_at, c.priority_target_minutes
             FROM candidates c
             LEFT JOIN subsequent t ON t.report_id = c.id
             WHERE t.activity_type IS DISTINCT FROM 'reopenActivity'
             UNION ALL
             SELECT queue_id, report_type, created_at, priority_target_minutes
             FROM report
             WHERE NOT $3 AND status <> 'closed' AND NOT is_muted AND labeler_id = $4
         )
         SELECT {GROUP3}, {}
         FROM pending r
         {SETS3}",
        metrics(&[
            ("pending", "count(*)"),
            (
                "overdue",
                "count(*) FILTER (WHERE r.priority_target_minutes > 0
                     AND extract(epoch FROM $2::timestamptz) - extract(epoch FROM r.created_at)
                         > r.priority_target_minutes::bigint * 60)"
            ),
        ])
    )
}

fn closures_sql() -> String {
    format!(
        "WITH closed AS (
             SELECT r.queue_id, r.report_type, r.assigned_to, r.created_at, r.assigned_at,
                    r.closed_at, r.priority_target_minutes,
                    CASE WHEN (SELECT a.meta ->> 'resolution'
                               FROM report_activity a
                               WHERE a.report_id = r.id AND a.activity_type = 'closeActivity'
                               ORDER BY a.created_at DESC, a.id DESC
                               LIMIT 1) = 'noAction' THEN NULL
                         ELSE r.action_event_ids[cardinality(r.action_event_ids)]
                    END AS action_event_id
             FROM report r
             WHERE r.closed_at >= $1 AND r.closed_at < $2 AND r.labeler_id = $3
         ), outcomes AS (
             SELECT c.*,
                    CASE me.action
                        WHEN 'modEventLabel' THEN 'label'
                        WHEN 'modEventTag' THEN 'tag'
                        WHEN 'modEventTakedown' THEN 'takedown'
                        ELSE 'acknowledged'
                    END AS outcome,
                    CASE WHEN c.assigned_at IS NOT NULL THEN
                        greatest(0, extract(epoch FROM c.closed_at)
                                    - extract(epoch FROM c.assigned_at))
                    END AS handling,
                    greatest(0, extract(epoch FROM c.closed_at)
                                - extract(epoch FROM c.created_at)) AS resolution,
                    CASE WHEN c.priority_target_minutes > 0 AND c.closed_at >= c.created_at THEN
                        extract(epoch FROM c.closed_at) - extract(epoch FROM c.created_at)
                            <= c.priority_target_minutes::bigint * 60
                    END AS target_met
             FROM closed c
             LEFT JOIN moderation_event me ON me.id = c.action_event_id
         )
         SELECT {GROUP4}, {}
         FROM outcomes r
         {SETS4}",
        metrics(&[
            ("closed", "count(*)"),
            ("met", "count(*) FILTER (WHERE r.target_met)"),
            ("missed", "count(*) FILTER (WHERE NOT r.target_met)"),
            (
                "actioned",
                "count(*) FILTER (WHERE r.outcome <> 'acknowledged')"
            ),
            (
                "acknowledged",
                "count(*) FILTER (WHERE r.outcome = 'acknowledged')"
            ),
            ("label_n", "count(*) FILTER (WHERE r.outcome = 'label')"),
            ("tag_n", "count(*) FILTER (WHERE r.outcome = 'tag')"),
            (
                "takedown_n",
                "count(*) FILTER (WHERE r.outcome = 'takedown')"
            ),
            ("aht_sum", "sum(r.handling)"),
            ("aht_n", "count(r.handling)"),
            ("res_sum", "sum(r.resolution)"),
            ("res_n", "count(*)"),
        ])
    )
}

fn escalations_sql() -> String {
    format!(
        "SELECT {GROUP4}, {}
         FROM report_activity ra
         JOIN report r ON r.id = ra.report_id
         WHERE ra.activity_type = 'escalationActivity'
           AND ra.created_at >= $1 AND ra.created_at < $2 AND r.labeler_id = $3
         {SETS4}",
        metrics(&[("escalated", "count(*)")])
    )
}

fn merge(into: &mut Batched, rows: &[GroupedRow]) {
    for r in rows {
        if let Some(k) = r.key() {
            r.add_to(into.entry(k).or_default());
        }
    }
}

/// The four queries for `d` over labeler `labeler_id`'s reports
/// in the caller's snapshot, whose `computed_at` is `t`
/// (`computeBatchedStats`).
///
/// # Errors
///
/// A database error.
pub async fn batched(
    conn: &mut PgConnection,
    labeler_id: i64,
    d: NaiveDate,
    t: DateTime<Utc>,
) -> Result<Batched, sqlx::Error> {
    let (start, end) = day_bounds(d);
    let past = d < t.date_naive();
    let pending_as_of = if past { end } else { t };
    let mut out: Batched = HashMap::new();
    let inbound: Vec<GroupedRow> = sqlx::query_as(&inbound_sql())
        .bind(start)
        .bind(end)
        .bind(labeler_id)
        .fetch_all(&mut *conn)
        .await?;
    merge(&mut out, &inbound);
    let pending: Vec<GroupedRow> = sqlx::query_as(&pending_sql())
        .bind(end)
        .bind(pending_as_of)
        .bind(past)
        .bind(labeler_id)
        .fetch_all(&mut *conn)
        .await?;
    merge(&mut out, &pending);
    let closures: Vec<GroupedRow> = sqlx::query_as(&closures_sql())
        .bind(start)
        .bind(end)
        .bind(labeler_id)
        .fetch_all(&mut *conn)
        .await?;
    merge(&mut out, &closures);
    let escalations: Vec<GroupedRow> = sqlx::query_as(&escalations_sql())
        .bind(start)
        .bind(end)
        .bind(labeler_id)
        .fetch_all(&mut *conn)
        .await?;
    merge(&mut out, &escalations);
    Ok(out)
}

/// The groups `mode` computes for `d` in the snapshot whose time is `t`:
/// `None` when a non-forced computation must write nothing (D is not T's
/// date).
async fn groups_for(
    conn: &mut PgConnection,
    labeler_id: i64,
    d: NaiveDate,
    t: DateTime<Utc>,
    mode: &Mode,
) -> Result<Option<Vec<Group>>, sqlx::Error> {
    match mode {
        Mode::Today => {
            if d != t.date_naive() {
                return Ok(None);
            }
            let existing: Vec<(String, DateTime<Utc>)> = sqlx::query_as(
                "SELECT group_key, computed_at FROM report_stat
                 WHERE date = $1 AND labeler_id = $2",
            )
            .bind(d)
            .bind(labeler_id)
            .fetch_all(&mut *conn)
            .await?;
            let fresh: HashMap<String, DateTime<Utc>> = existing.into_iter().collect();
            let ttl = chrono::TimeDelta::from_std(LIVE_TTL).expect("ttl");
            let all = enumerate_groups_on(conn, labeler_id).await?;
            Ok(Some(
                all.into_iter()
                    .filter(|g| fresh.get(&g.key()).is_none_or(|c| t - *c >= ttl))
                    .collect(),
            ))
        }
        Mode::Finalize => Ok(Some(enumerate_groups_on(conn, labeler_id).await?)),
        Mode::Refresh { queue_ids } if queue_ids.is_empty() => {
            Ok(Some(enumerate_groups_on(conn, labeler_id).await?))
        }
        Mode::Refresh { queue_ids } => Ok(Some(
            queue_ids
                .iter()
                .map(|id| Group {
                    queue_id: Some(*id),
                    ..Group::aggregate()
                })
                .collect(),
        )),
    }
}

/// Compute labeler `labeler_id`'s rows of `d` under `mode` in one snapshot:
/// the snapshot's `computed_at` and the rows (none when there is nothing to
/// write).
///
/// # Errors
///
/// A database error.
pub async fn compute_rows(
    pool: &PgPool,
    labeler_id: i64,
    d: NaiveDate,
    mode: &Mode,
) -> Result<(DateTime<Utc>, Vec<StatRow>), sqlx::Error> {
    let mut tx = crate::db::begin(pool).await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    let t: DateTime<Utc> =
        sqlx::query_scalar("SELECT date_trunc('milliseconds', clock_timestamp())")
            .fetch_one(&mut *tx)
            .await?;
    let Some(groups) = groups_for(&mut tx, labeler_id, d, t, mode).await? else {
        tx.commit().await?;
        return Ok((t, Vec::new()));
    };
    if groups.is_empty() {
        tx.commit().await?;
        return Ok((t, Vec::new()));
    }
    let b = batched(&mut tx, labeler_id, d, t).await?;
    tx.commit().await?;
    let rows = groups
        .into_iter()
        .map(|g| {
            let s = resolve_group(&g, &b);
            StatRow::new(d, g, &s, t)
        })
        .collect();
    Ok((t, rows))
}

/// One computation of labeler `labeler_id`'s `d` under `mode`: compute,
/// then write.
///
/// # Errors
///
/// A database error.
pub async fn compute_date(
    pool: &PgPool,
    labeler_id: i64,
    d: NaiveDate,
    mode: &Mode,
) -> Result<Outcome, sqlx::Error> {
    let (t, rows) = compute_rows(pool, labeler_id, d, mode).await?;
    let computed = rows.len();
    let (written, aggregate_written) =
        write_rows(pool, labeler_id, rows, *mode == Mode::Finalize).await?;
    Ok(Outcome {
        computed_at: t,
        computed,
        written,
        aggregate_written,
    })
}

/// A row's insert; a row that exists already (any uniqueness: the old
/// `(date, group_key)` or the per-labeler `(labeler_id, date, group_key)`)
/// is left to [`UPDATE`].
const INSERT: &str = "INSERT INTO report_stat
     (date, group_key, queue_id, moderator_did, report_types,
      inbound_count, pending_count, closure_target_overdue_count, closure_target_met_count,
      closure_target_missed_count, closed_count, actioned_count, acknowledged_count,
      escalated_count, label_action_count, tag_action_count, takedown_action_count,
      aht_sample_count, resolution_sample_count, aht_duration_sec, resolution_duration_sec,
      action_rate, avg_handling_time_sec, avg_resolution_time_sec, computed_at, finalized,
      labeler_id)
     VALUES ($1, $2, $3, $4, $5,
             $6::int, $7::int, $8::int, $9::int, $10::int, $11::int, $12::int, $13::int,
             $14::int, $15::int, $16::int, $17::int, $18::int, $19::int, $20, $21,
             $22::int, $23::int, $24::int, $25, $26, $27)
     ON CONFLICT DO NOTHING";

/// The existing row's replacement, kept only when it is not newer
/// (`computed_at <= T`); an existing `finalized` stays.
const UPDATE: &str = "UPDATE report_stat SET
         queue_id = $3,
         moderator_did = $4,
         report_types = $5,
         inbound_count = $6::int,
         pending_count = $7::int,
         closure_target_overdue_count = $8::int,
         closure_target_met_count = $9::int,
         closure_target_missed_count = $10::int,
         closed_count = $11::int,
         actioned_count = $12::int,
         acknowledged_count = $13::int,
         escalated_count = $14::int,
         label_action_count = $15::int,
         tag_action_count = $16::int,
         takedown_action_count = $17::int,
         aht_sample_count = $18::int,
         resolution_sample_count = $19::int,
         aht_duration_sec = $20,
         resolution_duration_sec = $21,
         action_rate = $22::int,
         avg_handling_time_sec = $23::int,
         avg_resolution_time_sec = $24::int,
         computed_at = $25,
         finalized = finalized OR $26
     WHERE date = $1 AND group_key = $2 AND labeler_id = $27 AND computed_at <= $25";

/// Write labeler `labeler_id`'s `rows` in one `READ COMMITTED` transaction,
/// de-duplicated by `group_key` and in ascending byte order of it;
/// `finalized` only from the gated finalization. Each row is an insert, or
/// when the row exists the guarded update (the per-labeler key is
/// never named as a conflict target). Returns the rows written and
/// whether the aggregate row was one of them.
///
/// # Errors
///
/// A database error.
pub async fn write_rows(
    pool: &PgPool,
    labeler_id: i64,
    mut rows: Vec<StatRow>,
    finalized: bool,
) -> Result<(u64, bool), sqlx::Error> {
    if rows.is_empty() {
        return Ok((0, false));
    }
    // `String`'s order is byte order: never a collation's.
    rows.sort_by_cached_key(|r| r.group.key());
    rows.dedup_by(|a, b| a.group.key() == b.group.key());
    let aggregate = Group::aggregate().key();
    let mut tx = crate::db::begin(pool).await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(&mut *tx)
        .await?;
    let mut written = 0;
    let mut aggregate_written = false;
    for r in &rows {
        let key = r.group.key();
        let mut n = 0;
        for sql in [INSERT, UPDATE] {
            n = sqlx::query(sql)
                .bind(r.date)
                .bind(&key)
                .bind(r.group.queue_id)
                .bind(&r.group.moderator_did)
                .bind(&r.group.report_types)
                .bind(r.inbound_count)
                .bind(r.pending_count)
                .bind(r.closure_target_overdue_count)
                .bind(r.closure_target_met_count)
                .bind(r.closure_target_missed_count)
                .bind(r.closed_count)
                .bind(r.actioned_count)
                .bind(r.acknowledged_count)
                .bind(r.escalated_count)
                .bind(r.label_action_count)
                .bind(r.tag_action_count)
                .bind(r.takedown_action_count)
                .bind(r.aht_sample_count)
                .bind(r.resolution_sample_count)
                .bind(r.aht_duration_sec)
                .bind(r.resolution_duration_sec)
                .bind(r.action_rate)
                .bind(r.avg_handling_time_sec)
                .bind(r.avg_resolution_time_sec)
                .bind(r.computed_at)
                .bind(finalized)
                .bind(labeler_id)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            if n > 0 {
                break;
            }
        }
        written += n;
        if n > 0 && key == aggregate {
            aggregate_written = true;
        }
    }
    tx.commit().await?;
    Ok((written, aggregate_written))
}
