//! The data transaction's closing writes, each its own step so the caller
//! runs them in order: strikes recomputed, tracked accounts, the undefined
//! label values, the `service_state` cursors and markers, and the
//! sequences.
//!
//! None of them is counted as a table of the plan pass: strikes are
//! recomputed on the target alone (their differences from Ozone are items
//! of a reason the passes do not compare), and the rest derive from rows
//! already counted.

use serde_json::{Value, json};

use super::super::items::DataItem;
use super::super::read::ozone_time;
use super::super::refusal::Refusal;
use super::{Ctx, Out};
use crate::model::labeler::PRIMARY;

/// DIDs per strike-recompute page.
const PAGE: i64 = 1000;

/// The item reason of a recomputed strike row that differs from Ozone's.
pub const STRIKE_DIFF: &str = "strike_recompute_diff";

/// Recompute every strike-carrying DID's `account_strike` row from the
/// imported events (write pass only), and name each that differs from the
/// source's row. Returns the DIDs recomputed.
///
/// # Errors
///
/// A failed read or write.
pub async fn strikes(ctx: &mut Ctx<'_>, out: &mut Out<'_>) -> Result<u64, Refusal> {
    if !out.writing() {
        return Ok(0);
    }
    let s = ctx.s;
    let mut after = String::new();
    let mut total = 0_u64;
    loop {
        let dids: Vec<String> = {
            let conn = out.conn()?.expect("the write pass");
            sqlx::query_scalar(
                "SELECT DISTINCT subject_did FROM moderation_event
                 WHERE labeler_id = $1 AND strike_count <> 0 AND subject_did > $2
                 ORDER BY subject_did LIMIT $3",
            )
            .bind(PRIMARY)
            .bind(&after)
            .bind(PAGE)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| Refusal::target(&e))?
        };
        let Some(last) = dids.last().cloned() else {
            break;
        };
        let mine: Vec<(String, i64, i64)> = {
            let conn = out.conn()?.expect("the write pass");
            for did in &dids {
                crate::model::strikes::recompute(&mut *conn, PRIMARY, did, s)
                    .await
                    .map_err(|e| Refusal::target(&e))?;
            }
            sqlx::query_as(
                "SELECT did, active_strike_count, total_strike_count FROM account_strike
                 WHERE labeler_id = $1 AND did = ANY($2)",
            )
            .bind(PRIMARY)
            .bind(&dids)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| Refusal::target(&e))?
        };
        let theirs: Vec<(String, Option<i64>, Option<i64>)> =
            if ctx.shape.has_table("account_strike") {
                sqlx::query_as(
                    "SELECT did::text, \"activeStrikeCount\"::bigint, \"totalStrikeCount\"::bigint
                     FROM account_strike WHERE did = ANY($1)",
                )
                .bind(&dids)
                .fetch_all(&mut *ctx.src)
                .await
                .map_err(|e| Refusal::source_read(&e, "account_strike"))?
            } else {
                Vec::new()
            };
        let mut items = Vec::new();
        for did in &dids {
            let m = mine.iter().find(|(d, _, _)| d == did);
            let t = theirs.iter().find(|(d, _, _)| d == did);
            let a = m.map(|(_, a, t)| (*a, *t));
            let b = t.map(|(_, a, t)| (a.unwrap_or(0), t.unwrap_or(0)));
            if a != b {
                items.push(DataItem::noted(
                    "account_strike",
                    did,
                    STRIKE_DIFF,
                    json!({
                        "cairn": a.map(|(a, t)| json!({"active": a, "total": t})),
                        "ozone": b.map(|(a, t)| json!({"active": a, "total": t})),
                    }),
                ));
            }
        }
        out.items(items).await?;
        total += dids.len() as u64;
        after = last;
    }
    Ok(total)
}

/// The reports whose current closure an imported schedule made, linked to it
/// (write pass only): the latest `closeActivity`, by id, names the schedule
/// and its scheduling event, on the same account (Ozone's match). A schedule
/// that was cancelled or failed is left out, or its reports would look
/// pending for good. Returns the reports linked.
///
/// # Errors
///
/// A failed write.
pub async fn scheduled_closures(out: &mut Out<'_>) -> Result<u64, Refusal> {
    let Some(conn) = out.conn()? else {
        return Ok(0);
    };
    let done = sqlx::query(
        "UPDATE report r SET closing_schedule_id = s.id
         FROM scheduled_action s
         WHERE s.labeler_id = $1 AND s.report_event_id IS NOT NULL
           AND s.status IN ('pending', 'executed')
           AND r.labeler_id = $1 AND r.did = s.did AND r.status = 'closed'
           AND (SELECT a.meta ->> 'scheduledActionId' = s.id::text
                       AND a.meta ->> 'actionEventId' = s.report_event_id::text
                FROM report_activity a
                WHERE a.report_id = r.id AND a.activity_type = 'closeActivity'
                ORDER BY a.id DESC LIMIT 1)",
    )
    .bind(PRIMARY)
    .execute(conn)
    .await
    .map_err(|e| Refusal::target(&e))?;
    Ok(done.rows_affected())
}

/// Every DID that is a subject of an imported event, status, report or
/// outbox row, tracked (write pass only). Returns the rows added.
///
/// # Errors
///
/// A failed write.
pub async fn tracked_accounts(out: &mut Out<'_>) -> Result<u64, Refusal> {
    let Some(conn) = out.conn()? else {
        return Ok(0);
    };
    let n = sqlx::query(
        "INSERT INTO tracked_account (did)
         SELECT subject_did FROM moderation_event
         UNION SELECT did FROM moderation_subject_status
         UNION SELECT did FROM report
         UNION SELECT did FROM enforcement_outbox
         ON CONFLICT DO NOTHING",
    )
    .execute(conn)
    .await
    .map_err(|e| Refusal::target(&e))?
    .rows_affected();
    Ok(n)
}

/// The applied label values no imported definition names and that are not
/// `!` system values, each with its label count: from the source in the
/// plan pass, from the written rows in the write pass (the same rows). When
/// any exists, labeler 1 gets `undefined_values = 'allow'` (write pass),
/// and each value its item.
///
/// # Errors
///
/// A failed read or write.
pub async fn undefined_values(
    ctx: &mut Ctx<'_>,
    out: &mut Out<'_>,
    defined: &[String],
) -> Result<Vec<(String, i64)>, Refusal> {
    let found: Vec<(String, i64)> = match out.conn()? {
        Some(conn) => sqlx::query_as(
            "WITH vals AS (
                 SELECT val AS v, 1 AS l FROM label
                 UNION ALL
                 SELECT unnest(create_label_vals), 0 FROM moderation_event
             )
             SELECT v, sum(l)::bigint FROM vals
             WHERE NOT (v = ANY($1)) AND v NOT LIKE '!%'
             GROUP BY v ORDER BY v",
        )
        .bind(defined)
        .fetch_all(conn)
        .await
        .map_err(|e| Refusal::target(&e))?,
        None => {
            let labels = if ctx.shape.has_table("label") {
                "SELECT val::text AS v, 1 AS l FROM label WHERE src = $2"
            } else {
                "SELECT NULL::text AS v, 0 AS l WHERE $2::text IS NULL AND false"
            };
            let events = if ctx.shape.has_column("moderation_event", "createLabelVals") {
                "SELECT regexp_split_to_table(\"createLabelVals\"::text, ' '), 0
                 FROM moderation_event WHERE \"createLabelVals\" IS NOT NULL"
            } else {
                "SELECT NULL::text, 0 WHERE false"
            };
            let sql = format!(
                "WITH vals AS ({labels} UNION ALL {events})
                 SELECT v, sum(l)::bigint FROM vals
                 WHERE v <> '' AND NOT (v = ANY($1)) AND v NOT LIKE '!%'
                 GROUP BY v ORDER BY v"
            );
            sqlx::query_as(&sql)
                .bind(defined)
                .bind(&ctx.service_did)
                .fetch_all(&mut *ctx.src)
                .await
                .map_err(|e| Refusal::source_read(&e, "label"))?
        }
    };
    if !found.is_empty()
        && let Some(conn) = out.conn()?
    {
        sqlx::query("UPDATE labeler SET undefined_values = 'allow' WHERE id = $1")
            .bind(PRIMARY)
            .execute(conn)
            .await
            .map_err(|e| Refusal::target(&e))?;
    }
    let items = found
        .iter()
        .map(|(v, n)| {
            DataItem::noted(
                "label",
                v,
                "undefined_value_in_history",
                json!({"labels": n}),
            )
        })
        .collect();
    out.items(items).await?;
    Ok(found)
}

/// Ozone's job and firehose cursors, read from the source.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Cursors {
    /// `job_cursor['queue_router']`: the router's last event id (`0` for a
    /// null or missing cursor).
    pub router_event_id: i64,
    /// `job_cursor['strike_expiry']`, as a time.
    pub strike_expiry: Option<chrono::DateTime<chrono::Utc>>,
    /// `firehose_cursor['verification']` (`None`: start live).
    pub verification: Option<i64>,
}

/// Read the cursors from the source.
///
/// # Errors
///
/// A failed read.
pub async fn read_cursors(ctx: &mut Ctx<'_>) -> Result<Cursors, Refusal> {
    let mut c = Cursors::default();
    if ctx.shape.has_table("job_cursor") {
        let rows: Vec<(String, Option<String>)> =
            sqlx::query_as("SELECT job::text, cursor::text FROM job_cursor")
                .fetch_all(&mut *ctx.src)
                .await
                .map_err(|e| Refusal::source_read(&e, "job_cursor"))?;
        for (job, cursor) in rows {
            match job.as_str() {
                "queue_router" => {
                    c.router_event_id = cursor
                        .as_deref()
                        .and_then(|v| v.trim().parse().ok())
                        .unwrap_or(0);
                }
                "strike_expiry" => c.strike_expiry = cursor.as_deref().and_then(ozone_time),
                _ => {}
            }
        }
    }
    if ctx.shape.has_table("firehose_cursor") {
        let v: Option<Option<String>> = sqlx::query_scalar(
            "SELECT cursor::text FROM firehose_cursor WHERE service = 'verification'",
        )
        .fetch_optional(&mut *ctx.src)
        .await
        .map_err(|e| Refusal::source_read(&e, "firehose_cursor"))?;
        c.verification = v
            .flatten()
            .and_then(|s| s.trim().parse::<i64>().ok())
            .filter(|n| *n != 0);
    }
    Ok(c)
}

async fn put(conn: &mut sqlx::PgConnection, key: &str, value: Value) -> Result<(), Refusal> {
    sqlx::query(
        "INSERT INTO service_state (key, value, updated_at)
         VALUES ($1, $2, clock_timestamp())
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at",
    )
    .bind(key)
    .bind(value)
    .execute(conn)
    .await
    .map_err(|e| Refusal::target(&e))?;
    Ok(())
}

/// The `service_state` cursors and markers (write pass only): the
/// router's, the strike expiry's and the verification listener's cursors
/// from Ozone's, the relay writer's from the start, and the first-start
/// backfills marked done, since the import wrote what they would.
///
/// # Errors
///
/// A failed write.
pub async fn service_state(out: &mut Out<'_>, c: &Cursors) -> Result<(), Refusal> {
    let Some(conn) = out.conn()? else {
        return Ok(());
    };
    put(
        conn,
        "report_router_cursor",
        json!({"event_id": c.router_event_id}),
    )
    .await?;
    put(
        conn,
        crate::workers::strike_expiry::CURSOR_KEY,
        c.strike_expiry.map_or(Value::Null, |t| {
            Value::String(t.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
        }),
    )
    .await?;
    if let Some(v) = c.verification {
        put(conn, crate::verification::store::CURSOR_KEY, json!(v)).await?;
    }
    put(
        conn,
        crate::workers::hosting_events::CURSOR_KEY,
        json!({"id": 0, "held": []}),
    )
    .await?;
    put(
        conn,
        crate::db::audit::MOD_TOOL_BACKFILL_KEY,
        json!({"done": true}),
    )
    .await?;
    put(
        conn,
        crate::db::audit::PER_LABELER_KEY,
        json!({"done": true}),
    )
    .await?;
    put(conn, crate::model::labeler::BACKFILLED_KEY, json!(true)).await?;
    put(
        conn,
        crate::model::labeler::import::MEMBERS_IMPORTED_KEY,
        json!(true),
    )
    .await?;
    // The imported reports have opened no post yet: the server's worker goes
    // through them from the start.
    crate::model::opened::restart_backfill(conn)
        .await
        .map_err(|e| Refusal::target(&e))?;
    Ok(())
}

/// The tables whose ids the import keeps, so whose sequences follow them.
pub const SETVAL_TABLES: [&str; 17] = [
    "moderation_event",
    "moderation_subject_status",
    "label",
    "report",
    "report_queue",
    "report_activity",
    "moderator_assignment",
    "scheduled_action",
    "communication_template",
    "setting",
    "set_detail",
    "set_value",
    "safelink_rule",
    "safelink_event",
    "inbox_notification",
    "expiring_tag",
    "report_stat",
];

/// Each kept-id table's sequence set to its highest id (or to 1, not yet
/// called, when empty), write pass only, once every table is written.
///
/// # Errors
///
/// A failed write.
pub async fn setvals(out: &mut Out<'_>) -> Result<(), Refusal> {
    let Some(conn) = out.conn()? else {
        return Ok(());
    };
    for t in SETVAL_TABLES {
        sqlx::query(&format!(
            "SELECT setval(pg_get_serial_sequence('{t}', 'id'), coalesce(max(id), 1),
                           max(id) IS NOT NULL)
             FROM {t}"
        ))
        .execute(&mut *conn)
        .await
        .map_err(|e| Refusal::target(&e))?;
    }
    Ok(())
}
