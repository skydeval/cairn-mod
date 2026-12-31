//! `tools.ozone.queue.deleteQueue`, `tools.ozone.report.reassignQueue` and
//! `tools.ozone.queue.routeReports`.
//!
//! - `deleteQueue` (moderator+, `401`): `migrateToQueueId` equal to
//!   `queueId` is `400 InvalidRequest` (a deliberate divergence from
//!   Ozone); both queues
//!   are locked in ascending id and must be live (`400 QueueNotFound`) and
//!   visible (`400 QueueNotFound`). The queue's non-closed reports move to
//!   the target (`queued_at = now`) or to `-1` (`queued_at` null), status
//!   unchanged, in batches of at most [`BATCH`] committed separately, each
//!   re-locking and re-checking both queues; the last batch moves every
//!   non-closed report still there and soft-deletes the queue in the same
//!   transaction. Not atomic (a deliberate divergence from Ozone).
//! - `reassignQueue` (`cases.triage`): the target is `-1` or a live, enabled
//!   queue (`400 QueueNotFound`, `400 QueueDisabled`); under the report's
//!   lock, `400 ReportNotFound`, `400 ReportClosed`, `400
//!   AlreadyInTargetQueue`; `open → queued` into a queue, `queued → open`
//!   to `-1`; one `queueActivity` (`comment`, `meta {fromQueueId,
//!   toQueueId}`). The answer is `{report}` with `actions`.
//! - `routeReports` (moderator+, `401`): `startReportId ≤ endReportId`
//!   (`400 InvalidRequest`), at most 5000 ids (`400 OutOfRange`); up to 10
//!   batches of 500 committed separately, each re-reading the enabled
//!   queues, re-resolving every non-closed `-1` report in the range, and
//!   writing routing notes; no `queueActivity`. Not atomic.
//!
//! Each batch reads its own report clock after its locks.

#[cfg(test)]
mod tests;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;
use sqlx::PgPool;

use super::reads::{member, triage_member};
use super::views::{report_by_id, report_view};
#[cfg(test)]
use crate::auth::roles::Role;
use crate::auth::roles::{Grants, Permission, require};
use crate::db::OrderedTx;
use crate::error::{Error, XrpcError};
use crate::intake::tx_error;
use crate::model::events::mod_tool;
use crate::model::opened::Reader;
use crate::model::queues::QueueAccess;
use crate::model::reports::router::{
    enabled_queues, insert_routing_note, load_account_tags, parse_mod_tool, resolve_assignment,
};
use crate::model::reports::store::{NewActivity, insert_activity, report_state};
use crate::model::reports::{ActivityType, ReportStatus, check_no_nul};
use crate::xrpc::AppState;
use crate::xrpc::input::{DEFAULT_JSON_LIMIT, read_json};

/// `tools.ozone.queue.deleteQueue`.
pub const DELETE_QUEUE: &str = "tools.ozone.queue.deleteQueue";
/// `tools.ozone.report.reassignQueue`.
pub const REASSIGN_QUEUE: &str = "tools.ozone.report.reassignQueue";
/// `tools.ozone.queue.routeReports`.
pub const ROUTE_REPORTS: &str = "tools.ozone.queue.routeReports";

/// The most reports one batch moves.
pub const BATCH: i64 = 500;
/// The most ids one `routeReports` covers.
pub const MAX_ROUTE: i64 = 5000;

fn db(e: sqlx::Error) -> XrpcError {
    Error::from(e).to_xrpc()
}

async fn finish<T>(tx: OrderedTx, r: Result<T, XrpcError>) -> Result<T, XrpcError> {
    match r {
        Ok(v) => {
            tx.commit().await.map_err(db)?;
            Ok(v)
        }
        Err(e) => {
            let _ = tx.rollback().await;
            Err(e)
        }
    }
}

// ---------------------------------------------------------------------------
// deleteQueue
// ---------------------------------------------------------------------------

/// One `deleteQueue` batch: lock and check both queues, move up to `BATCH`
/// non-closed reports above `after` (all of them when `last`), and
/// soft-delete on the last. Returns the ids moved.
async fn delete_batch(
    pool: &PgPool,
    labeler_id: i64,
    queue_id: i32,
    target: Option<i32>,
    access: &QueueAccess,
    after: i64,
    last: bool,
) -> Result<Vec<i64>, XrpcError> {
    let mut tx = OrderedTx::begin(pool).await.map_err(db)?;
    let r = async {
        let mut ids = vec![queue_id];
        ids.extend(target);
        tx.lock_queue_rows(&ids).await.map_err(tx_error)?;
        // Another labeler's queue is missing here.
        let live: Vec<i32> = sqlx::query_scalar(
            "SELECT id FROM report_queue
             WHERE id = ANY($1) AND deleted_at IS NULL AND labeler_id = $2",
        )
        .bind(&ids)
        .bind(labeler_id)
        .fetch_all(tx.conn())
        .await
        .map_err(db)?;
        if !live.contains(&queue_id) {
            return Err(XrpcError::bad_request(
                "QueueNotFound",
                format!("Queue with id {queue_id} does not exist"),
            ));
        }
        if let Some(t) = target
            && !live.contains(&t)
        {
            return Err(XrpcError::bad_request(
                "QueueNotFound",
                format!("Target queue with id {t} does not exist"),
            ));
        }
        for id in &ids {
            access.assert_queue(*id)?;
        }
        let mut sql = "SELECT id FROM report WHERE queue_id = $1 AND status <> 'closed' \
                       AND id > $2 ORDER BY id"
            .to_owned();
        if !last {
            sql.push_str(&format!(" LIMIT {BATCH}"));
        }
        let reports: Vec<i64> = sqlx::query_scalar(&sql)
            .bind(queue_id)
            .bind(after)
            .fetch_all(tx.conn())
            .await
            .map_err(db)?;
        tx.lock_report_rows(&reports).await.map_err(tx_error)?;
        let now = tx.report_now().await.map_err(db)?;
        let moved: Vec<i64> = sqlx::query_scalar(
            "UPDATE report SET queue_id = $2, queued_at = $3, updated_at = $4
             WHERE id = ANY($1) AND queue_id = $5 AND status <> 'closed'
             RETURNING id",
        )
        .bind(&reports)
        .bind(target.unwrap_or(-1))
        .bind(target.map(|_| now))
        .bind(now)
        .bind(queue_id)
        .fetch_all(tx.conn())
        .await
        .map_err(db)?;
        if last {
            sqlx::query("UPDATE report_queue SET deleted_at = $2 WHERE id = $1")
                .bind(queue_id)
                .bind(now)
                .execute(tx.conn())
                .await
                .map_err(db)?;
        }
        let mut moved = moved;
        moved.sort_unstable();
        Ok(moved)
    }
    .await;
    finish(tx, r).await
}

/// Delete queue `queue_id` of labeler `labeler_id`, moving its reports to
/// `target` (also its), for a caller `did` with `role`. Returns the number
/// of reports moved.
///
/// # Errors
///
/// The refusals of the module docs, or `500`; earlier batches stay
/// committed.
pub async fn delete_queue_as(
    pool: &PgPool,
    labeler_id: i64,
    queue_id: i32,
    target: Option<i32>,
    did: &str,
    role: impl Into<Grants>,
) -> Result<usize, XrpcError> {
    let role = require(Some(role.into()), Permission::ReportsManage)?;
    if target == Some(queue_id) {
        return Err(XrpcError::invalid_request(
            "migrateToQueueId must differ from queueId",
        ));
    }
    let access = QueueAccess::for_caller(pool, did, role).await.map_err(db)?;
    let mut moved = 0;
    let mut after = 0;
    loop {
        let ids = delete_batch(pool, labeler_id, queue_id, target, &access, after, false).await?;
        if (ids.len() as i64) < BATCH {
            // The last batch: every non-closed report still in the queue
            // (including any routed in since) and the soft-delete, together.
            let rest = delete_batch(pool, labeler_id, queue_id, target, &access, 0, true).await?;
            return Ok(moved + ids.len() + rest.len());
        }
        moved += ids.len();
        after = ids.last().copied().unwrap_or(after);
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeleteInput {
    queue_id: i32,
    #[serde(default)]
    migrate_to_queue_id: Option<i32>,
}

/// `POST /xrpc/tools.ozone.queue.deleteQueue`.
pub async fn delete_queue(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let (did, role) = match member(&st, &headers, DELETE_QUEUE).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let input: DeleteInput = match read_json(&body, DEFAULT_JSON_LIMIT) {
        Ok(i) => i,
        Err(e) => return e.into_response(),
    };
    match delete_queue_as(
        &st.pool,
        st.origin.labeler_id,
        input.queue_id,
        input.migrate_to_queue_id,
        &did,
        role,
    )
    .await
    {
        Ok(n) => axum::Json(json!({"deleted": true, "reportsMigrated": n})).into_response(),
        Err(e) => e.into_response(),
    }
}

// ---------------------------------------------------------------------------
// reassignQueue
// ---------------------------------------------------------------------------

/// Move report `report_id` of labeler `labeler_id` to `to` (`-1` for none,
/// else one of its queues) by `created_by`.
///
/// # Errors
///
/// The refusals of the module docs, or `500`; nothing is written.
pub async fn reassign_as(
    pool: &PgPool,
    labeler_id: i64,
    report_id: i64,
    to: i32,
    comment: Option<&str>,
    created_by: &str,
) -> Result<(), XrpcError> {
    if let Some(c) = comment {
        check_no_nul("comment", c)?;
    }
    if to != -1 {
        let q: Option<bool> = sqlx::query_scalar(
            "SELECT enabled FROM report_queue
             WHERE id = $1 AND deleted_at IS NULL AND labeler_id = $2",
        )
        .bind(to)
        .bind(labeler_id)
        .fetch_optional(pool)
        .await
        .map_err(db)?;
        match q {
            None => {
                return Err(XrpcError::bad_request(
                    "QueueNotFound",
                    format!("Queue {to} not found"),
                ));
            }
            Some(false) => {
                return Err(XrpcError::bad_request(
                    "QueueDisabled",
                    format!("Queue {to} is disabled"),
                ));
            }
            Some(true) => {}
        }
    }
    let mut tx = OrderedTx::begin(pool).await.map_err(db)?;
    let r = async {
        tx.lock_report_rows(&[report_id]).await.map_err(tx_error)?;
        let state = report_state(tx.conn(), report_id)
            .await
            .map_err(db)?
            .filter(|s| s.labeler_id == labeler_id)
            .ok_or_else(|| {
                XrpcError::bad_request("ReportNotFound", format!("Report {report_id} not found"))
            })?;
        let from = state.status();
        if from == ReportStatus::Closed {
            return Err(XrpcError::bad_request(
                "ReportClosed",
                format!("Report {report_id} is closed and cannot be reassigned"),
            ));
        }
        if state.queue_id == to {
            return Err(XrpcError::bad_request(
                "AlreadyInTargetQueue",
                format!("Report {report_id} is already in queue {to}"),
            ));
        }
        let next = match (to, from) {
            (t, ReportStatus::Open) if t != -1 => ReportStatus::Queued,
            (-1, ReportStatus::Queued) => ReportStatus::Open,
            _ => from,
        };
        let now = tx.report_now().await.map_err(db)?;
        sqlx::query(
            "UPDATE report SET queue_id = $2, queued_at = $3, updated_at = $4, status = $5
             WHERE id = $1",
        )
        .bind(report_id)
        .bind(to)
        .bind((to != -1).then_some(now))
        .bind(now)
        .bind(next.as_str())
        .execute(tx.conn())
        .await
        .map_err(db)?;
        insert_activity(
            tx.conn(),
            &NewActivity {
                report_id,
                activity: ActivityType::Queue,
                previous_status: Some(from),
                internal_note: comment,
                public_note: None,
                meta: Some(json!({"fromQueueId": state.queue_id, "toQueueId": to})),
                is_automated: false,
                created_by,
                created_at: now,
                // Neither reopens a closed report.
                closure_was_pending: false,
            },
        )
        .await
        .map_err(db)?;
        Ok(())
    }
    .await;
    finish(tx, r).await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReassignInput {
    report_id: i64,
    queue_id: i32,
    #[serde(default)]
    comment: Option<String>,
}

/// `POST /xrpc/tools.ozone.report.reassignQueue`.
pub async fn reassign_queue(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (did, role) = match triage_member(&st, &headers, REASSIGN_QUEUE).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let input: ReassignInput = match read_json(&body, DEFAULT_JSON_LIMIT) {
        Ok(i) => i,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = reassign_as(
        &st.pool,
        st.origin.labeler_id,
        input.report_id,
        input.queue_id,
        input.comment.as_deref(),
        &did,
    )
    .await
    {
        return e.into_response();
    }
    let r = async {
        let row = report_by_id(&st.pool, st.origin.labeler_id, input.report_id)
            .await?
            .ok_or_else(XrpcError::internal)?;
        let privacy = crate::auth::privacy::Privacy::of(Some(role));
        Ok::<_, Error>(
            json!({"report": report_view(&st, Reader::Member(&did), &row, Some(privacy)).await?}),
        )
    }
    .await;
    match r {
        Ok(v) => axum::Json(v).into_response(),
        Err(e) => e.into_response(),
    }
}

// ---------------------------------------------------------------------------
// routeReports
// ---------------------------------------------------------------------------

#[derive(Debug, sqlx::FromRow)]
struct RouteRow {
    id: i64,
    status: String,
    report_type: String,
    #[sqlx(flatten)]
    key: crate::model::subject::ReportKey,
    reporter_did: String,
    mod_tool: Option<Vec<u8>>,
    mod_tool_json: Option<serde_json::Value>,
}

/// What `routeReports` did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Routed {
    /// Reports routed to a queue.
    pub assigned: usize,
    /// Reports left unmatched.
    pub unmatched: usize,
}

async fn route_batch(
    pool: &PgPool,
    labeler_id: i64,
    start: i64,
    end: i64,
    service_did: &str,
) -> Result<(Routed, Option<i64>), XrpcError> {
    let mut tx = OrderedTx::begin(pool).await.map_err(db)?;
    let r = async {
        let ids: Vec<i64> = sqlx::query_scalar(
            "SELECT id FROM report WHERE id >= $1 AND id <= $2 AND status <> 'closed'
               AND queue_id = -1 AND labeler_id = $4 ORDER BY id LIMIT $3",
        )
        .bind(start)
        .bind(end)
        .bind(BATCH)
        .bind(labeler_id)
        .fetch_all(tx.conn())
        .await
        .map_err(db)?;
        let Some(&last) = ids.last() else {
            return Ok((Routed::default(), None));
        };
        tx.lock_report_rows(&ids).await.map_err(tx_error)?;
        let rows: Vec<RouteRow> = sqlx::query_as(
            "SELECT r.id, r.status, r.report_type, r.did, r.record_path, r.convo_id,
                    r.subject_message_id, r.reporter_did, e.mod_tool, e.mod_tool_json
             FROM report r JOIN moderation_event e ON e.id = r.event_id
             WHERE r.id = ANY($1) AND r.status <> 'closed' AND r.queue_id = -1
             ORDER BY r.id",
        )
        .bind(&ids)
        .fetch_all(tx.conn())
        .await
        .map_err(db)?;
        let now = tx.report_now().await.map_err(db)?;
        let queues = enabled_queues(tx.conn(), labeler_id).await.map_err(db)?;
        let dids: Vec<&str> = rows
            .iter()
            .flat_map(|r| [r.key.did(), r.reporter_did.as_str()])
            .collect();
        let tags = load_account_tags(tx.conn(), labeler_id, &queues, &dids)
            .await
            .map_err(db)?;
        let none = Vec::new();
        let mut out = Routed::default();
        // Every report re-resolved is re-stamped with the
        // priority settings read once for the batch.
        let priorities = crate::model::settings::priority_pair(tx.conn(), labeler_id, service_did)
            .await
            .map_err(db)?;
        for r in &rows {
            let level = priorities.resolve(&r.report_type);
            sqlx::query(
                "UPDATE report SET priority_level = $2, priority_score = $3,
                                   priority_target_minutes = $4
                 WHERE id = $1",
            )
            .bind(r.id)
            .bind(level.map(|l| l.id.clone()))
            .bind(level.map(|l| l.score))
            .bind(level.map(|l| l.target_minutes))
            .execute(tx.conn())
            .await
            .map_err(db)?;
            // The kind of the stored report, in Ozone's router order.
            let subject = r.key.to_subject();
            let collection = crate::model::subject::sql::record_collection(&subject);
            let tool = mod_tool::view(r.mod_tool.as_deref(), r.mod_tool_json.as_ref());
            let routing = parse_mod_tool(tool.as_ref());
            let a = resolve_assignment(
                r.key.kind().queue_name(),
                collection,
                &r.report_type,
                &queues,
                routing.queue_id,
                tags.get(&r.reporter_did).unwrap_or(&none),
                tags.get(r.key.did()).unwrap_or(&none),
            );
            if a.queued() {
                let status = if r.status == "open" {
                    "queued"
                } else {
                    r.status.as_str()
                };
                sqlx::query(
                    "UPDATE report SET queue_id = $2, queued_at = $3, updated_at = $3, status = $4
                     WHERE id = $1",
                )
                .bind(r.id)
                .bind(a.queue_id)
                .bind(now)
                .bind(status)
                .execute(tx.conn())
                .await
                .map_err(db)?;
                if let Some(note) = &a.routing_note {
                    insert_routing_note(tx.conn(), r.id, note, now, service_did)
                        .await
                        .map_err(db)?;
                }
                out.assigned += 1;
            } else {
                sqlx::query(
                    "UPDATE report SET queue_id = -1, queued_at = NULL, updated_at = $2
                     WHERE id = $1",
                )
                .bind(r.id)
                .bind(now)
                .execute(tx.conn())
                .await
                .map_err(db)?;
                out.unmatched += 1;
            }
        }
        Ok((out, Some(last)))
    }
    .await;
    finish(tx, r).await
}

/// Re-route labeler `labeler_id`'s unmatched, non-closed reports with ids in
/// `start..=end` into its own queues, routing notes written by
/// `service_did`, for a caller with `role`.
///
/// # Errors
///
/// The refusals of the module docs, or `500`; earlier batches stay
/// committed.
pub async fn route_reports_as(
    pool: &PgPool,
    labeler_id: i64,
    start: i64,
    end: i64,
    role: impl Into<Grants>,
    service_did: &str,
) -> Result<Routed, XrpcError> {
    require(Some(role.into()), Permission::ReportsManage)?;
    if start > end {
        return Err(XrpcError::invalid_request(
            "startReportId must be less than or equal to endReportId",
        ));
    }
    if end.checked_sub(start).is_none_or(|n| n >= MAX_ROUTE) {
        return Err(XrpcError::bad_request(
            "OutOfRange",
            format!("Cannot route more than {MAX_ROUTE} reports at a time"),
        ));
    }
    let mut total = Routed::default();
    let mut from = start;
    for _ in 0..(MAX_ROUTE / BATCH) {
        let (r, last) = route_batch(pool, labeler_id, from, end, service_did).await?;
        total.assigned += r.assigned;
        total.unmatched += r.unmatched;
        match last {
            Some(l) => from = l + 1,
            None => break,
        }
    }
    Ok(total)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RouteInput {
    start_report_id: i64,
    end_report_id: i64,
}

/// `POST /xrpc/tools.ozone.queue.routeReports`.
pub async fn route_reports(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (_, role) = match member(&st, &headers, ROUTE_REPORTS).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let input: RouteInput = match read_json(&body, DEFAULT_JSON_LIMIT) {
        Ok(i) => i,
        Err(e) => return e.into_response(),
    };
    match route_reports_as(
        &st.pool,
        st.origin.labeler_id,
        input.start_report_id,
        input.end_report_id,
        role,
        st.config.service.did.as_str(),
    )
    .await
    {
        Ok(r) => {
            axum::Json(json!({"assigned": r.assigned, "unmatched": r.unmatched})).into_response()
        }
        Err(e) => e.into_response(),
    }
}
