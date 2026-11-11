//! Queue membership: `tools.ozone.queue.assignModerator`,
//! `unassignModerator` and `getAssignments` (,,
//! error codes; `ozone/api/queue/{assignModerator,unassignModerator}.ts`,
//! , 262-392`).
//!
//! - `assignModerator`: `did` must be a DID (`400 InvalidRequest`, before
//!   the role check); moderator+ (`403 Forbidden`); another DID needs an
//!   admin (`403`); member check (`400 InvalidAssignment`); under the
//!   queue row's lock, a live, enabled queue (`400 InvalidAssignment`), and
//!   a strict queue only by an admin's call (`403`, even for oneself). An
//!   active membership is returned as is (a future-ending one made
//!   permanent); else a new permanent one.
//! - `unassignModerator`: moderator+ (`403`); another DID needs an admin
//!   (`403`); ends the active membership (`400 InvalidAssignment` when
//!   none) and answers an empty body. Leaving a strict queue needs no admin.
//! - `getAssignments` (triage+): memberships by `onlyActive` (default true),
//!   `queueIds`, `dids`, keyset on `(end_at, id)` descending, each with its
//!   `queueView`.
//!
//! "Now" is the database clock.

#[cfg(test)]
mod tests;

use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;
use sqlx::{PgPool, Postgres, QueryBuilder};

use super::claims::{forbidden, require_active_member};
use super::reads::member;
use super::views::{ASSIGNMENT_COLUMNS, AssignmentRow, queue_assignment_view};
#[cfg(test)]
use crate::auth::roles::Role;
use crate::auth::roles::{Grants, Permission};
use crate::db::OrderedTx;
use crate::error::{Error, XrpcError};
use crate::intake::tx_error;
use crate::xrpc::AppState;
use crate::xrpc::input::{DEFAULT_JSON_LIMIT, read_json};
use crate::xrpc::moderation::{Params, cursor, parse_cursor};

/// `tools.ozone.queue.assignModerator`.
pub const QUEUE_ASSIGN_MODERATOR: &str = "tools.ozone.queue.assignModerator";
/// `tools.ozone.queue.unassignModerator`.
pub const QUEUE_UNASSIGN_MODERATOR: &str = "tools.ozone.queue.unassignModerator";
/// `tools.ozone.queue.getAssignments`.
pub const QUEUE_GET_ASSIGNMENTS: &str = "tools.ozone.queue.getAssignments";

fn db(e: sqlx::Error) -> XrpcError {
    Error::from(e).to_xrpc()
}

fn invalid_assignment(msg: &'static str) -> XrpcError {
    XrpcError::bad_request("InvalidAssignment", msg)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Input {
    queue_id: i32,
    did: String,
}

/// The rules both calls share: `reports.manage` (moderator+), and another
/// DID only with `reports.admin` (an admin) (`403 Forbidden`).
fn rbac(caller: &str, role: Grants, did: &str) -> Result<(), XrpcError> {
    if !role.has(Permission::ReportsManage)
        || (did != caller && !role.has(Permission::ReportsAdmin))
    {
        return Err(forbidden("Unauthorized"));
    }
    Ok(())
}

/// Make `did` a member of queue `queue_id` of labeler `labeler_id` (another
/// labeler's queue is `400 InvalidAssignment`, as a missing one, 
///), called by `caller` with `role`.
///
/// # Errors
///
/// The refusals of the module docs, or `500`; nothing is written.
pub async fn join_as(
    pool: &PgPool,
    labeler_id: i64,
    caller: &str,
    role: impl Into<Grants>,
    queue_id: i32,
    did: &str,
) -> Result<AssignmentRow, XrpcError> {
    let role: Grants = role.into();
    if !did.starts_with("did:") || proto_blue::syntax::Did::new(did).is_err() {
        return Err(XrpcError::invalid_request("Invalid DID format"));
    }
    rbac(caller, role, did)?;
    require_active_member(pool, labeler_id, did).await?;
    let mut tx = OrderedTx::begin(pool).await.map_err(db)?;
    let r = async {
        tx.lock_queue_rows(&[queue_id]).await.map_err(tx_error)?;
        let queue: Option<bool> = sqlx::query_scalar(
            "SELECT strict_access FROM report_queue
             WHERE id = $1 AND enabled AND deleted_at IS NULL AND labeler_id = $2",
        )
        .bind(queue_id)
        .bind(labeler_id)
        .fetch_optional(tx.conn())
        .await
        .map_err(db)?;
        let strict = queue.ok_or_else(|| invalid_assignment("Invalid queue"))?;
        if strict && !role.has(Permission::ReportsAdmin) {
            return Err(forbidden("Only admins can add strict queue members"));
        }
        let now = tx.db_now().await.map_err(db)?;
        let existing: Option<AssignmentRow> = sqlx::query_as(&format!(
            "SELECT {ASSIGNMENT_COLUMNS} FROM moderator_assignment
             WHERE did = $1 AND queue_id = $2 AND report_id IS NULL AND start_at <= $3
               AND (end_at IS NULL OR end_at > $3)
             ORDER BY id LIMIT 1"
        ))
        .bind(did)
        .bind(queue_id)
        .bind(now)
        .fetch_optional(tx.conn())
        .await
        .map_err(db)?;
        match existing {
            Some(a) if a.end_at.is_none() => Ok(a),
            Some(a) => sqlx::query_as(&format!(
                "UPDATE moderator_assignment SET end_at = NULL WHERE id = $1
                 RETURNING {ASSIGNMENT_COLUMNS}"
            ))
            .bind(a.id)
            .fetch_one(tx.conn())
            .await
            .map_err(db),
            None => sqlx::query_as(&format!(
                "INSERT INTO moderator_assignment (did, queue_id, start_at, end_at, labeler_id)
                 VALUES ($1, $2, $3, NULL, $4) RETURNING {ASSIGNMENT_COLUMNS}"
            ))
            .bind(did)
            .bind(queue_id)
            .bind(now)
            .bind(labeler_id)
            .fetch_one(tx.conn())
            .await
            .map_err(db),
        }
    }
    .await;
    match r {
        Ok(row) => {
            tx.commit().await.map_err(db)?;
            Ok(row)
        }
        Err(e) => {
            let _ = tx.rollback().await;
            Err(e)
        }
    }
}

/// End `did`'s active membership of queue `queue_id` in labeler
/// `labeler_id`, called by `caller` with `role`.
///
/// # Errors
///
/// `403 Forbidden`, `400 InvalidAssignment`, or `500`.
pub async fn leave_as(
    pool: &PgPool,
    labeler_id: i64,
    caller: &str,
    role: impl Into<Grants>,
    queue_id: i32,
    did: &str,
) -> Result<(), XrpcError> {
    rbac(caller, role.into(), did)?;
    let done = sqlx::query(
        "WITH now AS (SELECT clock_timestamp() AS t),
              hit AS (SELECT m.id FROM moderator_assignment m, now
                      WHERE m.did = $1 AND m.queue_id = $2 AND m.report_id IS NULL
                        AND m.labeler_id = $3
                        AND (m.end_at IS NULL OR m.end_at > now.t)
                      ORDER BY m.id LIMIT 1)
         UPDATE moderator_assignment SET end_at = (SELECT t FROM now)
         WHERE id = (SELECT id FROM hit)",
    )
    .bind(did)
    .bind(queue_id)
    .bind(labeler_id)
    .execute(pool)
    .await
    .map_err(db)?;
    if done.rows_affected() == 0 {
        return Err(invalid_assignment("No active assignment found"));
    }
    Ok(())
}

/// `POST /xrpc/tools.ozone.queue.assignModerator`.
pub async fn assign_moderator(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (caller, role) = match member(&st, &headers, QUEUE_ASSIGN_MODERATOR).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let input: Input = match read_json(&body, DEFAULT_JSON_LIMIT) {
        Ok(i) => i,
        Err(e) => return e.into_response(),
    };
    let l = st.origin.labeler_id;
    let row = match join_as(&st.pool, l, &caller, role, input.queue_id, &input.did).await {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    match queue_assignment_view(&st.pool, &row).await {
        Ok(Some(v)) => axum::Json(v).into_response(),
        Ok(None) => XrpcError::internal().into_response(),
        Err(e) => e.into_response(),
    }
}

/// `POST /xrpc/tools.ozone.queue.unassignModerator`.
pub async fn unassign_moderator(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (caller, role) = match member(&st, &headers, QUEUE_UNASSIGN_MODERATOR).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let input: Input = match read_json(&body, DEFAULT_JSON_LIMIT) {
        Ok(i) => i,
        Err(e) => return e.into_response(),
    };
    let l = st.origin.labeler_id;
    match leave_as(&st.pool, l, &caller, role, input.queue_id, &input.did).await {
        Ok(()) => axum::http::StatusCode::OK.into_response(),
        Err(e) => e.into_response(),
    }
}

/// The memberships `getAssignments` answers for `p` in labeler
/// `labeler_id`'s case space, and the next cursor.
///
/// # Errors
///
/// A bad parameter or a database error.
pub async fn membership_rows(
    pool: &PgPool,
    labeler_id: i64,
    p: &Params,
) -> Result<(Vec<AssignmentRow>, Option<String>), Error> {
    let limit = p.limit(50, 100)?;
    let queue_ids = p
        .all("queueIds")
        .iter()
        .map(|s| s.parse::<i32>())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| XrpcError::invalid_request("queueIds must be integers"))?;
    let dids = p.all("dids");
    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(format!(
        "SELECT {ASSIGNMENT_COLUMNS} FROM moderator_assignment, \
         (SELECT clock_timestamp() AS t) now \
         WHERE report_id IS NULL AND queue_id IS NOT NULL AND labeler_id = "
    ));
    qb.push_bind(labeler_id);
    if p.bool("onlyActive")?.unwrap_or(true) {
        qb.push(" AND (end_at IS NULL OR end_at > now.t)");
    }
    if !queue_ids.is_empty() {
        qb.push(" AND queue_id = ANY(")
            .push_bind(queue_ids)
            .push(")");
    }
    if !dids.is_empty() {
        qb.push(" AND did = ANY(").push_bind(dids).push(")");
    }
    if let Some(c) = p.one("cursor") {
        match parse_cursor(c)? {
            (None, id) => {
                qb.push(" AND ((end_at IS NULL AND id < ")
                    .push_bind(id)
                    .push(") OR end_at IS NOT NULL)");
            }
            (Some(t), id) => {
                qb.push(" AND end_at IS NOT NULL AND (end_at, id) < (")
                    .push_bind(t)
                    .push(", ")
                    .push_bind(id)
                    .push(")");
            }
        }
    }
    qb.push(" ORDER BY end_at DESC NULLS FIRST, id DESC LIMIT ")
        .push_bind(limit + 1);
    let mut rows: Vec<AssignmentRow> = qb.build_query_as().fetch_all(pool).await?;
    let more = rows.len() as i64 > limit;
    rows.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
    let next = more
        .then(|| rows.last().map(|a| cursor(a.end_at, a.id)))
        .flatten();
    Ok((rows, next))
}

/// `GET /xrpc/tools.ozone.queue.getAssignments`.
pub async fn get_assignments(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    if let Err(e) = member(&st, &headers, QUEUE_GET_ASSIGNMENTS).await {
        return e.into_response();
    }
    let p = Params::parse(q.as_deref());
    let r = async {
        let (rows, next) = membership_rows(&st.pool, st.origin.labeler_id, &p).await?;
        let mut out = Vec::with_capacity(rows.len());
        for a in &rows {
            // A membership whose queue is gone is left out (Ozone fails
            // the whole request).
            if let Some(v) = queue_assignment_view(&st.pool, a).await? {
                out.push(v);
            }
        }
        let mut body = json!({"assignments": out});
        if let Some(c) = next {
            body["cursor"] = c.into();
        }
        Ok::<_, Error>(body)
    }
    .await;
    match r {
        Ok(v) => axum::Json(v).into_response(),
        Err(e) => e.into_response(),
    }
}
