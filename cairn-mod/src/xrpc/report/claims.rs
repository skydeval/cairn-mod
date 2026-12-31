//! Report claims: `tools.ozone.report.assignModerator`, `unassignModerator`
//! and `getAssignments` (ported from
//! Ozone's assignment service and its endpoints). The first two need
//! `cases.triage`, the last `cases.view`.
//!
//! **`assignModerator`**: `did` defaults to the caller; another DID needs an
//! admin (`403 Forbidden`). Then the member check (`400 InvalidAssignment`,
//! "not an active team member"), the report (`400 InvalidAssignment`) and a
//! given `queueId` (a live, enabled queue, `400 InvalidAssignment`). In one
//! report-layer transaction: for a permanent claim the purge step
//! first, then the report row's lock, the claim rows' locks, one
//! report-clock read, and:
//!
//! - **temporary**: another DID's active claim is `400 AlreadyAssigned`; the
//!   caller's own has its `end_at` pushed to now + `[assignments]
//!   report_claim_minutes` (unless permanent) and its `queue_id` set to a
//!   given one; otherwise a new claim. No activity, no report column.
//! - **permanent**: another DID's permanent claim is `400 AlreadyAssigned`;
//!   the caller's own is kept (its `queue_id` updated when given); else an
//!   active temporary claim, whoever's, becomes this DID's permanent one;
//!   else a new one. `assigned_to`/`assigned_at` are set and an
//!   `assignmentActivity` (`meta {assignedTo}`) moves the report to
//!   `assigned`; when the state machine refuses that move the claim is
//!   kept, no activity is written and the call succeeds (a deliberate
//!   divergence from Ozone).
//!
//! **`unassignModerator`**: any member with `cases.triage`, any claim. A missing report is `400
//! InvalidAssignment`; under the report's lock, then the active claim's, no
//! active claim (or one that expired while waiting) is `400
//! InvalidAssignment`. The claim ends now; `assigned_to` is cleared; an
//! `assigned` report moves to `queued` with a `queueActivity` when the
//! claim names a queue, else to `open`; an `unassignmentActivity` is always
//! written. "Now" and every expiry comparison is the database clock.

#[cfg(test)]
mod tests;

use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sqlx::{PgConnection, PgPool, Postgres, QueryBuilder};

use super::reads::{member, triage_member};
use super::views::{ASSIGNMENT_COLUMNS, AssignmentRow, report_assignment_view};
#[cfg(test)]
use crate::auth::roles::Role;
use crate::auth::roles::{Grants, Permission};
use crate::db::OrderedTx;
use crate::error::{Error, XrpcError};
use crate::intake::tx_error;
use crate::model::reports::store::{NewActivity, apply_transition, insert_activity, report_state};
use crate::model::reports::{
    ActivityType, ReportAction, ReportStatus, manual_activity_meta, transition,
};
use crate::xrpc::AppState;
use crate::xrpc::input::{DEFAULT_JSON_LIMIT, read_json};
use crate::xrpc::moderation::{Params, cursor, parse_cursor};

/// `tools.ozone.report.assignModerator`.
pub const ASSIGN_MODERATOR: &str = "tools.ozone.report.assignModerator";
/// `tools.ozone.report.unassignModerator`.
pub const UNASSIGN_MODERATOR: &str = "tools.ozone.report.unassignModerator";
/// `tools.ozone.report.getAssignments`.
pub const GET_ASSIGNMENTS: &str = "tools.ozone.report.getAssignments";

/// The most `reportIds` or `dids` one `getAssignments` takes.
pub const MAX_FILTER: usize = 50;

/// `403 Forbidden` with Ozone's message.
pub fn forbidden(msg: &'static str) -> XrpcError {
    XrpcError::new(StatusCode::FORBIDDEN, "Forbidden", Some(msg))
}

fn invalid_assignment(msg: &'static str) -> XrpcError {
    XrpcError::bad_request("InvalidAssignment", msg)
}

fn already_assigned() -> XrpcError {
    XrpcError::bad_request("AlreadyAssigned", "Report already assigned")
}

fn db(e: sqlx::Error) -> XrpcError {
    Error::from(e).to_xrpc()
}

/// Whether `did` is an active team member on labeler `labeler_id`: an
/// effective assignment there.
///
/// # Errors
///
/// A database error.
pub async fn is_active_member(
    pool: &PgPool,
    labeler_id: i64,
    did: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM member_effective WHERE did = $1 AND labeler_id = $2)",
    )
    .bind(did)
    .bind(labeler_id)
    .fetch_one(pool)
    .await
}

/// The member check for a claim's or a membership's `did` on labeler
/// `labeler_id`.
///
/// # Errors
///
/// `400 InvalidAssignment` for a DID that is not an active member.
pub async fn require_active_member(
    pool: &PgPool,
    labeler_id: i64,
    did: &str,
) -> Result<(), XrpcError> {
    if is_active_member(pool, labeler_id, did).await.map_err(db)? {
        Ok(())
    } else {
        Err(invalid_assignment("not an active team member"))
    }
}

/// Whether queue `id` is one of labeler `labeler_id`'s, live and enabled.
///
/// # Errors
///
/// A database error.
pub async fn queue_live_enabled(
    pool: &PgPool,
    labeler_id: i64,
    id: i32,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM report_queue
                        WHERE id = $1 AND enabled AND deleted_at IS NULL AND labeler_id = $2)",
    )
    .bind(id)
    .bind(labeler_id)
    .fetch_one(pool)
    .await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AssignInput {
    report_id: i64,
    #[serde(default)]
    did: Option<String>,
    #[serde(default)]
    queue_id: Option<i32>,
    #[serde(default)]
    is_permanent: Option<bool>,
}

/// A claim to make.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    /// The report.
    pub report_id: i64,
    /// Who claims it.
    pub did: String,
    /// The queue it is claimed from.
    pub queue_id: Option<i32>,
    /// Permanent (else temporary).
    pub permanent: bool,
}

/// Report `id`'s subject DID; with `labeler_id`, only a report of that
/// labeler (another labeler's is `None`, as a missing one).
async fn report_did(
    pool: &PgPool,
    labeler_id: Option<i64>,
    id: i64,
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT did FROM report WHERE id = $1 AND ($2::bigint IS NULL OR labeler_id = $2)",
    )
    .bind(id)
    .bind(labeler_id)
    .fetch_optional(pool)
    .await
}

/// The active claims on a report (permanent, or ending after `now`; `now`
/// null = the database clock), oldest first.
async fn active_claims(
    conn: &mut PgConnection,
    report_id: i64,
    now: Option<DateTime<Utc>>,
) -> Result<Vec<AssignmentRow>, sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT {ASSIGNMENT_COLUMNS} FROM moderator_assignment
         WHERE report_id = $1
           AND (end_at IS NULL OR end_at > coalesce($2, clock_timestamp()))
         ORDER BY id"
    ))
    .bind(report_id)
    .bind(now)
    .fetch_all(conn)
    .await
}

async fn set_claim(
    conn: &mut PgConnection,
    id: i64,
    did: &str,
    queue_id: Option<i32>,
    end_at: Option<DateTime<Utc>>,
) -> Result<AssignmentRow, sqlx::Error> {
    sqlx::query_as(&format!(
        "UPDATE moderator_assignment SET did = $2, queue_id = $3, end_at = $4 WHERE id = $1
         RETURNING {ASSIGNMENT_COLUMNS}"
    ))
    .bind(id)
    .bind(did)
    .bind(queue_id)
    .bind(end_at)
    .fetch_one(conn)
    .await
}

async fn new_claim(
    conn: &mut PgConnection,
    c: &Claim,
    now: DateTime<Utc>,
    end_at: Option<DateTime<Utc>>,
) -> Result<AssignmentRow, sqlx::Error> {
    sqlx::query_as(&format!(
        "INSERT INTO moderator_assignment (did, report_id, queue_id, start_at, end_at, labeler_id)
         VALUES ($1, $2, $3, $4, $5, (SELECT labeler_id FROM report WHERE id = $2))
         RETURNING {ASSIGNMENT_COLUMNS}"
    ))
    .bind(&c.did)
    .bind(c.report_id)
    .bind(c.queue_id)
    .bind(now)
    .bind(end_at)
    .fetch_one(conn)
    .await
}

/// Make `c` by `created_by`, temporary claims lasting `minutes` (the
/// transaction part of `assignModerator`; the caller ran the role, member,
/// report and queue checks, [`check_claim`] in its labeler). The claim
/// belongs to its report's labeler.
///
/// # Errors
///
/// `400 InvalidAssignment` (a report gone), `400 AlreadyAssigned`, or
/// `500`; nothing is written.
pub async fn claim_as(
    pool: &PgPool,
    c: &Claim,
    created_by: &str,
    minutes: u32,
) -> Result<AssignmentRow, XrpcError> {
    let did = report_did(pool, None, c.report_id)
        .await
        .map_err(db)?
        .ok_or_else(|| invalid_assignment("Invalid report"))?;
    let mut tx = OrderedTx::begin(pool).await.map_err(db)?;
    let r = async {
        if c.permanent {
            tx.clear_purging(&did).await.map_err(tx_error)?;
        }
        tx.lock_report_rows(&[c.report_id])
            .await
            .map_err(tx_error)?;
        let ids: Vec<i64> = active_claims(tx.conn(), c.report_id, None)
            .await
            .map_err(db)?
            .iter()
            .map(|a| a.id)
            .collect();
        tx.lock_assignment_rows(&ids).await.map_err(tx_error)?;
        let now = tx.report_now().await.map_err(db)?;
        let active = active_claims(tx.conn(), c.report_id, Some(now))
            .await
            .map_err(db)?;
        if !c.permanent {
            let end = now + Duration::minutes(i64::from(minutes));
            return match active.first() {
                Some(a) if a.did != c.did => Err(already_assigned()),
                Some(a) => {
                    let end_at = a.end_at.map(|_| end);
                    set_claim(tx.conn(), a.id, &c.did, c.queue_id.or(a.queue_id), end_at)
                        .await
                        .map_err(db)
                }
                None => new_claim(tx.conn(), c, now, Some(end)).await.map_err(db),
            };
        }
        let permanent = active.iter().find(|a| a.end_at.is_none());
        let row = match permanent {
            Some(p) if p.did != c.did => return Err(already_assigned()),
            Some(p) => set_claim(tx.conn(), p.id, &c.did, c.queue_id.or(p.queue_id), None)
                .await
                .map_err(db)?,
            None => match active.first() {
                Some(a) => set_claim(tx.conn(), a.id, &c.did, c.queue_id.or(a.queue_id), None)
                    .await
                    .map_err(db)?,
                None => new_claim(tx.conn(), c, now, None).await.map_err(db)?,
            },
        };
        sqlx::query("UPDATE report SET assigned_to = $2, assigned_at = $3 WHERE id = $1")
            .bind(c.report_id)
            .bind(&c.did)
            .bind(now)
            .execute(tx.conn())
            .await
            .map_err(db)?;
        let state = report_state(tx.conn(), c.report_id)
            .await
            .map_err(db)?
            .ok_or_else(|| invalid_assignment("Invalid report"))?;
        // A refused move keeps the claim and writes no activity.
        if let Ok(Some(t)) = transition(
            state.status(),
            ReportAction::Activity(ActivityType::Assignment),
        ) {
            apply_transition(tx.conn(), c.report_id, &t, now, false)
                .await
                .map_err(db)?;
            let mut meta = Map::new();
            meta.insert("assignedTo".into(), Value::from(c.did.clone()));
            insert_activity(
                tx.conn(),
                &NewActivity {
                    report_id: c.report_id,
                    activity: ActivityType::Assignment,
                    previous_status: Some(t.from),
                    internal_note: None,
                    public_note: None,
                    meta: manual_activity_meta(
                        ActivityType::Assignment,
                        Some(&meta),
                        &state.report_type,
                    ),
                    is_automated: false,
                    created_by,
                    created_at: now,
                    // Neither reopens a closed report.
                    closure_was_pending: false,
                },
            )
            .await
            .map_err(db)?;
        }
        Ok(row)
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

/// End report `report_id`'s active claim by `created_by` (the transaction
/// part of `unassignModerator`), on a report of labeler `labeler_id`.
///
/// # Errors
///
/// `400 InvalidAssignment` (no report, or another labeler's, no active
/// claim), or `500`; nothing is written.
pub async fn unclaim_as(
    pool: &PgPool,
    labeler_id: i64,
    report_id: i64,
    created_by: &str,
) -> Result<AssignmentRow, XrpcError> {
    if report_did(pool, Some(labeler_id), report_id)
        .await
        .map_err(db)?
        .is_none()
    {
        return Err(invalid_assignment("Invalid report"));
    }
    let mut tx = OrderedTx::begin(pool).await.map_err(db)?;
    let r = async {
        tx.lock_report_rows(&[report_id]).await.map_err(tx_error)?;
        let ids: Vec<i64> = active_claims(tx.conn(), report_id, None)
            .await
            .map_err(db)?
            .iter()
            .map(|a| a.id)
            .collect();
        tx.lock_assignment_rows(&ids).await.map_err(tx_error)?;
        let now = tx.report_now().await.map_err(db)?;
        // An expired-while-waiting claim is no longer active.
        let claim = active_claims(tx.conn(), report_id, Some(now))
            .await
            .map_err(db)?
            .into_iter()
            .next()
            .ok_or_else(|| invalid_assignment("Report is not assigned"))?;
        let ended = set_claim(tx.conn(), claim.id, &claim.did, claim.queue_id, Some(now))
            .await
            .map_err(db)?;
        let state = report_state(tx.conn(), report_id)
            .await
            .map_err(db)?
            .ok_or_else(|| invalid_assignment("Invalid report"))?;
        let before = state.status();
        sqlx::query("UPDATE report SET assigned_to = NULL, assigned_at = NULL WHERE id = $1")
            .bind(report_id)
            .execute(tx.conn())
            .await
            .map_err(db)?;
        let mut next = before;
        if before == ReportStatus::Assigned {
            let requeue = claim.queue_id.is_some();
            let action = if requeue {
                ActivityType::Queue
            } else {
                ActivityType::Reopen
            };
            next = if requeue {
                ReportStatus::Queued
            } else {
                ReportStatus::Open
            };
            let t = crate::model::reports::Transition {
                from: before,
                to: next,
                activity: action,
            };
            apply_transition(tx.conn(), report_id, &t, now, false)
                .await
                .map_err(db)?;
            if requeue {
                insert_activity(
                    tx.conn(),
                    &NewActivity {
                        report_id,
                        activity: ActivityType::Queue,
                        previous_status: Some(before),
                        internal_note: None,
                        public_note: None,
                        meta: None,
                        is_automated: false,
                        created_by,
                        created_at: now,
                        // Neither reopens a closed report.
                        closure_was_pending: false,
                    },
                )
                .await
                .map_err(db)?;
            }
        }
        let note = format!("Report unassigned from {}.", claim.did);
        insert_activity(
            tx.conn(),
            &NewActivity {
                report_id,
                activity: ActivityType::Unassignment,
                previous_status: Some(before),
                internal_note: Some(&note),
                public_note: None,
                meta: Some(json!({"unassignedFrom": claim.did, "nextStatus": next.as_str()})),
                is_automated: false,
                created_by,
                created_at: now,
                // Neither reopens a closed report.
                closure_was_pending: false,
            },
        )
        .await
        .map_err(db)?;
        Ok(ended)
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

/// The `assignModerator` checks before the transaction, for the caller
/// `caller` with `role` in labeler `labeler_id` (its report and its queue
/// only): the claim to make.
///
/// # Errors
///
/// `403 Forbidden`, `400 InvalidAssignment`, or `500`.
#[allow(clippy::too_many_arguments)]
pub async fn check_claim(
    pool: &PgPool,
    labeler_id: i64,
    caller: &str,
    role: impl Into<Grants>,
    report_id: i64,
    did: Option<String>,
    queue_id: Option<i32>,
    permanent: bool,
) -> Result<Claim, XrpcError> {
    let role: Grants = role.into();
    let did = did.unwrap_or_else(|| caller.to_owned());
    if did != caller && !role.has(Permission::ReportsAdmin) {
        return Err(forbidden("Unauthorized"));
    }
    require_active_member(pool, labeler_id, &did).await?;
    if report_did(pool, Some(labeler_id), report_id)
        .await
        .map_err(db)?
        .is_none()
    {
        return Err(invalid_assignment("Invalid report"));
    }
    if let Some(q) = queue_id
        && !queue_live_enabled(pool, labeler_id, q).await.map_err(db)?
    {
        return Err(invalid_assignment("Invalid queue"));
    }
    Ok(Claim {
        report_id,
        did,
        queue_id,
        permanent,
    })
}

async fn view(st: &AppState, row: &AssignmentRow) -> Response {
    match report_assignment_view(&st.pool, row).await {
        Ok(v) => axum::Json(v).into_response(),
        Err(e) => e.into_response(),
    }
}

/// `POST /xrpc/tools.ozone.report.assignModerator`.
pub async fn assign_moderator(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (caller, role) = match triage_member(&st, &headers, ASSIGN_MODERATOR).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let input: AssignInput = match read_json(&body, DEFAULT_JSON_LIMIT) {
        Ok(i) => i,
        Err(e) => return e.into_response(),
    };
    let claim = match check_claim(
        &st.pool,
        st.origin.labeler_id,
        &caller,
        role,
        input.report_id,
        input.did,
        input.queue_id,
        input.is_permanent.unwrap_or(false),
    )
    .await
    {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let minutes = st.config.assignments.report_claim_minutes;
    match claim_as(&st.pool, &claim, &caller, minutes).await {
        Ok(row) => view(&st, &row).await,
        Err(e) => e.into_response(),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UnassignInput {
    report_id: i64,
}

/// `POST /xrpc/tools.ozone.report.unassignModerator`.
pub async fn unassign_moderator(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (caller, _) = match triage_member(&st, &headers, UNASSIGN_MODERATOR).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let input: UnassignInput = match read_json(&body, DEFAULT_JSON_LIMIT) {
        Ok(i) => i,
        Err(e) => return e.into_response(),
    };
    match unclaim_as(&st.pool, st.origin.labeler_id, input.report_id, &caller).await {
        Ok(row) => view(&st, &row).await,
        Err(e) => e.into_response(),
    }
}

/// The claims `getAssignments` answers for `p` in labeler `labeler_id`'s case
/// space, keyset on `(end_at, id)` descending (a permanent claim's null
/// `end_at` first), and the next cursor when more follow.
///
/// # Errors
///
/// A bad parameter or a database error.
pub async fn assignment_rows(
    pool: &PgPool,
    labeler_id: i64,
    p: &Params,
) -> Result<(Vec<AssignmentRow>, Option<String>), Error> {
    let limit = p.limit(50, 100)?;
    let report_ids = p
        .all("reportIds")
        .iter()
        .map(|s| s.parse::<i64>())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| XrpcError::invalid_request("reportIds must be integers"))?;
    let dids = p.all("dids");
    if report_ids.len() > MAX_FILTER || dids.len() > MAX_FILTER {
        return Err(XrpcError::invalid_request("at most 50 reportIds and 50 dids").into());
    }
    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(format!(
        "SELECT {ASSIGNMENT_COLUMNS} FROM moderator_assignment, \
         (SELECT clock_timestamp() AS t) now WHERE report_id IS NOT NULL AND labeler_id = "
    ));
    qb.push_bind(labeler_id);
    if p.bool("onlyActive")?.unwrap_or(true) {
        qb.push(" AND (end_at IS NULL OR end_at > now.t)");
    }
    if !report_ids.is_empty() {
        qb.push(" AND report_id = ANY(")
            .push_bind(report_ids)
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

/// `GET /xrpc/tools.ozone.report.getAssignments`.
pub async fn get_assignments(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    if let Err(e) = member(&st, &headers, GET_ASSIGNMENTS).await {
        return e.into_response();
    }
    let p = Params::parse(q.as_deref());
    let r = async {
        let (rows, next) = assignment_rows(&st.pool, st.origin.labeler_id, &p).await?;
        let mut out = Vec::with_capacity(rows.len());
        for a in &rows {
            out.push(report_assignment_view(&st.pool, a).await?);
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
