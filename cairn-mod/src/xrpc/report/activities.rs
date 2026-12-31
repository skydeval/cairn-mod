//! `tools.ozone.report.createActivity` (`cases.triage`), `listActivities`
//! and `queryActivities` (`cases.view`).
//!
//! Ported from Ozone's report activity service and its three endpoints.
//!
//! **`createActivity`**, in order, every refusal writing nothing:
//!
//! 1. exactly one of `reportId` and `eventId` (`400 InvalidRequest`);
//! 2. the activity type (`400 InvalidActivityType`; `unassignmentActivity`
//!    is never accepted);
//! 3. no U+0000 in `internalNote` or `publicNote`, and a bounded `meta`,
//!    before any transaction; on a public labeler, no Umbrae post named in
//!    either note (`400 UmbraePostUriInText`);
//! 4. one report-layer transaction: for an escalation, assignment or reopen
//!    (the activities that can make a ticket a purge hold), the
//!    lock-free `report.did` read (`400 ReportNotFound`, before any write)
//!    and the DID's purge step; then the report row's lock (`400
//!    ReportNotFound`), the state transition (`400 AlreadyInTargetState`,
//!    `400 InvalidStateTransition`, rolling the purge step back), the status
//!    columns and the activity, all stamped with one report-clock read.
//!
//! The answer is `{activity}`. `listActivities` and `queryActivities` take
//! no strict-access check, as in Ozone.
//!
//! **`queryActivities` cursor**: `<microseconds>::<id>`,
//! as every other cairn keyset cursor, where the lexicon describes
//! milliseconds; clients treat it as opaque, and a millisecond cursor could
//! skip rows that share a millisecond.

#[cfg(test)]
mod tests;

use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{Postgres, QueryBuilder};

use super::reads::{member, triage_member};
use super::views::{ACTIVITY_COLUMNS, ActivityRow, activity_view};
use crate::db::OrderedTx;
use crate::error::{Error, XrpcError};
use crate::intake::tx_error;
use crate::model::labeler::umbrae_gate;
use crate::model::opened::Reader;
use crate::model::reports::store::{
    NewActivity, ReportRef, apply_transition, find_report, insert_activity, report_state,
};
use crate::model::reports::{
    ActivityType, ReportAction, check_caller_meta, check_no_nul, manual_activity_meta, transition,
};
use crate::xrpc::AppState;
use crate::xrpc::input::{DEFAULT_JSON_LIMIT, read_json};
use crate::xrpc::moderation::{Params, cursor, parse_cursor};

/// `tools.ozone.report.createActivity`.
pub const CREATE_ACTIVITY: &str = "tools.ozone.report.createActivity";
/// `tools.ozone.report.listActivities`.
pub const LIST_ACTIVITIES: &str = "tools.ozone.report.listActivities";
/// `tools.ozone.report.queryActivities`.
pub const QUERY_ACTIVITIES: &str = "tools.ozone.report.queryActivities";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Input {
    #[serde(default)]
    report_id: Option<i64>,
    #[serde(default)]
    event_id: Option<i64>,
    activity: ActivityInput,
    #[serde(default)]
    internal_note: Option<String>,
    #[serde(default)]
    public_note: Option<String>,
    #[serde(default)]
    is_automated: Option<bool>,
    #[serde(default)]
    meta: Option<Value>,
}

#[derive(Deserialize)]
struct ActivityInput {
    #[serde(rename = "$type", default)]
    kind: Option<String>,
}

/// A checked `createActivity` request.
#[derive(Debug, Clone, PartialEq)]
pub struct ActivityRequest {
    /// The report.
    pub report: ReportRef,
    /// The activity type.
    pub activity: ActivityType,
    /// The internal note.
    pub internal_note: Option<String>,
    /// The public note.
    pub public_note: Option<String>,
    /// Automated (default false).
    pub is_automated: bool,
    /// The caller's `meta`, checked.
    pub meta: Option<serde_json::Map<String, Value>>,
}

fn report_not_found(r: ReportRef) -> XrpcError {
    let msg = match r {
        ReportRef::Id(id) => format!("Report {id} not found"),
        ReportRef::Event(ev) => format!("Report for event {ev} not found"),
    };
    XrpcError::bad_request("ReportNotFound", msg)
}

/// Steps 1–3.
///
/// # Errors
///
/// Their refusals.
pub fn parse_request(body: &[u8]) -> Result<ActivityRequest, XrpcError> {
    let input: Input = read_json(body, DEFAULT_JSON_LIMIT)?;
    let report = match (input.report_id, input.event_id) {
        (Some(id), None) => ReportRef::Id(id),
        (None, Some(ev)) => ReportRef::Event(ev),
        _ => {
            return Err(XrpcError::invalid_request(
                "Exactly one of reportId or eventId must be provided",
            ));
        }
    };
    let activity = ActivityType::parse_caller(input.activity.kind.as_deref().unwrap_or(""))?;
    if let Some(n) = &input.internal_note {
        check_no_nul("internalNote", n)?;
    }
    if let Some(n) = &input.public_note {
        check_no_nul("publicNote", n)?;
    }
    let meta = input
        .meta
        .as_ref()
        .map(|m| check_caller_meta(m).cloned())
        .transpose()?;
    Ok(ActivityRequest {
        report,
        activity,
        internal_note: input.internal_note,
        public_note: input.public_note,
        is_automated: input.is_automated.unwrap_or(false),
        meta,
    })
}

/// Whether an activity can make a ticket a purge hold: it then runs
/// the purge step first.
pub fn holds_purge(a: ActivityType) -> bool {
    matches!(
        a,
        ActivityType::Escalation | ActivityType::Assignment | ActivityType::Reopen
    )
}

/// Step 4 by `created_by`, on a report of labeler `labeler_id` (another
/// labeler's report is `400 ReportNotFound`): the stored
/// activity.
///
/// # Errors
///
/// `400 ReportNotFound`, a refused transition, or `500`; nothing is
/// written.
pub async fn create_activity_as(
    pool: &sqlx::PgPool,
    labeler_id: i64,
    req: &ActivityRequest,
    created_by: &str,
) -> Result<ActivityRow, XrpcError> {
    // A public labeler's notes are read by its moderators through their PDS:
    // they must not name an Umbrae post (an Umbrae labeler's are its own).
    let texts = [req.internal_note.as_deref(), req.public_note.as_deref()];
    if umbrae_gate::check_public_text(texts.into_iter().flatten()).is_err() {
        let mut c = pool.acquire().await.map_err(|e| Error::from(e).to_xrpc())?;
        let umbrae = umbrae_gate::umbrae_id_of(&mut c, labeler_id)
            .await
            .map_err(|e| Error::from(e).to_xrpc())?;
        if umbrae.is_none() {
            return Err(umbrae_gate::umbrae_uri_in_text());
        }
    }
    let mut tx = OrderedTx::begin(pool)
        .await
        .map_err(|e| Error::from(e).to_xrpc())?;
    let r = write(&mut tx, labeler_id, req, created_by).await;
    match r {
        Ok(row) => {
            tx.commit().await.map_err(|e| Error::from(e).to_xrpc())?;
            Ok(row)
        }
        Err(e) => {
            let _ = tx.rollback().await;
            Err(e)
        }
    }
}

async fn write(
    tx: &mut OrderedTx,
    labeler_id: i64,
    req: &ActivityRequest,
    created_by: &str,
) -> Result<ActivityRow, XrpcError> {
    let db = |e: sqlx::Error| Error::from(e).to_xrpc();
    let (id, did) = find_report(tx.conn(), labeler_id, req.report)
        .await
        .map_err(db)?
        .ok_or_else(|| report_not_found(req.report))?;
    if holds_purge(req.activity) {
        tx.clear_purging(&did).await.map_err(tx_error)?;
    }
    tx.lock_report_rows(&[id]).await.map_err(tx_error)?;
    let state = report_state(tx.conn(), id)
        .await
        .map_err(db)?
        .ok_or_else(|| report_not_found(req.report))?;
    let change = transition(state.status(), ReportAction::Activity(req.activity))
        .map_err(|e| e.to_xrpc())?;
    let now = tx.report_now().await.map_err(db)?;
    if let Some(t) = &change {
        apply_transition(tx.conn(), id, t, now, false)
            .await
            .map_err(db)?;
    }
    let row = insert_activity(
        tx.conn(),
        &NewActivity {
            report_id: id,
            activity: req.activity,
            previous_status: change.map(|t| t.from),
            internal_note: req.internal_note.as_deref(),
            public_note: req.public_note.as_deref(),
            meta: manual_activity_meta(req.activity, req.meta.as_ref(), &state.report_type),
            is_automated: req.is_automated,
            created_by,
            created_at: now,
        },
    )
    .await
    .map_err(db)?;
    // A closeActivity or reopenActivity wrote its reporter notification
    // with it, in this transaction (`insert_activity`).
    Ok(row)
}

/// `POST /xrpc/tools.ozone.report.createActivity`.
pub async fn create_activity(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (did, _) = match triage_member(&st, &headers, CREATE_ACTIVITY).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let req = match parse_request(&body) {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    let row = match create_activity_as(&st.pool, st.origin.labeler_id, &req, &did).await {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    match activity_view(&st, Reader::Member(&did), &row, false).await {
        Ok(v) => axum::Json(json!({"activity": v})).into_response(),
        Err(e) => e.into_response(),
    }
}

/// One report's activities (a report of labeler `labeler_id`: another
/// labeler's report lists none), newest first by `(created_at, id)`, after
/// the cursor id; the next cursor when more follow.
///
/// # Errors
///
/// A bad parameter or a database error.
pub async fn list_activity_rows(
    pool: &sqlx::PgPool,
    labeler_id: i64,
    p: &Params,
) -> Result<(Vec<ActivityRow>, Option<String>), Error> {
    let report_id = p
        .int("reportId")?
        .ok_or_else(|| XrpcError::invalid_request("reportId is required"))?;
    let limit = p.limit(50, 100)?;
    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(format!(
        "SELECT {ACTIVITY_COLUMNS} FROM report_activity WHERE labeler_id = "
    ));
    qb.push_bind(labeler_id).push(" AND report_id = ");
    qb.push_bind(report_id);
    // As Ozone: a cursor that is not a number is ignored.
    if let Some(c) = p.one("cursor").and_then(|c| c.parse::<i64>().ok()) {
        qb.push(" AND id < ").push_bind(c);
    }
    qb.push(" ORDER BY created_at DESC, id DESC LIMIT ")
        .push_bind(limit + 1);
    let mut rows: Vec<ActivityRow> = qb.build_query_as().fetch_all(pool).await?;
    let more = rows.len() as i64 > limit;
    rows.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
    let next = more
        .then(|| rows.last().map(|r| r.id.to_string()))
        .flatten();
    Ok((rows, next))
}

/// Every report's activities in labeler `labeler_id`'s case space, filtered
/// and keyset-paged on `(created_at, id)`; the next cursor when more follow.
///
/// # Errors
///
/// A bad parameter or a database error.
pub async fn query_activity_rows(
    pool: &sqlx::PgPool,
    labeler_id: i64,
    p: &Params,
) -> Result<(Vec<ActivityRow>, Option<String>), Error> {
    let limit = p.limit(50, 100)?;
    let asc = match p.one("sortDirection") {
        None | Some("desc") => false,
        Some("asc") => true,
        Some(_) => {
            return Err(XrpcError::invalid_request("sortDirection must be asc or desc").into());
        }
    };
    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(format!(
        "SELECT {ACTIVITY_COLUMNS} FROM report_activity WHERE labeler_id = "
    ));
    qb.push_bind(labeler_id);
    let types = p.all("activityTypes");
    if !types.is_empty() {
        qb.push(" AND activity_type = ANY(")
            .push_bind(types)
            .push(")");
    }
    if let Some(t) = p.time("createdAfter")? {
        qb.push(" AND created_at >= ").push_bind(t);
    }
    if let Some(t) = p.time("createdBefore")? {
        qb.push(" AND created_at <= ").push_bind(t);
    }
    let (cmp, dir) = if asc { (">", "ASC") } else { ("<", "DESC") };
    if let Some(c) = p.one("cursor") {
        let (t, id) = parse_cursor(c)?;
        let t = t.ok_or_else(|| XrpcError::invalid_request("Malformed cursor"))?;
        qb.push(format!(" AND (created_at, id) {cmp} ("))
            .push_bind(t)
            .push(", ")
            .push_bind(id)
            .push(")");
    }
    qb.push(format!(" ORDER BY created_at {dir}, id {dir} LIMIT "))
        .push_bind(limit + 1);
    let mut rows: Vec<ActivityRow> = qb.build_query_as().fetch_all(pool).await?;
    let more = rows.len() as i64 > limit;
    rows.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
    let next = more
        .then(|| rows.last().map(|r| cursor(Some(r.created_at), r.id)))
        .flatten();
    Ok((rows, next))
}

async fn page(
    st: &AppState,
    did: &str,
    rows: &[ActivityRow],
    next: Option<String>,
    with_report: bool,
) -> Result<Value, Error> {
    let mut activities = Vec::with_capacity(rows.len());
    for a in rows {
        activities.push(activity_view(st, Reader::Member(did), a, with_report).await?);
    }
    let mut body = json!({"activities": activities});
    if let Some(c) = next {
        body["cursor"] = c.into();
    }
    Ok(body)
}

/// `GET /xrpc/tools.ozone.report.listActivities`.
pub async fn list_activities(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let did = match member(&st, &headers, LIST_ACTIVITIES).await {
        Ok((did, _)) => did,
        Err(e) => return e.into_response(),
    };
    let p = Params::parse(q.as_deref());
    let r = async {
        let (rows, next) = list_activity_rows(&st.pool, st.origin.labeler_id, &p).await?;
        page(&st, &did, &rows, next, false).await
    }
    .await;
    match r {
        Ok(v) => axum::Json(v).into_response(),
        Err(e) => e.into_response(),
    }
}

/// `GET /xrpc/tools.ozone.report.queryActivities`.
pub async fn query_activities(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let did = match member(&st, &headers, QUERY_ACTIVITIES).await {
        Ok((did, _)) => did,
        Err(e) => return e.into_response(),
    };
    let p = Params::parse(q.as_deref());
    let r = async {
        let (rows, next) = query_activity_rows(&st.pool, st.origin.labeler_id, &p).await?;
        page(&st, &did, &rows, next, true).await
    }
    .await;
    match r {
        Ok(v) => axum::Json(v).into_response(),
        Err(e) => e.into_response(),
    }
}
