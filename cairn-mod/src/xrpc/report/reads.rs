//! `tools.ozone.report.queryReports`, `getReport` and `getLatestReport`,
//! each for a role with `cases.view`.
//!
//! Ported from Ozone's report service and its three endpoints:
//!
//! - `queryReports`: `status` is required; with a `queueId` other than `-1`,
//!   a queue hidden from the caller by strict access answers `400
//!   QueueNotFound`; without one, reports in hidden queues are listed, as in
//!   Ozone. A `subject` that is neither an AT-URI nor a DID is `400
//!   InvalidRequest` (Ozone's plain error surfaces as a `500`; a deliberate
//!   divergence). `isMuted` defaults to false. `reportedAfter` and
//!   `reportedBefore` are exclusive. The sort is `createdAt` (default) or
//!   `updatedAt`, `desc` (default) or `asc`, with `id` as the tie-breaker in
//!   the same direction; the cursor is `<microseconds>::<id>`.
//! - `getReport`: one `reportView` with `actions`; a report in a hidden
//!   queue is `400 NotFound`, like a missing one.
//! - `getLatestReport`: the highest id, `400 NotFound` when there is none;
//!   no strict-access check, as in Ozone.
//!
//! Query parameters the lexicon does not define (the stock `/reports/beta`
//! sends `reviewedBy`) are ignored.

#[cfg(test)]
mod tests;

use axum::extract::{RawQuery, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use sqlx::{Postgres, QueryBuilder};

use super::views::{REPORT_COLUMNS, REPORT_FROM, ReportRow, report_by_id, report_view};
use crate::auth::roles::{Grants, Permission, require};
use crate::error::{Error, XrpcError};
use crate::model::events::APPEAL_REASONS;
use crate::model::opened::Reader;
use crate::model::queues::QueueAccess;
use crate::model::subject::{ReportKey, sql};
use crate::xrpc::moderation::{Params, cursor, parse_cursor};
use crate::xrpc::{AppState, caller};

/// `tools.ozone.report.queryReports`.
pub const QUERY_REPORTS: &str = "tools.ozone.report.queryReports";
/// `tools.ozone.report.getReport`.
pub const GET_REPORT: &str = "tools.ozone.report.getReport";
/// `tools.ozone.report.getLatestReport`.
pub const GET_LATEST_REPORT: &str = "tools.ozone.report.getLatestReport";

/// The most `collections` a `queryReports` takes (the lexicon's
/// `maxLength`).
pub const MAX_COLLECTIONS: usize = 20;

/// A verified caller of `nsid` whose role holds `cases.view`, which the
/// reads need: its DID and role.
///
/// # Errors
///
/// `401 AuthenticationRequired`, or `500`.
pub async fn member(
    st: &AppState,
    headers: &HeaderMap,
    nsid: &str,
) -> Result<(String, Grants), XrpcError> {
    let c = caller(st, headers, nsid).await?;
    let role = require(c.role, Permission::CasesView)?;
    Ok((c.did, role))
}

/// A verified caller of `nsid` whose role holds `cases.triage`, which every
/// write to a report's ticket needs: its DID and role.
///
/// # Errors
///
/// `401 AuthenticationRequired`, or `500`.
pub async fn triage_member(
    st: &AppState,
    headers: &HeaderMap,
    nsid: &str,
) -> Result<(String, Grants), XrpcError> {
    let c = caller(st, headers, nsid).await?;
    let role = require(c.role, Permission::CasesTriage)?;
    Ok((c.did, role))
}

fn like_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

/// Narrow a query over report rows `alias` to one reason class: appeals
/// (`appeals`, the reasons [`crate::model::reports::is_appeal`] takes) or
/// every other reason. The UI's case lists use it; `queryReports` takes no
/// such parameter.
pub fn push_reason_class(qb: &mut QueryBuilder<'_, Postgres>, alias: &str, appeals: bool) {
    let not = if appeals { "" } else { "NOT " };
    qb.push(format!(" AND {not}{alias}.report_type = ANY("))
        .push_bind(APPEAL_REASONS.map(str::to_owned).to_vec())
        .push(")");
}

/// The report rows `queryReports` answers for `p` in `rows` (one labeler's
/// case space, or the layers a list reads), and the next page's cursor when
/// more rows follow. The strict-access check on `queueId` is the caller's.
///
/// # Errors
///
/// A bad parameter (`400`) or a database error.
pub async fn query_report_rows(
    pool: &sqlx::PgPool,
    rows: impl Into<sql::Rows>,
    p: &Params,
) -> Result<(Vec<ReportRow>, Option<String>), Error> {
    let scope: sql::Rows = rows.into();
    let limit = p.limit(50, 100)?;
    let status = p
        .one("status")
        .ok_or_else(|| XrpcError::invalid_request("Params must have the property \"status\""))?;
    let updated = match p.one("sortField") {
        None | Some("createdAt") => false,
        Some("updatedAt") => true,
        Some(_) => {
            return Err(
                XrpcError::invalid_request("sortField must be createdAt or updatedAt").into(),
            );
        }
    };
    let asc = match p.one("sortDirection") {
        None | Some("desc") => false,
        Some("asc") => true,
        Some(_) => {
            return Err(XrpcError::invalid_request("sortDirection must be asc or desc").into());
        }
    };
    let mut qb: QueryBuilder<Postgres> =
        QueryBuilder::new(format!("SELECT {REPORT_COLUMNS} FROM {REPORT_FROM} WHERE "));
    scope.push_where(&mut qb, "r");
    qb.push(" AND r.status = ");
    qb.push_bind(status.to_owned());
    if let Some(q) = p.int("queueId")? {
        let q = i32::try_from(q).unwrap_or(i32::MIN);
        qb.push(" AND r.queue_id = ").push_bind(q);
    }
    // The subject's reports by its kind: a DID the account filter, a
    // record URI its path, the synthetic chat URIs as Ozone matches them.
    if let Some(s) = p.one("subject") {
        let key = if s.starts_with("at://") {
            ReportKey::from_param(s)
                .map_err(|_| XrpcError::invalid_request("subject is not an at-uri"))?
        } else if s.starts_with("did:") {
            ReportKey::from_param(s)
                .map_err(|_| XrpcError::invalid_request("Subject must be a DID or an AT-URI"))?
        } else {
            return Err(XrpcError::invalid_request("Subject must be a DID or an AT-URI").into());
        };
        qb.push(" AND ");
        key.push_where(&mut qb, "r");
    }
    if let Some(did) = p.one("did") {
        qb.push(" AND r.did = ").push_bind(did.to_owned());
    }
    match p.one("subjectType") {
        Some("account") => {
            qb.push(format!(" AND {}", sql::account_report_sql("r")));
        }
        Some("record") => {
            qb.push(format!(" AND {}", sql::record_report_sql("r")));
        }
        Some("message") => {
            qb.push(format!(" AND {}", sql::message_report_sql("r")));
        }
        Some("conversation") => {
            qb.push(format!(" AND {}", sql::convo_report_sql("r")));
        }
        _ => {}
    }
    let collections = p.all("collections");
    if collections.len() > MAX_COLLECTIONS {
        return Err(XrpcError::invalid_request("collections takes at most 20 values").into());
    }
    if !collections.is_empty() {
        let escaped: Vec<String> = collections.iter().map(|c| like_escape(c)).collect();
        sql::report_collections_sql(&mut qb, "r", &escaped);
    }
    let types = p.all("reportTypes");
    if !types.is_empty() {
        qb.push(" AND r.report_type = ANY(")
            .push_bind(types)
            .push(")");
    }
    qb.push(" AND r.is_muted = ")
        .push_bind(p.bool("isMuted")?.unwrap_or(false));
    if let Some(t) = p.time("reportedAfter")? {
        qb.push(" AND r.created_at > ").push_bind(t);
    }
    if let Some(t) = p.time("reportedBefore")? {
        qb.push(" AND r.created_at < ").push_bind(t);
    }
    if let Some(a) = p.one("assignedTo") {
        qb.push(" AND r.assigned_to = ").push_bind(a.to_owned());
    }
    let col = if updated {
        "r.updated_at"
    } else {
        "r.created_at"
    };
    let (cmp, dir) = if asc { (">", "ASC") } else { ("<", "DESC") };
    if let Some(c) = p.one("cursor") {
        let (t, id) = parse_cursor(c)?;
        let t = t.ok_or_else(|| XrpcError::invalid_request("Malformed cursor"))?;
        qb.push(format!(" AND ({col}, r.id) {cmp} ("))
            .push_bind(t)
            .push(", ")
            .push_bind(id)
            .push(")");
    }
    qb.push(format!(" ORDER BY {col} {dir}, r.id {dir} LIMIT "))
        .push_bind(limit + 1);
    let mut rows: Vec<ReportRow> = qb.build_query_as().fetch_all(pool).await?;
    let more = rows.len() as i64 > limit;
    rows.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
    let next = more
        .then(|| {
            rows.last().map(|r| {
                cursor(
                    Some(if updated { r.updated_at } else { r.created_at }),
                    r.id,
                )
            })
        })
        .flatten();
    Ok((rows, next))
}

/// The `queryReports` answer for the caller `did` with `role`.
///
/// # Errors
///
/// A bad parameter, a hidden queue (`400 QueueNotFound`), or a database
/// error.
pub async fn query_reports_page(
    st: &AppState,
    did: &str,
    role: impl Into<Grants>,
    p: &Params,
) -> Result<Value, Error> {
    if let Some(q) = p.int("queueId")?
        && q != -1
    {
        let access = QueueAccess::for_caller(&st.pool, did, role).await?;
        access.assert_queue(i32::try_from(q).unwrap_or(i32::MIN))?;
    }
    let (rows, next) = query_report_rows(&st.pool, st.origin.labeler_id, p).await?;
    let mut reports = Vec::with_capacity(rows.len());
    for r in &rows {
        reports.push(report_view(st, Reader::Member(did), r, None).await?);
    }
    let mut body = json!({"reports": reports});
    if let Some(c) = next {
        body["cursor"] = c.into();
    }
    Ok(body)
}

fn not_found(msg: String) -> XrpcError {
    XrpcError::bad_request("NotFound", msg)
}

/// The `getReport` answer for report `id` and the caller `did` with `role`.
///
/// # Errors
///
/// `400 NotFound` (missing, or in a hidden queue), or a database error.
pub async fn get_report_view(
    st: &AppState,
    did: &str,
    role: impl Into<Grants>,
    id: i64,
) -> Result<Value, Error> {
    let role: Grants = role.into();
    let report = report_by_id(&st.pool, st.origin.labeler_id, id).await?;
    let access = QueueAccess::for_caller(&st.pool, did, role).await?;
    let privacy = crate::auth::privacy::Privacy::of(Some(role));
    match report {
        Some(r) if access.can_access(r.queue_id) => {
            Ok(report_view(st, Reader::Member(did), &r, Some(privacy)).await?)
        }
        _ => Err(not_found(format!("Report not found: {id}")).into()),
    }
}

/// `GET /xrpc/tools.ozone.report.queryReports`.
pub async fn query_reports(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let (did, role) = match member(&st, &headers, QUERY_REPORTS).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    match query_reports_page(&st, &did, role, &Params::parse(q.as_deref())).await {
        Ok(v) => axum::Json(v).into_response(),
        Err(e) => e.into_response(),
    }
}

/// `GET /xrpc/tools.ozone.report.getReport`.
pub async fn get_report(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let (did, role) = match member(&st, &headers, GET_REPORT).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let id = match Params::parse(q.as_deref()).int("id") {
        Ok(Some(id)) => id,
        Ok(None) => return XrpcError::invalid_request("id is required").into_response(),
        Err(e) => return e.into_response(),
    };
    match get_report_view(&st, &did, role, id).await {
        Ok(v) => axum::Json(v).into_response(),
        Err(e) => e.into_response(),
    }
}

/// The `getLatestReport` answer for the caller `did`: the origin labeler's latest report.
///
/// # Errors
///
/// `400 NotFound` when there is no report, or a database error.
pub async fn latest_report_view(st: &AppState, did: &str) -> Result<Value, Error> {
    let row: Option<ReportRow> = sqlx::query_as(&format!(
        "SELECT {REPORT_COLUMNS} FROM {REPORT_FROM} WHERE r.labeler_id = $1
         ORDER BY r.id DESC LIMIT 1"
    ))
    .bind(st.origin.labeler_id)
    .fetch_optional(&st.pool)
    .await?;
    match row {
        Some(r) => Ok(json!({"report": report_view(st, Reader::Member(did), &r, None).await?})),
        None => Err(not_found("No report found".to_owned()).into()),
    }
}

/// `GET /xrpc/tools.ozone.report.getLatestReport`.
pub async fn get_latest_report(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let did = match member(&st, &headers, GET_LATEST_REPORT).await {
        Ok((did, _)) => did,
        Err(e) => return e.into_response(),
    };
    match latest_report_view(&st, &did).await {
        Ok(v) => axum::Json(v).into_response(),
        Err(e) => e.into_response(),
    }
}
