//! `tools.ozone.report.closeReports`, for a role with `cases.triage`.
//!
//! `subject` is a DID (that account's account-level reports) or an AT-URI
//! (that record's); `includeAllOwned` with a DID widens it to every report
//! on the DID and with an AT-URI is `400 InvalidRequest`. The eligible set:
//! not `closed`, `assigned` or `escalated`, no permanent claim; of
//! `reportTypes` when non-empty; minus `excludedReportTypes`. Each is closed
//! with a `closeActivity` (the input's `internalNote` and `isAutomated`, the
//! filtered `meta` plus `resolution: "noAction"` and, on an appeal report,
//! `appealOutcome: "denied"`). No event is written.
//!
//! **Batches, not atomic** (a deliberate divergence from Ozone): each batch
//! of at most
//! [`BATCH`] reports is its own report-layer transaction, selecting the
//! candidates with `id >` the highest id the previous batch examined, locking
//! them in ascending id, re-checking eligibility under the lock, and
//! stamping its own report-clock read. A failure leaves earlier batches
//! closed and answers the error; a retry closes the rest. The answer counts
//! every batch.

#![deny(clippy::wildcard_enum_match_arm)]

#[cfg(test)]
mod tests;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::reads::triage_member;
use crate::db::OrderedTx;
use crate::error::{Error, XrpcError};
use crate::intake::tx_error;
use crate::model::reports::store::{BULK_ELIGIBLE, NewActivity, apply_transition, insert_activity};
use crate::model::reports::{
    ActivityType, ReportAction, ReportStatus, check_caller_meta, check_no_nul,
    manual_activity_meta, transition,
};
use crate::xrpc::AppState;
use crate::xrpc::input::{DEFAULT_JSON_LIMIT, read_json};

/// `tools.ozone.report.closeReports`.
pub const CLOSE_REPORTS: &str = "tools.ozone.report.closeReports";

/// The most reports one batch closes.
pub const BATCH: i64 = 500;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Input {
    subject: String,
    #[serde(default)]
    include_all_owned: Option<bool>,
    #[serde(default)]
    report_types: Option<Vec<String>>,
    #[serde(default)]
    excluded_report_types: Option<Vec<String>>,
    #[serde(default)]
    internal_note: Option<String>,
    #[serde(default)]
    is_automated: Option<bool>,
    #[serde(default)]
    meta: Option<Value>,
}

/// A checked `closeReports` request.
#[derive(Debug, Clone, PartialEq)]
pub struct CloseRequest {
    /// The subject's reports: Ozone's `findReportsForSubject` by kind (a
    /// message URI by its id alone, a conversation URI by its convo id with
    /// no message, a DID the account key).
    pub key: crate::model::subject::ReportKey,
    /// Every report on the DID (a DID subject only).
    pub include_all_owned: bool,
    /// Only these reasons, when non-empty.
    pub report_types: Vec<String>,
    /// Never these reasons.
    pub excluded_report_types: Vec<String>,
    /// The note on each close activity.
    pub internal_note: Option<String>,
    /// Automated (default false).
    pub is_automated: bool,
    /// The caller's `meta`, checked.
    pub meta: Option<Map<String, Value>>,
}

/// The request in `body`, checked before any transaction.
///
/// # Errors
///
/// `400 InvalidRequest`.
pub fn parse_request(body: &[u8]) -> Result<CloseRequest, XrpcError> {
    let input: Input = read_json(body, DEFAULT_JSON_LIMIT)?;
    let key = if input.subject.starts_with("at://") {
        crate::model::subject::ReportKey::from_param(&input.subject)
            .map_err(|_| XrpcError::invalid_request("Invalid AT-URI"))?
    } else if input.subject.starts_with("did:") {
        crate::model::subject::ReportKey::from_param(&input.subject)
            .map_err(|_| XrpcError::invalid_request("Subject must be a DID or an AT-URI"))?
    } else {
        return Err(XrpcError::invalid_request(
            "Subject must be a DID or an AT-URI",
        ));
    };
    let include_all_owned = input.include_all_owned.unwrap_or(false);
    let account = key.kind() == crate::model::subject::SubjectType::Account
        && !input.subject.starts_with("at://");
    if include_all_owned && !account {
        return Err(XrpcError::invalid_request(
            "includeAllOwned is only valid for account subjects",
        ));
    }
    if let Some(n) = &input.internal_note {
        check_no_nul("internalNote", n)?;
    }
    let meta = input
        .meta
        .as_ref()
        .map(|m| check_caller_meta(m).cloned())
        .transpose()?;
    Ok(CloseRequest {
        key,
        include_all_owned,
        report_types: input.report_types.unwrap_or_default(),
        excluded_report_types: input.excluded_report_types.unwrap_or_default(),
        internal_note: input.internal_note,
        is_automated: input.is_automated.unwrap_or(false),
        meta,
    })
}

/// The SQL scope of `req` on `report r` in labeler `labeler_id`'s case space:
/// the subject's report key, or every report of the DID with
/// `includeAllOwned`.
fn candidates(
    labeler_id: i64,
    req: &CloseRequest,
    after: i64,
) -> sqlx::QueryBuilder<'static, sqlx::Postgres> {
    let mut qb = sqlx::QueryBuilder::new("SELECT r.id FROM report r WHERE r.labeler_id = ");
    qb.push_bind(labeler_id);
    if req.include_all_owned {
        qb.push(" AND r.did = ").push_bind(req.key.did().to_owned());
    } else {
        qb.push(" AND ");
        req.key.push_where(&mut qb, "r");
    }
    qb.push(format!(" AND {BULK_ELIGIBLE}"));
    if !req.report_types.is_empty() {
        qb.push(" AND r.report_type = ANY(")
            .push_bind(req.report_types.clone())
            .push(")");
    }
    if !req.excluded_report_types.is_empty() {
        qb.push(" AND NOT (r.report_type = ANY(")
            .push_bind(req.excluded_report_types.clone())
            .push("))");
    }
    qb.push(" AND r.id > ")
        .push_bind(after)
        .push(" ORDER BY r.id LIMIT ")
        .push_bind(BATCH);
    qb
}

/// One batch: the ids it closed and the highest id it examined (`None`
/// when there was nothing left).
async fn batch(
    pool: &sqlx::PgPool,
    labeler_id: i64,
    req: &CloseRequest,
    after: i64,
    created_by: &str,
) -> Result<Option<(Vec<i64>, i64)>, XrpcError> {
    let db = |e: sqlx::Error| Error::from(e).to_xrpc();
    let mut tx = OrderedTx::begin(pool).await.map_err(db)?;
    let r = async {
        let ids: Vec<i64> = candidates(labeler_id, req, after)
            .build_query_scalar()
            .fetch_all(tx.conn())
            .await
            .map_err(db)?;
        let Some(&last) = ids.last() else {
            return Ok(None);
        };
        tx.lock_report_rows(&ids).await.map_err(tx_error)?;
        // Re-check under the lock: another writer may have closed, claimed
        // or escalated one since the read.
        let locked: Vec<(i64, String, String)> = {
            let mut qb = sqlx::QueryBuilder::new(
                "SELECT r.id, r.status, r.report_type FROM report r WHERE r.id = ANY(",
            );
            qb.push_bind(ids.clone())
                .push(format!(") AND {BULK_ELIGIBLE} ORDER BY r.id"));
            qb.build_query_as().fetch_all(tx.conn()).await.map_err(db)?
        };
        let now = tx.report_now().await.map_err(db)?;
        let mut closed = Vec::new();
        for (id, status, report_type) in locked {
            let from = ReportStatus::parse(&status).unwrap_or(ReportStatus::Open);
            let Ok(Some(t)) = transition(from, ReportAction::Activity(ActivityType::Close)) else {
                continue;
            };
            apply_transition(tx.conn(), id, &t, now, false)
                .await
                .map_err(db)?;
            insert_activity(
                tx.conn(),
                &NewActivity {
                    report_id: id,
                    activity: ActivityType::Close,
                    previous_status: Some(t.from),
                    internal_note: req.internal_note.as_deref(),
                    public_note: None,
                    meta: manual_activity_meta(
                        ActivityType::Close,
                        req.meta.as_ref(),
                        &report_type,
                    ),
                    is_automated: req.is_automated,
                    created_by,
                    created_at: now,
                },
            )
            .await
            .map_err(db)?;
            // The reporter's notification for this close was written with
            // its activity, in this batch's transaction.
            closed.push(id);
        }
        Ok(Some((closed, last)))
    }
    .await;
    match r {
        Ok(out) => {
            tx.commit().await.map_err(db)?;
            Ok(out)
        }
        Err(e) => {
            let _ = tx.rollback().await;
            Err(e)
        }
    }
}

/// Close `req`'s reports in labeler `labeler_id`'s case space by
/// `created_by`, batch after batch; the ids closed, ascending.
///
/// # Errors
///
/// A batch's error (`500`); earlier batches stay committed.
pub async fn close_reports_as(
    pool: &sqlx::PgPool,
    labeler_id: i64,
    req: &CloseRequest,
    created_by: &str,
) -> Result<Vec<i64>, XrpcError> {
    let mut all = Vec::new();
    let mut after = 0;
    while let Some((closed, last)) = batch(pool, labeler_id, req, after, created_by).await? {
        all.extend(closed);
        after = last;
    }
    Ok(all)
}

/// `POST /xrpc/tools.ozone.report.closeReports`.
pub async fn close_reports(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (did, _) = match triage_member(&st, &headers, CLOSE_REPORTS).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let req = match parse_request(&body) {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    match close_reports_as(&st.pool, st.origin.labeler_id, &req, &did).await {
        Ok(ids) => axum::Json(json!({"closedCount": ids.len(), "reportIds": ids})).into_response(),
        Err(e) => e.into_response(),
    }
}
