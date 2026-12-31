//! `tools.ozone.report.closeReport`, for a role with `cases.triage`: one
//! report closed, with an existing action or as no-action. The answer is
//! `{closed}`: `false` when it was already closed, or is under review and
//! `overrideActiveReview` is not set.
//!
//! In this order, every refusal writing nothing:
//!
//! 1. the shape (a field not known here is refused), `meta`, the note;
//! 2. the report, locked: missing, another labeler's, or in a queue hidden
//!    from the caller ([`QueueAccess`], by the queue it is in under the
//!    lock) is one answer, `400 ReportNotFound`. This is the one ticket
//!    write that checks the queue, as in Ozone;
//! 3. already closed: `false`; assigned, escalated or permanently claimed
//!    without the override: `false`;
//! 4. `actionEventId` ([`links::public_action`]): `400 InvalidActionEvent`,
//!    one text for every reason;
//! 5. the close: its activity, the link and the reporter's notification, in
//!    the same transaction.
//!
//! No event is written. The lexicon's `InvalidStateTransition` is never
//! given: every status but `closed` may close.

#[cfg(test)]
pub(crate) mod tests;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::activities::report_not_found;
use super::close::at_least_one;
use super::reads::triage_member;
use crate::db::OrderedTx;
use crate::error::{Error, XrpcError};
use crate::intake::tx_error;
use crate::model::queues::QueueAccess;
use crate::model::reports::closing::{self, ActionNote, Link, Part, Row};
use crate::model::reports::store::{
    BULK_ELIGIBLE, ReportRef, check_notes, find_report, report_state,
};
use crate::model::reports::{
    ActivityType, ReportAction, ReportStatus, check_caller_meta, close_meta, links,
};
use crate::xrpc::AppState;
use crate::xrpc::input::{DEFAULT_JSON_LIMIT, read_known};

/// `tools.ozone.report.closeReport`.
pub const CLOSE_REPORT: &str = "tools.ozone.report.closeReport";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Input {
    report_id: i64,
    #[serde(default)]
    action_event_id: Option<i64>,
    #[serde(default)]
    override_active_review: Option<bool>,
    #[serde(default)]
    internal_note: Option<String>,
    #[serde(default)]
    is_automated: Option<bool>,
    #[serde(default)]
    meta: Option<Value>,
}

/// The input's fields.
const FIELDS: [&str; 6] = [
    "reportId",
    "actionEventId",
    "overrideActiveReview",
    "internalNote",
    "isAutomated",
    "meta",
];

/// A checked `closeReport` request.
#[derive(Debug, Clone, PartialEq)]
pub struct CloseOne {
    /// The report.
    pub report_id: i64,
    /// The event to link the close to.
    pub action_event_id: Option<i64>,
    /// Close it although it is under review.
    pub override_active_review: bool,
    /// The note on the close activity.
    pub internal_note: Option<String>,
    /// Automated (default false).
    pub is_automated: bool,
    /// The caller's `meta`, checked.
    pub meta: Option<Map<String, Value>>,
}

/// The request in `body`.
///
/// # Errors
///
/// `400 InvalidRequest`.
pub fn parse_request(body: &[u8]) -> Result<CloseOne, XrpcError> {
    let input: Input = read_known(body, DEFAULT_JSON_LIMIT, &FIELDS)?;
    at_least_one("reportId", Some(input.report_id))?;
    at_least_one("actionEventId", input.action_event_id)?;
    let meta = input
        .meta
        .as_ref()
        .map(|m| check_caller_meta(m).cloned())
        .transpose()?;
    Ok(CloseOne {
        report_id: input.report_id,
        action_event_id: input.action_event_id,
        override_active_review: input.override_active_review.unwrap_or(false),
        internal_note: input.internal_note,
        is_automated: input.is_automated.unwrap_or(false),
        meta,
    })
}

/// `400 InvalidActionEvent`.
fn invalid_action_event() -> XrpcError {
    XrpcError::bad_request(
        "InvalidActionEvent",
        "actionEventId must reference an action on the reported subject or its owning account",
    )
}

/// Steps 2 to 5 in `tx`.
async fn close(
    tx: &mut OrderedTx,
    labeler_id: i64,
    req: &CloseOne,
    access: &QueueAccess,
    created_by: &str,
) -> Result<bool, XrpcError> {
    let db = |e: sqlx::Error| Error::from(e).to_xrpc();
    let by = ReportRef::Id(req.report_id);
    let missing = || report_not_found(by);
    let (id, _) = find_report(tx.conn(), labeler_id, by)
        .await
        .map_err(db)?
        .ok_or_else(missing)?;
    tx.lock_report_rows(&[id]).await.map_err(tx_error)?;
    let state = report_state(tx.conn(), id)
        .await
        .map_err(db)?
        .filter(|s| access.can_access(s.queue_id))
        .ok_or_else(missing)?;
    if state.status() == ReportStatus::Closed {
        return Ok(false);
    }
    if !req.override_active_review {
        let free: bool = sqlx::query_scalar(&format!(
            "SELECT EXISTS (SELECT 1 FROM report r WHERE r.id = $1 AND {BULK_ELIGIBLE})"
        ))
        .bind(id)
        .fetch_one(tx.conn())
        .await
        .map_err(db)?;
        if !free {
            return Ok(false);
        }
    }
    if let Some(event) = req.action_event_id
        && !links::public_action(tx.conn(), labeler_id, event, state.event_id)
            .await
            .map_err(db)?
    {
        return Err(invalid_action_event());
    }
    let now = tx.report_now().await.map_err(db)?;
    let meta = Some(close_meta(
        req.meta.as_ref(),
        &state.report_type,
        req.action_event_id,
    ));
    let part = Part {
        action: ReportAction::Activity(ActivityType::Close),
        link: req.action_event_id.map_or(Link::None, Link::AppendOnce),
        action_note: ActionNote::Keep,
        internal_note: req.internal_note.as_deref(),
        public_note: None,
        appeal_meta: meta.clone(),
        meta,
        is_automated: req.is_automated,
        created_by,
        schedule: None,
    };
    let row = Row {
        id,
        status: state.status,
        report_type: state.report_type,
        closure_pending: state.closure_pending,
    };
    let closed = closing::write(tx.conn(), &[row], &part, now)
        .await
        .map_err(db)?;
    Ok(!closed.is_empty())
}

/// Close `req`'s report in labeler `labeler_id`'s case space by
/// `created_by`, who sees the queues of `access`; whether it closed.
///
/// # Errors
///
/// The refusals of the module docs, or `500`; nothing is written.
pub async fn close_report_as(
    pool: &sqlx::PgPool,
    labeler_id: i64,
    req: &CloseOne,
    access: &QueueAccess,
    created_by: &str,
) -> Result<bool, XrpcError> {
    let db = |e: sqlx::Error| Error::from(e).to_xrpc();
    let note = req.internal_note.as_deref();
    check_notes(pool, labeler_id, &[("internalNote", note)]).await?;
    let mut tx = OrderedTx::begin(pool).await.map_err(db)?;
    match close(&mut tx, labeler_id, req, access, created_by).await {
        Ok(closed) => {
            tx.commit().await.map_err(db)?;
            Ok(closed)
        }
        Err(e) => {
            let _ = tx.rollback().await;
            Err(e)
        }
    }
}

/// `POST /xrpc/tools.ozone.report.closeReport`.
pub async fn close_report(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let run = async {
        let (did, role) = triage_member(&st, &headers, CLOSE_REPORT).await?;
        let req = parse_request(&body)?;
        let access = QueueAccess::for_caller(&st.pool, &did, role)
            .await
            .map_err(|e| Error::from(e).to_xrpc())?;
        close_report_as(&st.pool, st.origin.labeler_id, &req, &access, &did).await
    };
    match run.await {
        Ok(closed) => axum::Json(json!({"closed": closed})).into_response(),
        Err(e) => e.into_response(),
    }
}
