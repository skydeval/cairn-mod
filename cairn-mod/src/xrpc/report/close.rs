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
//! - `reportId` also closes that report, an active review or one of another
//!   type included, unless its type is excluded. One that is not on the
//!   subject, already closed or missing is no error: it is absent from
//!   `reportIds`. On a message URI, which does not say the conversation, the
//!   report must be the message's, and its conversation narrows the rest.
//! - `actionEventId` links each close to an existing event instead
//!   ([`links::closing_event`]); a message's own event narrows the rest to
//!   its conversation.
//!
//! These checks and the note's are at the start of [`close_reports_as`],
//! which cairn's own form calls too. Events and a report's subject never
//! change, so one run of them holds for every batch. A field not known here
//! is refused.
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
pub(crate) mod link_tests;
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
use crate::model::events::APPEAL_REASONS;
use crate::model::reports::closing::{self, ActionNote, Among, Link, Part, Scope, Target};
use crate::model::reports::links::{self, Fits};
use crate::model::reports::store::check_notes;
use crate::model::reports::{ActivityType, ReportAction, check_caller_meta, close_meta};
use crate::model::subject::ReportKey;
use crate::model::subject::keys::REPORT_KEY_COLUMNS;
use crate::xrpc::AppState;
use crate::xrpc::input::{DEFAULT_JSON_LIMIT, read_known};

/// `tools.ozone.report.closeReports`.
pub const CLOSE_REPORTS: &str = "tools.ozone.report.closeReports";

/// The most reports one batch closes.
pub const BATCH: i64 = closing::BATCH as i64;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Input {
    subject: String,
    #[serde(default)]
    include_all_owned: Option<bool>,
    #[serde(default)]
    report_id: Option<i64>,
    #[serde(default)]
    action_event_id: Option<i64>,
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

/// The input's fields.
const FIELDS: [&str; 9] = [
    "subject",
    "includeAllOwned",
    "reportId",
    "actionEventId",
    "reportTypes",
    "excludedReportTypes",
    "internalNote",
    "isAutomated",
    "meta",
];

/// A checked `closeReports` request.
#[derive(Debug, Clone, PartialEq)]
pub struct CloseRequest {
    /// The subject's reports: Ozone's `findReportsForSubject` by kind (a
    /// message URI by its id alone, a conversation URI by its convo id with
    /// no message, a DID the account key).
    pub key: crate::model::subject::ReportKey,
    /// Every report on the DID (a DID subject only).
    pub include_all_owned: bool,
    /// This report too, whatever its review or type.
    pub report_id: Option<i64>,
    /// The event to link each close to.
    pub action_event_id: Option<i64>,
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

/// An id the lexicon wants at least 1.
pub(super) fn at_least_one(field: &'static str, id: Option<i64>) -> Result<(), XrpcError> {
    if id.is_some_and(|id| id < 1) {
        return Err(XrpcError::invalid_request(format!(
            "{field} must be at least 1"
        )));
    }
    Ok(())
}

/// The request in `body`, checked before any transaction.
///
/// # Errors
///
/// `400 InvalidRequest`.
pub fn parse_request(body: &[u8]) -> Result<CloseRequest, XrpcError> {
    let input: Input = read_known(body, DEFAULT_JSON_LIMIT, &FIELDS)?;
    at_least_one("reportId", input.report_id)?;
    at_least_one("actionEventId", input.action_event_id)?;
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
    let meta = input
        .meta
        .as_ref()
        .map(|m| check_caller_meta(m).cloned())
        .transpose()?;
    Ok(CloseRequest {
        key,
        include_all_owned,
        report_id: input.report_id,
        action_event_id: input.action_event_id,
        report_types: input.report_types.unwrap_or_default(),
        excluded_report_types: input.excluded_report_types.unwrap_or_default(),
        internal_note: input.internal_note,
        is_automated: input.is_automated.unwrap_or(false),
        meta,
    })
}

impl CloseRequest {
    /// The subject whose reports close: the request's, a message narrowed to
    /// the conversation of `reportId` or of `actionEventId`.
    async fn narrowed(
        &self,
        conn: &mut sqlx::PgConnection,
        labeler_id: i64,
    ) -> Result<ReportKey, XrpcError> {
        let db = |e: sqlx::Error| Error::from(e).to_xrpc();
        let (_, mut convo, message) = self.key.storage();
        if let (Some(id), Some(_)) = (self.report_id, &message) {
            let report: Option<ReportKey> = sqlx::query_as(&format!(
                "SELECT {REPORT_KEY_COLUMNS} FROM report WHERE id = $1 AND labeler_id = $2"
            ))
            .bind(id)
            .bind(labeler_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(db)?;
            let (_, found, of) = report
                .filter(|r| r.did() == self.key.did())
                .map(|r| r.storage())
                .unwrap_or_default();
            if of != message {
                return Err(XrpcError::invalid_request(
                    "reportId must match the message subject",
                ));
            }
            convo = Some(found.unwrap_or_default());
        }
        if let Some(id) = self.action_event_id {
            let all = self.include_all_owned;
            match links::closing_event(conn, labeler_id, id, &self.key, all)
                .await
                .map_err(db)?
            {
                Fits::Yes => {}
                Fits::No => {
                    return Err(XrpcError::invalid_request(
                        "actionEventId must reference a report-closing event on the subject or \
                         its owning account",
                    ));
                }
                Fits::Message(of) => {
                    if convo.is_some_and(|c| c != of) {
                        return Err(XrpcError::invalid_request(
                            "reportId and actionEventId must target the same message",
                        ));
                    }
                    convo = Some(of);
                }
            }
        }
        Ok(match message {
            Some(m) => ReportKey::message(self.key.did(), &m, convo.as_deref()),
            None => self.key.clone(),
        })
    }

    /// The reports a close would reach in labeler `labeler_id`'s case space
    /// once `ahead` has happened, ascending, read with no lock: what a
    /// preview shows. A message is not narrowed to a conversation.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn reach(
        &self,
        conn: &mut sqlx::PgConnection,
        labeler_id: i64,
        ahead: &closing::Ahead,
    ) -> Result<Vec<i64>, sqlx::Error> {
        let target = self.target(labeler_id, self.key.clone());
        let rows = closing::matching(conn, &target, Among::Any).await?;
        let asked = closing::Asked {
            ids: &target.ids,
            types: &target.types,
            all: target.all,
            any_review: false,
            key: self.key.clone(),
        };
        Ok(closing::ids_of(&ahead.apply(rows, &asked)))
    }

    /// The reports `self` reaches in labeler `labeler_id`'s case space, with
    /// `key` its [`CloseRequest::narrowed`] subject.
    fn target(&self, labeler_id: i64, key: ReportKey) -> Target {
        let scope = if self.include_all_owned {
            Scope::AllOwned
        } else {
            Scope::Exact(key)
        };
        Target {
            ids: self.report_id.into_iter().collect(),
            types: self.report_types.clone(),
            all: self.report_types.is_empty(),
            excluded_types: self.excluded_report_types.clone(),
            ..Target::new(labeler_id, self.key.did(), scope)
        }
    }
}

/// One batch: the ids it closed and the highest id it examined (`None`
/// when there was nothing left).
async fn batch(
    pool: &sqlx::PgPool,
    target: &Target,
    after: i64,
    part: &Part<'_>,
) -> Result<Option<(Vec<i64>, i64)>, XrpcError> {
    let db = |e: sqlx::Error| Error::from(e).to_xrpc();
    let mut tx = OrderedTx::begin(pool).await.map_err(db)?;
    let r = async {
        let page = Among::After {
            id: after,
            limit: BATCH,
        };
        let ids = closing::ids_of(
            &closing::matching(tx.conn(), target, page)
                .await
                .map_err(db)?,
        );
        let Some(&last) = ids.last() else {
            return Ok(None);
        };
        tx.lock_report_rows(&ids).await.map_err(tx_error)?;
        // Re-check under the lock: another writer may have closed, claimed
        // or escalated one since the read.
        let locked = closing::matching(tx.conn(), target, Among::Ids(&ids))
            .await
            .map_err(db)?;
        let now = tx.report_now().await.map_err(db)?;
        // Each reporter's notification is written with the close's activity,
        // in this batch's transaction.
        let closed = closing::write(tx.conn(), &locked, part, now)
            .await
            .map_err(db)?;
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
/// A refused note, `reportId` or `actionEventId` (`400`), before the first
/// batch; else a batch's error (`500`), with earlier batches committed.
pub async fn close_reports_as(
    pool: &sqlx::PgPool,
    labeler_id: i64,
    req: &CloseRequest,
    created_by: &str,
) -> Result<Vec<i64>, XrpcError> {
    let note = req.internal_note.as_deref();
    check_notes(pool, labeler_id, &[("internalNote", note)]).await?;
    let key = {
        let mut c = pool.acquire().await.map_err(|e| Error::from(e).to_xrpc())?;
        req.narrowed(&mut c, labeler_id).await?
    };
    let target = req.target(labeler_id, key);
    let meta = |reason| Some(close_meta(req.meta.as_ref(), reason, req.action_event_id));
    let part = Part {
        action: ReportAction::Activity(ActivityType::Close),
        link: req.action_event_id.map_or(Link::None, Link::AppendOnce),
        action_note: ActionNote::Keep,
        internal_note: note,
        public_note: None,
        meta: meta(""),
        appeal_meta: meta(APPEAL_REASONS[0]),
        is_automated: req.is_automated,
        created_by,
        schedule: None,
    };
    let mut all = Vec::new();
    let mut after = 0;
    while let Some((closed, last)) = batch(pool, &target, after, &part).await? {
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
