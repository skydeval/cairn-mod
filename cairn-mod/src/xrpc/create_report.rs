//! `com.atproto.moderation.createReport` (, "Intake for a
//! record subject",,).
//!
//! In this order, each refusal writing no row:
//!
//! 1. the service JWT for this method, `aud` the public labeler's DID (the
//!    service identity) in either form; a token addressed to the private
//!    labeler is the one `401`; any caller may report,
//!    unless the labeler is set to "community only": then only a token with
//!    an accepted community claim, else `403 CommunityOnly`
//!    ([`crate::model::labeler::reporting`]);
//! 2. the body: `reasonType`, an optional `reason` (at most 20,000 bytes,
//!    no NUL), and a `com.atproto.admin.defs#repoRef` or
//!    `com.atproto.repo.strongRef` subject (a moderable collection, a record
//!    CID), and an optional `modTool` (,: checked by
//!    [`crate::model::events::mod_tool::parse`], stored on the event);
//! 3. for an appeal reason, the reporter is the subject's DID (`403
//!    Forbidden`, check 1); then the reason against the configured
//!    list, not via an appview lookup: `400 InvalidReasonType`. An
//!    appeal's pending check runs in the event transaction (check 3);
//! 4. a reporter whose account status row is taken down may file only
//!    appeals: `403 AccountTakedown`;
//! 5. the intake ([`crate::intake::Intake::file_report`]): scope, the
//!    capture read, the event transaction; within the request's 10 s
//!    budget.
//!
//! The answer is Ozone's: `{id, reasonType, reason, subject, reportedBy,
//! createdAt}`, `id` the event's.

#[cfg(test)]
mod tests;

use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde::Deserialize;
use serde_json::{Value, json};

use super::AppState;
use super::compat::time;
use super::input::{DEFAULT_JSON_LIMIT, read_json};
use crate::clients::pds::RecordSource;
use crate::error::XrpcError;
use crate::intake::{AuthorResolver, Intake, Report};
use crate::model::cid::RecordCid;
use crate::model::events::appeal::check_reporter;
use crate::model::events::{APPEAL_REASONS, mod_tool};
use crate::model::labeler::Live;
use crate::model::labeler::reporting;
use crate::model::reasons::ReasonList;
use crate::model::reports::check_no_nul;
use crate::model::scope::{MembershipSource, Path};
use crate::model::snapshot::chain::{AppviewSource, IndexSource};
use crate::model::snapshot::e5::RequestBudget;
use crate::model::subject::Subject;

/// The method's NSID.
pub const CREATE_REPORT: &str = "com.atproto.moderation.createReport";

/// The longest a report's answer waits for the thread above a reported
/// post ([`Intake::capture_ancestors`]).
pub const ANCESTOR_WAIT: std::time::Duration = std::time::Duration::from_secs(4);

/// `reason`'s lexicon `maxLength` (bytes).
pub const MAX_REASON_BYTES: usize = 20_000;

const STRONG_REF: &str = "com.atproto.repo.strongRef";
const REPO_REF: &str = "com.atproto.admin.defs#repoRef";

/// The route's state.
#[derive(Debug)]
pub struct ReportRoute<M, I, R, A, D> {
    /// The XRPC state (the verifier, the pool).
    pub app: AppState,
    /// The intake.
    pub intake: Arc<Intake<M, I, R, A, D>>,
    /// The accepted reasons: the primary's, live.
    pub reasons: Live<ReasonList>,
}

impl<M, I, R, A, D> Clone for ReportRoute<M, I, R, A, D> {
    fn clone(&self) -> Self {
        Self {
            app: self.app.clone(),
            intake: self.intake.clone(),
            reasons: self.reasons.clone(),
        }
    }
}

/// The `createReport` route, to merge into the public origin's router.
pub fn routes<M, I, R, A, D>(route: ReportRoute<M, I, R, A, D>) -> Router
where
    M: MembershipSource + 'static,
    I: IndexSource + 'static,
    R: RecordSource + 'static,
    A: AppviewSource + 'static,
    D: AuthorResolver + 'static,
{
    Router::new()
        .route(
            &format!("/xrpc/{CREATE_REPORT}"),
            post(create_report::<M, I, R, A, D>),
        )
        .with_state(route)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Input {
    reason_type: String,
    #[serde(default)]
    reason: Option<String>,
    subject: Value,
    #[serde(default)]
    mod_tool: Option<Value>,
}

fn invalid(msg: &'static str) -> XrpcError {
    XrpcError::invalid_request(msg)
}

/// The subject and, for a record, its canonical CID (`createReport` and
/// `emitEvent` share it).
pub(crate) fn parse_subject(v: &Value) -> Result<(Subject, Option<String>), XrpcError> {
    let field = |k: &str| v.get(k).and_then(Value::as_str);
    let record = match field("$type") {
        Some(STRONG_REF) => true,
        Some(REPO_REF) => false,
        Some(_) => return Err(invalid("subject must be a repoRef or a strongRef")),
        None => v.get("uri").is_some(),
    };
    if record {
        let uri = field("uri").ok_or_else(|| invalid("subject.uri is required"))?;
        let cid = field("cid").ok_or_else(|| invalid("subject.cid is required"))?;
        let subject = Subject::record(uri)?;
        let cid = RecordCid::parse(cid)
            .map_err(|_| invalid("subject.cid is not a record CID"))?
            .canonical();
        Ok((subject, Some(cid)))
    } else {
        let did = field("did").ok_or_else(|| invalid("subject.did is required"))?;
        Ok((Subject::account(did)?, None))
    }
}

fn subject_json(subject: &Subject, cid: Option<&str>) -> Value {
    match subject.uri() {
        Some(uri) => json!({"$type": STRONG_REF, "uri": uri, "cid": cid}),
        None => json!({"$type": REPO_REF, "did": subject.did()}),
    }
}

/// Whether `did`'s account status row in labeler `labeler_id`'s case space
/// is taken down ( C1: Ozone's rule, per labeler).
///
/// # Errors
///
/// A database error.
pub async fn reporter_taken_down(
    pool: &sqlx::PgPool,
    labeler_id: i64,
    did: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT coalesce((SELECT takendown FROM moderation_subject_status
                          WHERE did = $1 AND record_path = '' AND labeler_id = $2), false)",
    )
    .bind(did)
    .bind(labeler_id)
    .fetch_one(pool)
    .await
}

fn account_takedown() -> XrpcError {
    XrpcError::new(
        StatusCode::FORBIDDEN,
        "AccountTakedown",
        Some("Report not accepted from takendown account"),
    )
}

async fn create_report<M, I, R, A, D>(
    State(st): State<ReportRoute<M, I, R, A, D>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response
where
    M: MembershipSource,
    I: IndexSource,
    R: RecordSource,
    A: AppviewSource,
    D: AuthorResolver,
{
    match handle(&st, &headers, &body).await {
        Ok(v) => axum::Json(v).into_response(),
        Err(e) => e.into_response(),
    }
}

/// `createReport` on a moderation labeler's origin: the report goes into
/// the origin's labeler's case space.
async fn handle<M, I, R, A, D>(
    st: &ReportRoute<M, I, R, A, D>,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Value, XrpcError>
where
    M: MembershipSource,
    I: IndexSource,
    R: RecordSource,
    A: AppviewSource,
    D: AuthorResolver,
{
    handle_for(st, st.app.origin.labeler_id, headers, body).await
}

/// `createReport` to labeler `labeler_id` (the module docs' steps).
pub(crate) async fn handle_for<M, I, R, A, D>(
    st: &ReportRoute<M, I, R, A, D>,
    labeler_id: i64,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Value, XrpcError>
where
    M: MembershipSource,
    I: IndexSource,
    R: RecordSource,
    A: AppviewSource,
    D: AuthorResolver,
{
    let budget = RequestBudget::start();
    let caller = super::caller(&st.app, headers, CREATE_REPORT).await?;
    // A labeler set to "community only" takes a report only with an
    // accepted community claim on the verified token, before the body is
    // read (`crate::model::labeler::reporting`).
    if let Some(entry) = st.app.registry.entry(labeler_id) {
        reporting::check(
            &entry.labeler.get().reporting,
            caller.community_client.as_deref(),
        )?;
    }
    let input: Input = read_json(body, DEFAULT_JSON_LIMIT)?;
    let (subject, cid) = parse_subject(&input.subject)?;
    // : the labeler reported to, and its identity for
    // the subject, before any read or lock; a private post on a labeler
    // with no twin is `400 SubjectOutOfScope`.
    st.app
        .labelers
        .route(labeler_id, &subject)
        .map_err(crate::model::labels::RouteError::to_xrpc)?;
    if let Some(r) = &input.reason {
        if r.len() > MAX_REASON_BYTES {
            return Err(invalid("reason is too long"));
        }
        check_no_nul("reason", r)?;
    }
    // : `modTool` is checked with the body, before any read.
    let mod_tool = input
        .mod_tool
        .as_ref()
        .map(mod_tool::parse)
        .transpose()?
        .map(mod_tool::ModTool::into_bytes);
    // order for an appeal: the reporter is the subject's DID, then
    // the reason is listed, then (in the transaction) none is pending.
    let appeal = APPEAL_REASONS.contains(&input.reason_type.as_str());
    if appeal {
        check_reporter(&caller.did, &subject)?;
    }
    st.reasons.get().check(&input.reason_type)?;
    if !appeal
        && reporter_taken_down(&st.app.pool, labeler_id, &caller.did)
            .await
            .map_err(|e| crate::error::Error::from(e).to_xrpc())?
    {
        return Err(account_takedown());
    }
    let report = Report {
        subject,
        cid,
        reason_type: input.reason_type,
        reason: input.reason,
        created_by: caller.did,
        path: Path::CreateReport { appeal },
        mod_tool,
        labeler_id,
    };
    let filed = st.intake.file_report(&report, budget.deadline()).await?;
    // The thread above a reported post, for the report screen: read once
    // the report has committed, within what is left of the request's budget
    // and at most ANCESTOR_WAIT; a failure leaves the report as filed.
    if let Some(uri) = report.subject.uri() {
        let until = budget
            .deadline()
            .min(tokio::time::Instant::now() + ANCESTOR_WAIT);
        match tokio::time::timeout_at(until, st.intake.capture_ancestors(&uri)).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => tracing::warn!(event = "ancestor_capture_failed", uri = %uri, error = %e),
            Err(_) => tracing::info!(event = "ancestor_capture_timed_out", uri = %uri),
        }
    }
    let mut out = json!({
        "id": filed.event_id,
        "reasonType": report.reason_type,
        "subject": subject_json(&report.subject, report.cid.as_deref()),
        "reportedBy": report.created_by,
        "createdAt": time(filed.created_at),
    });
    if let Some(r) = report.reason {
        out["reason"] = Value::String(r);
    }
    Ok(out)
}
