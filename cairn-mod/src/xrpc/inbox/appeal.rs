//! `POST /xrpc/tools.ozone.inbox.appealActionedSubject`. Any authenticated
//! DID may call it for its own subjects; an
//! active member may file on an author's behalf.
//!
//! The checks and rows are [`crate::model::inbox::inbox_appeal`]; the
//! transaction is [`crate::intake::Intake::file_inbox_appeal`]. The appeal
//! is filed in the origin's labeler, except the taken-down screen's account
//! appeal on the primary's origin (`filing_labelers`). After the
//! commit, the answer is the subject's `subjectView` itself, `isRead`
//! against the subject DID's `subjects` watermark, its `subject` the
//! appealed subject with the CID the checks decided. When every action on it
//! predates the inbox start, the view has no `latestAction` or `actionCount`
//! and none of their dates. The appeal writes no
//! notification; its ticket's close does.

use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde_json::Value;

use super::seen::{Section, watermarks};
use super::subjects::{Ctx, action_view, appealed_subject};
use super::{APPEAL_ACTIONED_SUBJECT, InboxLabeler, moderation_labelers};
use crate::clients::pds::RecordSource;
use crate::error::{Error, XrpcError};
use crate::intake::{AuthorResolver, Intake};
use crate::model::inbox::inbox_appeal::{
    ActionRef, AppealInput, AppealPlan, check, not_appealable, resolve,
};
use crate::model::labeler::PRIMARY;
use crate::model::reasons::ReasonList;
use crate::model::scope::MembershipSource;
use crate::model::snapshot::chain::{AppviewSource, IndexSource};
use crate::model::snapshot::e5::RequestBudget;
use crate::xrpc::AppState;
use crate::xrpc::input::{DEFAULT_JSON_LIMIT, read_json};

/// The route's state.
#[derive(Debug)]
pub struct AppealRoute<M, I, R, A, D> {
    /// The XRPC state.
    pub app: AppState,
    /// The intake (scope, reads, the event transaction).
    pub intake: Arc<Intake<M, I, R, A, D>>,
}

impl<M, I, R, A, D> Clone for AppealRoute<M, I, R, A, D> {
    fn clone(&self) -> Self {
        Self {
            app: self.app.clone(),
            intake: self.intake.clone(),
        }
    }
}

/// The route, to merge into the public origin's router.
pub fn routes<M, I, R, A, D>(route: AppealRoute<M, I, R, A, D>) -> Router
where
    M: MembershipSource + 'static,
    I: IndexSource + 'static,
    R: RecordSource + 'static,
    A: AppviewSource + 'static,
    D: AuthorResolver + 'static,
{
    Router::new()
        .route(
            &format!("/xrpc/{APPEAL_ACTIONED_SUBJECT}"),
            post(appeal::<M, I, R, A, D>),
        )
        .with_state(route)
}

/// The reasons of labeler `id`: the origin's own, or the registry's.
fn reasons_of(app: &AppState, id: i64) -> Option<Arc<ReasonList>> {
    if id == app.origin.labeler_id {
        return Some(app.reasons.get());
    }
    app.registry.entry(id).map(|e| e.reasons.get())
}

/// The labelers an appeal is filed in. On the primary's
/// origin, an account `takedownRef` (Horizon's taken-down screen, which
/// cannot tell which labeler acted, since every PDS takedown is pushed by
/// the service identity) is filed in every moderation labeler whose
/// takedown of the account is in force; with none, in the primary, whose
/// checks refuse it. Every other appeal, and every appeal on
/// another labeler's origin, is filed in the origin's labeler.
///
/// # Errors
///
/// A database error.
async fn filing_labelers<M, I, R, A, D>(
    st: &AppealRoute<M, I, R, A, D>,
    input: &AppealInput,
) -> Result<Vec<InboxLabeler>, sqlx::Error> {
    let origin = InboxLabeler::origin(&st.app);
    let account = match (&input.action, &input.subject) {
        // An account's takedown: its enforcement subject has no record.
        (Some(ActionRef::Takedown), Some((s, _)))
            if s.enforceable().is_some_and(|e| e.uri().is_none()) =>
        {
            s
        }
        _ => return Ok(vec![origin]),
    };
    if st.app.origin.labeler_id != PRIMARY {
        return Ok(vec![origin]);
    }
    let mut conn = st.app.pool.acquire().await?;
    let mut out = Vec::new();
    for l in moderation_labelers(&st.app) {
        if resolve(&mut conn, l.id, &ActionRef::Takedown, account)
            .await?
            .is_some()
        {
            out.push(l);
        }
    }
    if out.is_empty() {
        out.push(origin);
    }
    Ok(out)
}

/// The appeal by `caller` (`member`: an active member) from `body`; the
/// response `subjectView`.
///
/// # Errors
///
/// Every refusal of the checks, or `500`.
pub async fn appeal_as<M, I, R, A, D>(
    st: &AppealRoute<M, I, R, A, D>,
    caller: &str,
    member: bool,
    body: &[u8],
) -> Result<Value, XrpcError>
where
    M: MembershipSource,
    I: IndexSource,
    R: RecordSource,
    A: AppviewSource,
    D: AuthorResolver,
{
    appeal_in(st, None, caller, member, body).await
}

/// The appeal by the active member `caller` from `body`, filed in
/// moderation labeler `labeler_id` alone (the UI's selected labeler, whose
/// appealable events its form lists); the response `subjectView`. An id
/// that is not a moderation labeler is not appealable.
///
/// # Errors
///
/// Every refusal of the checks, or `500`.
pub async fn appeal_on<M, I, R, A, D>(
    st: &AppealRoute<M, I, R, A, D>,
    labeler_id: i64,
    caller: &str,
    body: &[u8],
) -> Result<Value, XrpcError>
where
    M: MembershipSource,
    I: IndexSource,
    R: RecordSource,
    A: AppviewSource,
    D: AuthorResolver,
{
    appeal_in(st, Some(labeler_id), caller, true, body).await
}

async fn appeal_in<M, I, R, A, D>(
    st: &AppealRoute<M, I, R, A, D>,
    labeler_id: Option<i64>,
    caller: &str,
    member: bool,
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
    let db = |e: sqlx::Error| Error::from(e).to_xrpc();
    let raw: Value = read_json(body, DEFAULT_JSON_LIMIT)?;
    let input = AppealInput::parse(&raw)?;
    let pool = &st.app.pool;
    let window = st.app.config.inbox.appeal_window_months;
    let now = crate::xrpc::compat::db_now(pool).await.map_err(db)?;
    let labelers = match labeler_id {
        Some(id) => moderation_labelers(&st.app)
            .into_iter()
            .filter(|l| l.id == id)
            .collect(),
        None => filing_labelers(st, &input).await.map_err(db)?,
    };
    // Each labeler's checks and filing, in id order: a
    // filing in one labeler never depends on another's. The first refusal
    // is the answer when none files.
    let mut filed: Option<(AppealPlan, InboxLabeler)> = None;
    let mut refused: Option<XrpcError> = None;
    for l in &labelers {
        let Some(reasons) = reasons_of(&st.app, l.id) else {
            refused.get_or_insert_with(not_appealable);
            continue;
        };
        let plan = match check(pool, l, &input, caller, member, &reasons, window, now).await {
            Ok(p) => p,
            Err(e) => {
                refused.get_or_insert(e);
                continue;
            }
        };
        match st
            .intake
            .file_inbox_appeal(
                &plan,
                input.reason.clone(),
                input.mod_tool.clone(),
                window,
                st.app.config.service.did.as_str(),
                budget.deadline(),
            )
            .await
        {
            Ok(_) => {
                if filed.is_none() {
                    filed = Some((plan, l.clone()));
                }
            }
            // A refusal under the chain-tip lock is that labeler's; any other
            // error ends the request.
            Err(e) if e.status().is_client_error() => {
                refused.get_or_insert(e);
            }
            Err(e) => return Err(e),
        }
    }
    let Some((plan, l)) = filed else {
        return Err(refused.unwrap_or_else(not_appealable));
    };
    // The answer: read back after the commit, in the first filing's labeler.
    let now = crate::xrpc::compat::db_now(pool).await.map_err(db)?;
    let ctx = Ctx::of(&st.app, now).with(&l);
    let did = plan.subject.did();
    let s = appealed_subject(pool, &ctx, &plan.subject.status_key())
        .await
        .map_err(db)?
        .ok_or_else(XrpcError::internal)?;
    let w = watermarks(pool, did)
        .await
        .map_err(db)?
        .get(Section::Subjects);
    let mut v = s.base_view(&ctx.labeler.public, w, plan.cid.as_deref());
    if let Some(a) = s.actions.last() {
        v["latestAction"] = action_view(a);
        v["actionCount"] = s.actions.len().into();
    }
    Ok(v)
}

#[cfg(test)]
mod tests;

async fn appeal<M, I, R, A, D>(
    State(st): State<AppealRoute<M, I, R, A, D>>,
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
    let c = match crate::xrpc::caller(&st.app, &headers, APPEAL_ACTIONED_SUBJECT).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    match appeal_as(&st, &c.did, c.role.is_some(), &body).await {
        Ok(v) => axum::Json(v).into_response(),
        Err(e) => e.into_response(),
    }
}
