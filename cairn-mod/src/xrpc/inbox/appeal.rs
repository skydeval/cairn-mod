//! `POST /xrpc/tools.ozone.inbox.appealActionedSubject` (,;
//! S6, S7). Any authenticated DID may call it for its own subjects; an
//! active member may file on an author's behalf.
//!
//! The checks and rows are [`crate::model::inbox::inbox_appeal`]; the
//! transaction is [`crate::intake::Intake::file_inbox_appeal`]. After the
//! commit, the answer is the subject's `subjectView` itself, `isRead`
//! against the subject DID's `subjects` watermark, its `subject` the
//! appealed subject with the step-5 CID (step 10). The appeal writes no
//! notification; its ticket's close does.

use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde_json::Value;

use super::APPEAL_ACTIONED_SUBJECT;
use super::seen::{Section, watermarks};
use super::subjects::{Ctx, action_view, full_subject};
use crate::clients::pds::RecordSource;
use crate::error::{Error, XrpcError};
use crate::intake::{AuthorResolver, Intake};
use crate::model::inbox::inbox_appeal::{AppealInput, check};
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

/// The appeal by `caller` (`member`: an active member) from `body`; the
/// response `subjectView`.
///
/// # Errors
///
/// Every refusal of, or `500`.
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
    let budget = RequestBudget::start();
    let db = |e: sqlx::Error| Error::from(e).to_xrpc();
    let raw: Value = read_json(body, DEFAULT_JSON_LIMIT)?;
    let input = AppealInput::parse(&raw)?;
    let pool = &st.app.pool;
    let window = st.app.config.inbox.appeal_window_months;
    let now = crate::xrpc::compat::db_now(pool).await.map_err(db)?;
    let reasons = st.app.reasons.get();
    let plan = check(pool, &input, caller, member, &reasons, window, now).await?;
    st.intake
        .file_inbox_appeal(
            &plan,
            input.reason.clone(),
            input.mod_tool.clone(),
            window,
            st.app.config.service.did.as_str(),
            budget.deadline(),
        )
        .await?;
    // Step 10: read back after the commit.
    let now = crate::xrpc::compat::db_now(pool).await.map_err(db)?;
    let ctx = Ctx::of(&st.app, now);
    let did = plan.subject.did();
    let s = full_subject(pool, &ctx, did, &plan.subject.status_path())
        .await
        .map_err(db)?
        .ok_or_else(XrpcError::internal)?;
    let w = watermarks(pool, did)
        .await
        .map_err(db)?
        .get(Section::Subjects);
    let mut v = s.base_view(ctx.labelers.public, w, plan.cid.as_deref());
    if let Some(a) = s.actions.last() {
        v["latestAction"] = action_view(a);
    }
    v["actionCount"] = s.actions.len().into();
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
