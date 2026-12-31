//! `tools.ozone.moderation.scheduleAction`, `listScheduledActions` and
//! `cancelScheduledActions`; the logic
//! is [`crate::model::scheduled`].
//!
//! - `scheduleAction` (moderator+): its role first, then its shape (a
//!   triage caller with a bad body is `401`, where Ozone validates the
//!   lexicon first and answers `400`): at most 100 `subjects`, each a DID;
//!   `createdBy` a DID, then ignored (the caller is the creator); `action`
//!   exactly `…scheduleAction#takedown` ("Invalid scheduled action type");
//!   `scheduling` with `executeAt` or `executeAfter` ("Must specify an
//!   execution schedule"); `reportAction`, which closes reports of the
//!   accounts themselves only; the takedown fields as an `emitEvent`
//!   takedown's; a field it does not know is refused;
//!   then [`schedule::schedule`]. Always `200 {succeeded, failed}` once the
//!   request is admitted. It carries the intake's source clients, so it is
//!   its own router ([`routes`]), merged by `cairn serve`.
//! - `listScheduledActions` (triage+, a POST as in Ozone): read only, no E1,
//!   E5, prism or PDS call; a scheduled takedown's `eventData.emailContent`
//!   only for a caller holding `privacy.view`.
//! - `cancelScheduledActions` (moderator+): restorative, no E1 call.
//!
//! Every endpoint is on the public origin only.

#[cfg(test)]
pub(crate) mod tests;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde::Deserialize;
use serde_json::{Value, json};

use super::input::{DEFAULT_JSON_LIMIT, read_json, read_known};
use super::{AppState, caller};
use crate::auth::roles::{Permission, require};
use crate::clients::pds::RecordSource;
use crate::error::XrpcError;
use crate::intake::AuthorResolver;
use crate::model::reports::action::parse_scheduled;
use crate::model::scheduled::schedule::{self, Request};
use crate::model::scheduled::{
    self, ListQuery, MAX_SUBJECTS, RawAction, RawList, RawScheduling, Scheduling, TAKEDOWN_TYPE,
    TakedownAction,
};
use crate::model::scope::MembershipSource;
use crate::model::snapshot::chain::{AppviewSource, IndexSource};
use crate::model::snapshot::e5::RequestBudget;
use crate::model::subject::Subject;
use crate::outbox::rows::TargetResolver;
use crate::xrpc::emit_event::EmitRoute;

/// `tools.ozone.moderation.scheduleAction`.
pub const SCHEDULE_ACTION: &str = "tools.ozone.moderation.scheduleAction";
/// `tools.ozone.moderation.listScheduledActions`.
pub const LIST_SCHEDULED_ACTIONS: &str = "tools.ozone.moderation.listScheduledActions";
/// `tools.ozone.moderation.cancelScheduledActions`.
pub const CANCEL_SCHEDULED_ACTIONS: &str = "tools.ozone.moderation.cancelScheduledActions";

fn invalid(msg: &'static str) -> XrpcError {
    XrpcError::invalid_request(msg)
}

fn check_dids(subjects: &[String]) -> Result<(), XrpcError> {
    if subjects.len() > MAX_SUBJECTS {
        return Err(invalid("at most 100 subjects"));
    }
    for s in subjects {
        Subject::account(s).map_err(|_| invalid("subjects must be DIDs"))?;
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScheduleInput {
    action: Value,
    subjects: Vec<String>,
    created_by: String,
    scheduling: RawScheduling,
    #[serde(default)]
    mod_tool: Option<Value>,
    #[serde(default)]
    report_action: Option<Value>,
}

/// The fields of [`ScheduleInput`]. Those of `action` are not checked: the
/// stock UI sends its whole event there.
const SCHEDULE_FIELDS: [&str; 6] = [
    "action",
    "subjects",
    "createdBy",
    "scheduling",
    "modTool",
    "reportAction",
];

/// `scheduleAction`'s shape checks on a body, in order.
///
/// # Errors
///
/// `400 InvalidRequest`.
pub fn parse_schedule(body: &[u8]) -> Result<Request, XrpcError> {
    let input: ScheduleInput = read_known(body, DEFAULT_JSON_LIMIT, &SCHEDULE_FIELDS)?;
    check_dids(&input.subjects)?;
    Subject::account(&input.created_by).map_err(|_| invalid("createdBy must be a DID"))?;
    let raw: RawAction = serde_json::from_value(input.action)
        .map_err(|_| invalid("action must be a scheduled action object"))?;
    if raw.kind.as_deref() != Some(TAKEDOWN_TYPE) {
        return Err(invalid("Invalid scheduled action type"));
    }
    let scheduling = Scheduling::parse(&input.scheduling)?;
    let report_action = input
        .report_action
        .as_ref()
        .map(parse_scheduled)
        .transpose()?;
    let action = TakedownAction::parse(&raw, input.mod_tool.as_ref())?;
    Ok(Request {
        subjects: input.subjects,
        action,
        scheduling,
        report_action,
    })
}

/// The `scheduleAction` route, to merge into the public origin's router.
pub fn routes<M, I, R, A, D>(route: EmitRoute<M, I, R, A, D>) -> Router
where
    M: MembershipSource + 'static,
    I: IndexSource + 'static,
    R: RecordSource + 'static,
    A: AppviewSource + 'static,
    D: AuthorResolver + TargetResolver + 'static,
{
    Router::new()
        .route(
            &format!("/xrpc/{SCHEDULE_ACTION}"),
            post(schedule_action::<M, I, R, A, D>),
        )
        .with_state(route)
}

/// The admitted `scheduleAction` for `did` on labeler `labeler_id`, as the
/// XRPC method (its origin's labeler) and the UI (the session's labeler)
/// run it: [`schedule::schedule`] in a task the caller awaits (a client that
/// disconnects does not cut it short).
///
/// # Errors
///
/// `500`.
pub async fn run_schedule<M, I, R, A, D>(
    route: &EmitRoute<M, I, R, A, D>,
    labeler_id: i64,
    did: &str,
    req: Request,
) -> Result<scheduled::Outcome, XrpcError>
where
    M: MembershipSource + 'static,
    I: IndexSource + 'static,
    R: RecordSource + 'static,
    A: AppviewSource + 'static,
    D: AuthorResolver + TargetResolver + 'static,
{
    let deadline = RequestBudget::start().deadline();
    let intake = route.intake.clone();
    let did = did.to_owned();
    tokio::spawn(async move { schedule::schedule(&intake, labeler_id, &did, &req, deadline).await })
        .await
        .map_err(|e| {
            tracing::error!(event = "schedule_action_task_failed", error = %e);
            XrpcError::internal()
        })?
}

async fn schedule_action<M, I, R, A, D>(
    State(route): State<EmitRoute<M, I, R, A, D>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response
where
    M: MembershipSource + 'static,
    I: IndexSource + 'static,
    R: RecordSource + 'static,
    A: AppviewSource + 'static,
    D: AuthorResolver + TargetResolver + 'static,
{
    match handle_schedule(&route, &headers, &body).await {
        Ok(out) => axum::Json(out.to_json()).into_response(),
        Err(e) => e.into_response(),
    }
}

/// The method: the caller, the role, the shape, the service.
async fn handle_schedule<M, I, R, A, D>(
    route: &EmitRoute<M, I, R, A, D>,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<scheduled::Outcome, XrpcError>
where
    M: MembershipSource + 'static,
    I: IndexSource + 'static,
    R: RecordSource + 'static,
    A: AppviewSource + 'static,
    D: AuthorResolver + TargetResolver + 'static,
{
    let c = caller(&route.app, headers, SCHEDULE_ACTION).await?;
    require(c.role, Permission::Scheduled)?;
    let req = parse_schedule(body)?;
    run_schedule(route, route.app.origin.labeler_id, &c.did, req).await
}

/// `POST /xrpc/tools.ozone.moderation.listScheduledActions` (triage+).
pub async fn list_scheduled_actions(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let r = async {
        let c = caller(&st, &headers, LIST_SCHEDULED_ACTIONS).await?;
        let g = require(c.role, Permission::CasesView)?;
        let raw: RawList = read_json(&body, DEFAULT_JSON_LIMIT)?;
        let q = ListQuery::parse(&raw)?;
        let (rows, cursor) = scheduled::list(&st.pool, st.origin.labeler_id, &q)
            .await
            .map_err(|e| crate::error::Error::from(e).to_xrpc())?;
        let privacy = crate::auth::privacy::Privacy::of(Some(g));
        let actions: Vec<Value> = rows.iter().map(|r| scheduled::view(r, privacy)).collect();
        let mut v = json!({"actions": actions});
        if let Some(c) = cursor {
            v["cursor"] = c.into();
        }
        Ok::<_, XrpcError>(v)
    }
    .await;
    match r {
        Ok(v) => axum::Json(v).into_response(),
        Err(e) => e.into_response(),
    }
}

#[derive(Deserialize)]
struct CancelInput {
    subjects: Vec<String>,
    #[serde(default)]
    comment: Option<String>,
}

/// `POST /xrpc/tools.ozone.moderation.cancelScheduledActions`
/// (moderator+).
pub async fn cancel_scheduled_actions(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let r = async {
        let c = caller(&st, &headers, CANCEL_SCHEDULED_ACTIONS).await?;
        require(c.role, Permission::Scheduled)?;
        let input: CancelInput = read_json(&body, DEFAULT_JSON_LIMIT)?;
        check_dids(&input.subjects)?;
        scheduled::cancel(
            &st.pool,
            st.origin.labeler_id,
            &c.did,
            &input.subjects,
            input.comment.as_deref(),
        )
        .await
    }
    .await;
    match r {
        Ok(out) => axum::Json(out.to_json()).into_response(),
        Err(e) => e.into_response(),
    }
}
