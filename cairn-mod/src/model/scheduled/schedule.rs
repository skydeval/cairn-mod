//! `scheduleAction`'s service layer,
//! called by the XRPC handler and the UI's workspace alike. The request's
//! role and shape checks are the caller's; [`schedule`] runs:
//!
//! 1. **scope, before any transaction**: the effective mode read once; in a
//!    membership-checking mode one batched E1 call (the request class, 5 s)
//!    for every DID; per DID, a non-member fails `SubjectOutOfScope`, E1
//!    down `MembershipUnavailable`; unscoped, an untracked DID fails
//!    `ScopeUnavailable` and a tracked one `MembershipUnavailable` (
//!   ). `full` checks nothing;
//! 2. **untracked snapshots**: a DID with no status row is an untracked
//!    account, snapshotted through  sources at most 8 at a time,
//!    all within the request's one budget (a stated reading: one budget for
//!    the request, not per DID), each stored in its own transaction under
//!    the profile URI's lock and committed before the DID's event
//!    transaction; a DID whose snapshot is not read in time is scheduled
//!    without it;
//! 3. **per DID, in order of `subjects`**, one transaction
//!    (`model::scheduled::schedule_did`); every failure is listed, never
//!    raised.
//!
//! Not checked, as in Ozone: that the account is not already taken down,
//! protected tags, that the times are in the future, duplicate DIDs (the
//! second fails the pending check). The labels hold does not block it.

use std::collections::HashMap;

use futures_util::StreamExt;
use tokio::time::Instant;

use super::{Outcome, Scheduling, TakedownAction, schedule_did};
use crate::clients::pds::RecordSource;
use crate::error::XrpcError;
use crate::intake::{AuthorResolver, Intake, is_tracked};
use crate::model::scope::{
    E1Caller, MEMBERSHIP_BUDGET, MembershipSource, ModeView, checks_membership,
};
use crate::model::snapshot::chain::{AppviewSource, IndexSource};
use crate::model::subject::Subject;

/// How many untracked snapshots one request reads at once.
pub const SNAPSHOTS_AT_ONCE: usize = 8;

/// A validated `scheduleAction` request.
#[derive(Debug, Clone)]
pub struct Request {
    /// `subjects`, DIDs, at most 100.
    pub subjects: Vec<String>,
    /// The validated action.
    pub action: TakedownAction,
    /// The validated schedule.
    pub scheduling: Scheduling,
}

/// A scope refusal of one DID: its message and code.
type Refusal = (&'static str, &'static str);

/// The non-member refusal at scheduling.
pub const NOT_A_MEMBER: &str = "the account is not a member of the community";
const E1_DOWN: Refusal = (
    "membership could not be checked; try again",
    "MembershipUnavailable",
);
const UNSCOPED: Refusal = ("prism's scope is not known yet", "ScopeUnavailable");

/// Step 1: each DID's scope refusal, if any.
async fn scope<M: MembershipSource>(
    mode: &ModeView,
    membership: &M,
    dids: &[String],
    tracked: &HashMap<String, bool>,
) -> HashMap<String, Refusal> {
    let mut refused = HashMap::new();
    let Some(effective) = mode.effective() else {
        for d in dids {
            let r = if tracked.get(d).copied().unwrap_or(false) {
                E1_DOWN
            } else {
                UNSCOPED
            };
            refused.insert(d.clone(), r);
        }
        return refused;
    };
    if !checks_membership(effective) {
        return refused;
    }
    let mut unique: Vec<String> = dids.to_vec();
    unique.sort();
    unique.dedup();
    let answer = tokio::time::timeout(
        MEMBERSHIP_BUDGET,
        membership.memberships(&unique, E1Caller::Request),
    )
    .await;
    for d in dids {
        let r = match &answer {
            Ok(Ok(m)) => match m.statuses.get(d) {
                Some(s) if s.is_member() => continue,
                Some(_) => (NOT_A_MEMBER, "SubjectOutOfScope"),
                None => E1_DOWN,
            },
            _ => E1_DOWN,
        };
        refused.insert(d.clone(), r);
    }
    refused
}

/// Run `req` for `caller` in labeler `labeler_id`'s case space (module
/// docs; ). `deadline` is the request's.
///
/// # Errors
///
/// `500` when the tracked-subject reads fail; every per-DID failure is
/// listed in the answer instead.
pub async fn schedule<M, I, R, A, D>(
    intake: &Intake<M, I, R, A, D>,
    labeler_id: i64,
    caller: &str,
    req: &Request,
    deadline: Instant,
) -> Result<Outcome, XrpcError>
where
    M: MembershipSource,
    I: IndexSource,
    R: RecordSource,
    A: AppviewSource,
    D: AuthorResolver,
{
    let mut out = Outcome::default();
    if req.subjects.is_empty() {
        return Ok(out);
    }
    let mode = intake.scope.current().mode;
    let mut tracked = HashMap::new();
    for d in &req.subjects {
        let subject =
            Subject::account(d).map_err(|_| XrpcError::invalid_request("subjects must be DIDs"))?;
        let t = is_tracked(&intake.pool, &subject).await.map_err(|e| {
            tracing::error!(event = "schedule_action_failed", error = %crate::error::Error::from(e));
            XrpcError::internal()
        })?;
        tracked.insert(d.clone(), t);
    }
    let refused = scope(&mode, &*intake.membership, &req.subjects, &tracked).await;

    // Step 2: the untracked, admitted DIDs' snapshots, 8 at a time within
    // the request's budget.
    let mut untracked: Vec<String> = req
        .subjects
        .iter()
        .filter(|d| !tracked.get(*d).copied().unwrap_or(true) && !refused.contains_key(*d))
        .cloned()
        .collect();
    untracked.sort();
    untracked.dedup();
    futures_util::stream::iter(untracked)
        .map(|did| async move {
            match tokio::time::timeout_at(deadline, intake.snapshot_account(&did, deadline)).await {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => tracing::warn!(
                    event = "schedule_snapshot_failed",
                    did = %did,
                    error = %e
                ),
                Err(_) => tracing::info!(event = "schedule_snapshot_timed_out", did = %did),
            }
        })
        .buffer_unordered(SNAPSHOTS_AT_ONCE)
        .collect::<Vec<()>>()
        .await;

    // Step 3.
    for did in &req.subjects {
        if let Some((msg, code)) = refused.get(did) {
            out.fail(did, msg, Some(code));
            continue;
        }
        schedule_did(
            &intake.pool,
            labeler_id,
            caller,
            did,
            &req.action,
            &req.scheduling,
            &mut out,
        )
        .await;
    }
    Ok(out)
}
