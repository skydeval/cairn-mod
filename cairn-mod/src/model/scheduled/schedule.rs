//! `scheduleAction`'s service layer,
//! called by the XRPC handler and the UI's workspace alike. The request's
//! role and shape checks are the caller's. There is no scope step: every
//! subject is a DID, an account, and an account is a public subject,
//! admitted in every mode, member or not, with no E1 call. [`schedule`]
//! runs:
//!
//! 1. **untracked snapshots**: a DID with no status row is an untracked
//!    account, snapshotted through the snapshot sources at most 8 at a time,
//!    all within the request's one budget (not one per DID), each stored in
//!    its own transaction under the profile URI's lock and committed before
//!    the DID's event transaction; a DID whose snapshot is not read in time
//!    is scheduled without it;
//! 2. **per DID, in order of `subjects`**, one transaction
//!    (`model::scheduled::schedule_did`); every failure is listed, never
//!    raised.
//!
//! Before both, an Umbrae labeler is refused `400
//! UmbraeLabelerCannotTakeDown`: it takes nothing down.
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
use crate::model::reports::action::ReportActionSpec;
use crate::model::reports::store::check_notes;
use crate::model::scope::MembershipSource;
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
    /// The reports it closes when it is made, of each account.
    pub report_action: Option<ReportActionSpec>,
}

/// Run `req` for `caller` in labeler `labeler_id`'s case space (module
/// docs). `deadline` is the request's.
///
/// # Errors
///
/// A refused note or comment ([`check_notes`]), before anything is written;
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
    // An Umbrae labeler takes nothing down: refused first, before any read
    // or write.
    let umbrae = async {
        let mut c = intake.pool.acquire().await?;
        crate::model::labeler::umbrae_gate::umbrae_id_of(&mut c, labeler_id).await
    };
    match umbrae.await {
        Ok(None) => {}
        Ok(Some(_)) => return Err(crate::model::labeler::umbrae_gate::cannot_take_down()),
        Err(e) => {
            tracing::error!(event = "schedule_action_failed", error = %crate::error::Error::from(e));
            return Err(XrpcError::internal());
        }
    }
    // The two texts its reports and its event show.
    let note = req.report_action.as_ref().and_then(|a| a.note.as_deref());
    let comment = req.action.comment.as_deref();
    let notes = [("reportAction.note", note), ("comment", comment)];
    check_notes(&intake.pool, labeler_id, &notes).await?;
    let mut out = Outcome::default();
    if req.subjects.is_empty() {
        return Ok(out);
    }
    let mut tracked = HashMap::new();
    for d in &req.subjects {
        let subject =
            Subject::account(d).map_err(|_| XrpcError::invalid_request("subjects must be DIDs"))?;
        let t = is_tracked(&intake.pool, labeler_id, &subject).await.map_err(|e| {
            tracing::error!(event = "schedule_action_failed", error = %crate::error::Error::from(e));
            XrpcError::internal()
        })?;
        tracked.insert(d.clone(), t);
    }

    // Step 1: the untracked DIDs' snapshots, 8 at a time within the
    // request's budget.
    let mut untracked: Vec<String> = req
        .subjects
        .iter()
        .filter(|d| !tracked.get(*d).copied().unwrap_or(true))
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

    // Step 2.
    for did in &req.subjects {
        schedule_did(&intake.pool, labeler_id, caller, did, req, &mut out).await;
    }
    Ok(out)
}
