//! The credential revocation (`revokeAccountCredentialsEvent`):
//! [`Intake::emit_revocation`].
//!
//! The PDS ends the account's sessions at once and cannot be asked to undo
//! it, so every check cairn would refuse the event with runs first:
//!
//! 1. **Checks before the call**: an account subject and a comment, then
//!    the event's whole prelude (the labeler route, scope on the event's
//!    path, the lock-free prechecks with the `externalId` repeat, the
//!    protected-tag step, which admits this kind as Ozone's does). Then the
//!    account's PDS, resolved fresh, must be a configured
//!    `[[enforcement.pds]]` target, the only kind of PDS that trusts cairn:
//!    otherwise `400 InvalidRequest` "PDS not configured". Every refusal
//!    here sends nothing and writes nothing.
//! 2. **The call**: the stopping flag, the intent row (kind `revocation`,
//!    the target's URL as its host), then
//!    `com.atproto.temp.revokeAccountCredentials` with service auth for the
//!    target and its headers. A failure answers `502 UpstreamFailure` with
//!    the PDS's error and writes no event; the intent row is settled by the
//!    call's class (`crate::clients::pds::revocation_outcome`): `unknown`
//!    when the PDS may have ended the sessions, `not_sent` for a refusal.
//! 3. **The event**, with its `credentialsRevoked` inbox notification, under
//!    the recording budget, settling the intent `recorded`. An untracked
//!    account's reads and the author feed run first; when they or the
//!    event's runs fail, the answer is `500` "credentials were revoked at
//!    the PDS; no event records it", the intent is settled `unrecorded` and
//!    `credentials_revoked_unrecorded` is logged with the DID, the PDS host
//!    and the error's name.

#![deny(clippy::wildcard_enum_match_arm)]

use serde_json::json;

use super::*;
use crate::clients::pds::PushOutcome;
use crate::model::subject::SubjectKind;
use crate::outside::pds::PdsCalls;

/// The answer when the sessions were revoked and no event records it.
pub const CREDENTIALS_REVOKED_UNRECORDED: &str =
    "credentials were revoked at the PDS; no event records it";

/// `400 InvalidRequest` "PDS not configured" (Ozone's text): the account's
/// PDS is not a configured target.
pub fn pds_not_configured() -> XrpcError {
    XrpcError::invalid_request("PDS not configured")
}

/// The PDS target `did`'s PDS is, resolved fresh through `calls`.
///
/// # Errors
///
/// `503 PdsResolutionUnavailable` when the DID or its PDS does not resolve;
/// [`pds_not_configured`] when the PDS is no configured target.
pub async fn account_target(
    calls: &dyn PdsCalls,
    targets: &[crate::config::PdsTarget],
    did: &str,
) -> Result<(url::Url, rows::Target), XrpcError> {
    let Some(pds) = calls.resolve_pds(did).await else {
        return Err(rows::pds_resolution_unavailable());
    };
    let target = rows::match_target(targets, &pds).ok_or_else(pds_not_configured)?;
    let host = url::Url::parse(&target.url).map_err(|_| XrpcError::internal())?;
    Ok((host, target))
}

impl<M, I, R, A, D> Intake<M, I, R, A, D>
where
    M: MembershipSource,
    I: IndexSource,
    R: RecordSource,
    A: AppviewSource,
    D: AuthorResolver + TargetResolver,
{
    /// A credential revocation (module docs). `calls` is the PDS side;
    /// `None` is a state that holds no client (`500`).
    ///
    /// # Errors
    ///
    /// Every refusal of the module docs.
    pub async fn emit_revocation(
        &self,
        ev: &Event,
        opts: &EmitOptions<'_, I>,
        calls: Option<&dyn PdsCalls>,
    ) -> Result<Emitted, XrpcError> {
        let Some(calls) = calls else {
            tracing::error!(event = "pds_calls_missing", did = ev.subject.did());
            return Err(XrpcError::internal());
        };
        if !matches!(ev.subject.kind(), SubjectKind::Account) {
            return Err(XrpcError::invalid_request("Invalid subject type"));
        }
        if ev.comment.as_deref().is_none_or(str::is_empty) {
            return Err(XrpcError::invalid_request(
                "a credential revocation needs a comment",
            ));
        }
        let did = ev.subject.did();

        // 1. The prelude, then the target.
        let Prelude { tracked, .. } = self.prelude(ev, opts, true).await?;
        let (host, target) = account_target(calls, &self.config.enforcement.pds, did).await?;

        // 2. The flag, the intent row, then the call.
        opts.outside.stop.refuse()?;
        let intent_id = intent::insert(
            &self.pool,
            opts.outside.stop.serve_id(),
            &NewIntent {
                kind: Kind::Revocation,
                labeler_id: ev.labeler_id,
                subject_did: did,
                subject_uri: None,
                host: Some(&target.url),
                created_by: &ev.created_by,
            },
        )
        .await
        .map_err(|e| {
            tracing::error!(event = "outside_call_intent_failed", kind = "revocation", did,
                            error = %crate::error::Error::from(e));
            XrpcError::unavailable("Unavailable", "nothing was sent; try again")
        })?;
        let failed = match calls.revoke(&host, &target.did, did).await {
            PushOutcome::Success => None,
            PushOutcome::MayHaveApplied(why) => Some((why, Settle::Unknown)),
            PushOutcome::Unreachable(why) | PushOutcome::Failure(why) => {
                Some((why, Settle::NotSent))
            }
            PushOutcome::RateLimited { .. } => Some(("status 429".to_owned(), Settle::NotSent)),
        };
        if let Some((why, outcome)) = failed {
            tracing::warn!(event = "credentials_revoke_failed", intent_id, did,
                           host = %target.url, error = %why);
            intent::settle(
                &self.pool,
                intent_id,
                &Settlement::of(outcome, json!({"error": why})),
            )
            .await;
            return Err(XrpcError::new(
                axum::http::StatusCode::BAD_GATEWAY,
                "UpstreamFailure",
                Some(format!("the PDS did not revoke the credentials: {why}")),
            ));
        }

        // 3. The event, under the recording budget; its reads first.
        let recorded: Result<Wrote, Spent> = async {
            let spent = |error: XrpcError| Spent { error, attempts: 0 };
            let (reads, pre) = if tracked {
                (None, Vec::new())
            } else {
                let pre = self.tracked.pre_add(None, did);
                let reads = self
                    .reads_for(&ev.subject, None, opts.deadline)
                    .await
                    .map_err(|e| spent(db_error(e)))?;
                (reads, vec![pre])
            };
            let feed = self.feed_for(ev).await.map_err(spent)?;
            let (reads, feed) = (reads.as_ref(), &feed);
            let rec = Recording {
                landed: Landed::Intent(intent_id),
                host: None,
                detail: serde_json::Value::Null,
            };
            self.record(&rec, pre, |mut tx: OrderedTx| async move {
                let r = self.other_tx(&mut tx, ev, reads, opts, feed).await;
                (tx, r)
            })
            .await
        }
        .await;
        let spent = match recorded {
            Ok(w) => {
                return Ok(Emitted {
                    event_id: w.event_id,
                    created_at: w.created_at,
                    outbox_changed: false,
                    target: None,
                    snapshot: w.snapshot,
                    email: None,
                });
            }
            Err(spent) => spent,
        };
        let detail = json!({
            "error": spent.error.body().error,
            "attempts": spent.attempts,
        });
        match intent::settle(
            &self.pool,
            intent_id,
            &Settlement::of(Settle::Unrecorded, detail),
        )
        .await
        {
            // The last run's commit landed unseen: recorded.
            Settled::Missed {
                outcome: Some(found),
                event_id: Some(e),
            } if found == Settle::Recorded.as_str() => {
                let mut c = self.pool.acquire().await.map_err(db_error)?;
                let w = landed_wrote(&mut c, e, false).await?;
                Ok(Emitted {
                    event_id: w.event_id,
                    created_at: w.created_at,
                    outbox_changed: false,
                    target: None,
                    snapshot: w.snapshot,
                    email: None,
                })
            }
            Settled::Updated | Settled::Missed { .. } | Settled::Failed => {
                tracing::error!(
                    event = "credentials_revoked_unrecorded",
                    intent_id,
                    did,
                    host = %target.url,
                    error = %spent.error.body().error,
                    attempts = spent.attempts,
                );
                Err(outside_error(CREDENTIALS_REVOKED_UNRECORDED))
            }
        }
    }
}
