//! Follow-up reads and gap serving.
//!
//! - **Follow-up read** ([`followup_once`]): a queued URI is read at the
//!   **author's PDS directly** (the `#atproto_pds` of its DID document),
//!   never E5, so the E5 clocks do not apply. The read runs the order for
//!   reading the author's PDS: `getRepoStatus`, then
//!   `getLatestCommit`, once per DID per pass (a gap's re-reads of one DID
//!   share them, [`AccountChecks`]), then `getRecord` only for an active
//!   repo. A version is stored `author_pds` and sets the live state (a
//!   kryphocron post's with `live_from_fallback`, as every PDS write does); a
//!   `RecordNotFound`, or a repo the host no longer has, marks the record
//!   deleted; the URI's report rows are re-evaluated. A taken-down or
//!   deactivated account is a failed read (logged `pds_account_inactive`
//!   outside the own-takedown rule). Under the shared own-takedown rule
//!   ([`OwnTakedownCheck`]; in production
//!   [`crate::outbox::own_takedown::OwnTakedownRule`], judged for the host
//!   the read was sent to with the `getRepoStatus` send time) a not-found
//!   or an inactive account is a failed read, and a version under an account
//!   row of cairn's is `source_asserted` with no live state. A failed read is
//!   retried on 5/5/15/60/240 minutes (the 1-minute step is 5: no read of a
//!   URI within 5 minutes of the last), then dropped; a success or the drop
//!   resets the attempts.
//!   One read takes at most [`READ_BUDGET`]. A pass starts none once
//!   [`PASS_BUDGET`](crate::workers::snapshot::PASS_BUDGET) is spent (what it does not reach stays due), and after
//!   a slow read of an account it puts the account's other due
//!   URIs off for 5 minutes, no attempt counted, so one account whose host
//!   hangs does not hold up the others.
//! - **Gap serving** ([`serve_gaps_once`]): each `relay_gap` row queues a
//!   follow-up of every tracked record of its DID (a relay gap also the
//!   account's profile), each under the per-URI bound and in its own
//!   per-URI transaction, then is deleted only at the version read, so a
//!   gap merged meanwhile is served again; `relay_gap` is logged with its
//!   kind.

#![deny(clippy::wildcard_enum_match_arm)]

use std::collections::HashMap;

use chrono::{DateTime, TimeDelta, Utc};
use sqlx::PgPool;
use tokio::time::Instant;
use url::Url;

use super::apply::queue_followup;
use crate::clients::did::{DidResolver, Freshness};
use crate::clients::pds::{AccountRead, Read, ReadFailure, RecordAnswer, RecordRef, RecordSource};
use crate::db::{OrderedTx, TxError};
use crate::model::snapshot::chain::{
    Answer, ChainInput, PdsReason, ReadOutcome, account_check, apply_read, read_after_check, within,
};
use crate::model::subject::Subject;
use crate::workers::snapshot::{Pace, READ_BUDGET};

/// The retry steps after a failed follow-up read (the first, 1 minute,
/// raised to the 5-minute bound).
pub const RETRY_STEPS: [TimeDelta; 5] = [
    TimeDelta::minutes(5),
    TimeDelta::minutes(5),
    TimeDelta::minutes(15),
    TimeDelta::minutes(60),
    TimeDelta::minutes(240),
];

pub use crate::outbox::own_takedown::OwnTakedownCheck;

/// What one follow-up read did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FollowupOutcome {
    /// A completed read.
    Completed,
    /// A failed read, retried later.
    Retry,
    /// A failed read past its last retry: dropped.
    Dropped,
    /// The DID is being purged or was purged: nothing was written.
    Purged,
}

fn failed_read(host: Option<Url>, why: &str) -> Read<RecordAnswer> {
    Read {
        sent_at: Utc::now(),
        host: host.unwrap_or_else(|| Url::parse("https://unresolved.invalid").expect("static")),
        outcome: RecordAnswer::Failed(ReadFailure::Fetch(why.to_owned())),
    }
}

/// The account checks (`getRepoStatus`, then `getLatestCommit`) already
/// made in one pass, by
/// DID: a gap's re-reads of one DID (and any other due URIs of it in the
/// same pass) share them.
pub type AccountChecks = HashMap<String, AccountRead>;

/// One follow-up read of `uri`, selected with `due` and `attempts`. The
/// read runs in order: the account check (taken from `accounts` when
/// this pass already made it for the DID at that host), then `getRecord`
/// only for an active repo.
///
/// # Errors
///
/// A database error.
#[allow(clippy::too_many_arguments)]
pub async fn followup<R: RecordSource, O: OwnTakedownCheck>(
    pool: &PgPool,
    resolver: &DidResolver,
    pds: &R,
    own: &O,
    accounts: &mut AccountChecks,
    uri: &str,
    due: DateTime<Utc>,
    attempts: i32,
) -> Result<FollowupOutcome, TxError> {
    let subject = Subject::record(uri).ok();
    let deadline = Some(Instant::now() + READ_BUDGET);
    let (host, read, account) = match &subject {
        None => (None, failed_read(None, "not a moderable record URI"), None),
        Some(s) => {
            let crate::model::subject::SubjectKind::Record(rp) = s.kind() else {
                unreachable!("Subject::record gives a record")
            };
            let resolve = async { resolver.resolve(s.did(), Freshness::Cached).await.ok() };
            let host = within(deadline, None, resolve, || None)
                .await
                .and_then(|d| d.pds_endpoint());
            match &host {
                Some(h) => {
                    let account =
                        account_check(pds, h, s.did(), accounts.get(s.did()), deadline).await;
                    accounts.insert(s.did().to_owned(), account.clone());
                    let record = RecordRef {
                        did: s.did(),
                        collection: rp.collection(),
                        rkey: rp.rkey(),
                    };
                    let read = read_after_check(pds, h, &record, &account, deadline).await;
                    (host, read, Some(account))
                }
                None => (
                    None,
                    failed_read(None, "the author's PDS is not known"),
                    None,
                ),
            }
        }
    };

    let mut tx = OrderedTx::begin(pool).await?;
    tx.lock_uri(uri).await?;
    // A follow-up read writes nothing for a DID being purged or
    // purged (its queue entry goes with the purge).
    if let Some(s) = &subject
        && crate::purge::marked(tx.conn(), s.did()).await?
    {
        tx.rollback().await?;
        return Ok(FollowupOutcome::Purged);
    }
    let now = tx.db_now().await?;
    // The own-takedown rule is judged by `apply_read` under this lock, for
    // the host the read was sent to, from the `getRepoStatus` send time: a
    // not-found or
    // an inactive account under it is a failed read, and a version under an
    // account row of cairn's is `source_asserted` with no live state.
    let completed = match &subject {
        Some(s) => {
            let crate::model::subject::SubjectKind::Record(rp) = s.kind() else {
                unreachable!("Subject::record gives a record")
            };
            let kryphocron = s.is_kryphocron_post();
            let input = ChainInput {
                pds_host: host.as_ref(),
                ..ChainInput::new(uri, s.did(), rp.collection(), rp.rkey(), &[])
            };
            let outcome = ReadOutcome {
                answers: vec![Answer::Pds(read, kryphocron.then_some(PdsReason::NoRecord))],
                completed: true,
                degraded: false,
                pds_host: host.clone(),
                account,
                // A PDS-only reading: no E5 answer.
                e5_sent_at: None,
            };
            apply_read(tx.conn(), &input, &outcome, false, own)
                .await?
                .completed
        }
        None => false,
    };
    let result = if completed {
        FollowupOutcome::Completed
    } else if usize::try_from(attempts).unwrap_or(0) >= RETRY_STEPS.len() {
        FollowupOutcome::Dropped
    } else {
        FollowupOutcome::Retry
    };
    // Bookkeeping is conditional on the queue entry this read was selected
    // with: a request merged meanwhile keeps its own due time.
    let (next_due, next_attempts): (Option<DateTime<Utc>>, i32) = match result {
        FollowupOutcome::Completed | FollowupOutcome::Dropped | FollowupOutcome::Purged => {
            (None, 0)
        }
        FollowupOutcome::Retry => {
            let step = RETRY_STEPS[usize::try_from(attempts).unwrap_or(0)];
            (Some(now + step), attempts + 1)
        }
    };
    sqlx::query(
        "UPDATE subject_record_state SET
             relay_followup_last_at = $2,
             relay_followup_due = CASE
                 WHEN relay_followup_due = $3 AND relay_followup_attempts = $4
                     THEN coalesce($5, '-infinity'::timestamptz)
                 ELSE relay_followup_due END,
             relay_followup_attempts = CASE
                 WHEN relay_followup_due = $3 AND relay_followup_attempts = $4
                     THEN $6
                 ELSE relay_followup_attempts END
         WHERE uri = $1",
    )
    .bind(uri)
    .bind(now)
    .bind(due)
    .bind(attempts)
    .bind(next_due)
    .bind(next_attempts)
    .execute(tx.conn())
    .await?;
    if let Some(s) = &subject {
        crate::outbox::rows::join_uri(&mut tx, uri, s.did()).await?;
    }
    tx.commit().await?;
    if result == FollowupOutcome::Dropped {
        tracing::warn!(event = "relay_followup_dropped", uri);
    }
    Ok(result)
}

/// Every follow-up read due now, at most `limit` and within the pass's time
/// (module docs). Returns how many were made. One that ends in an error is
/// logged and tried again later.
///
/// # Errors
///
/// A database error reading the queue or putting one off.
pub async fn followup_once<R: RecordSource, O: OwnTakedownCheck>(
    pool: &PgPool,
    resolver: &DidResolver,
    pds: &R,
    own: &O,
    limit: i64,
) -> Result<usize, TxError> {
    let due: Vec<(String, DateTime<Utc>, i32)> = sqlx::query_as(
        "SELECT uri, relay_followup_due, relay_followup_attempts FROM subject_record_state
         WHERE relay_followup_due <> '-infinity' AND relay_followup_due <= clock_timestamp()
         ORDER BY relay_followup_due LIMIT $1",
    )
    .bind(limit)
    .fetch_all(pool)
    .await?;
    let mut n = 0;
    let mut pace = Pace::start();
    let mut accounts = AccountChecks::new();
    for (uri, at, attempts) in due {
        if pace.spent() {
            break;
        }
        let did = uri
            .strip_prefix("at://")
            .and_then(|r| r.split('/').next())
            .unwrap_or_default();
        if pace.is_slow(did) {
            // Not reached, so no attempt.
            sqlx::query(
                "UPDATE subject_record_state
                 SET relay_followup_due = clock_timestamp() + interval '5 minutes'
                 WHERE uri = $1 AND relay_followup_due = $2 AND relay_followup_attempts = $3",
            )
            .bind(&uri)
            .bind(at)
            .bind(attempts)
            .execute(pool)
            .await?;
            continue;
        }
        let began = Instant::now();
        n += 1;
        if let Err(e) = followup(pool, resolver, pds, own, &mut accounts, &uri, at, attempts).await
        {
            tracing::warn!(event = "relay_followup_failed", uri = %uri, error = %e);
            postpone(pool, &uri, at, attempts).await?;
        }
        pace.note(did, began);
    }
    Ok(n)
}

/// Put off a follow-up that ended in a database error of its own, so it holds
/// up no other: the retry steps, never dropped. The same condition on the
/// queue entry as [`followup`]'s.
async fn postpone(
    pool: &PgPool,
    uri: &str,
    due: DateTime<Utc>,
    attempts: i32,
) -> Result<(), sqlx::Error> {
    let last = RETRY_STEPS.len() - 1;
    let step = usize::try_from(attempts).unwrap_or(0).min(last);
    sqlx::query(
        "UPDATE subject_record_state
         SET relay_followup_due = clock_timestamp() + $4 * interval '1 second',
             relay_followup_attempts = least(relay_followup_attempts + 1, $5)
         WHERE uri = $1 AND relay_followup_due = $2 AND relay_followup_attempts = $3",
    )
    .bind(uri)
    .bind(due)
    .bind(attempts)
    .bind(i32::try_from(RETRY_STEPS[step].num_seconds()).unwrap_or(i32::MAX))
    .bind(i32::try_from(last).unwrap_or(i32::MAX))
    .execute(pool)
    .await?;
    Ok(())
}

/// The tracked record URIs of `did`. Never an Umbrae post's: no relay
/// carries one, and its follow-up would read the author's PDS.
///
/// # Errors
///
/// A database error.
pub async fn tracked_uris_of(pool: &PgPool, did: &str) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(&format!(
        "SELECT e.subject_uri FROM moderation_event e
         WHERE e.subject_did = $1 AND e.subject_uri IS NOT NULL AND NOT {} AND {}
         UNION
         SELECT uri FROM report_snapshot WHERE uri LIKE 'at://' || $1 || '/%' AND NOT {}
         ORDER BY 1",
        crate::model::subject::umbrae_uri_sql("e.subject_uri"),
        crate::model::opened::followed_sql("e"),
        crate::model::subject::UMBRAE_URI_SQL,
    ))
    .bind(did)
    .fetch_all(pool)
    .await
}

async fn queue_alone(pool: &PgPool, uri: &str, did: &str) -> Result<(), TxError> {
    let mut tx = OrderedTx::begin(pool).await?;
    tx.lock_uri(uri).await?;
    if crate::purge::marked(tx.conn(), did).await? {
        tx.rollback().await?;
        return Ok(());
    }
    let now = tx.db_now().await?;
    queue_followup(tx.conn(), uri, did, now).await?;
    tx.commit().await?;
    Ok(())
}

/// Serve every `relay_gap` row. Returns how many were served; one that
/// fails is logged and served by a later pass.
///
/// # Errors
///
/// A database error reading them, or on three in a row.
pub async fn serve_gaps_once(pool: &PgPool) -> Result<usize, TxError> {
    let gaps: Vec<(String, String, i64)> =
        sqlx::query_as("SELECT did, kind, version FROM relay_gap ORDER BY did")
            .fetch_all(pool)
            .await?;
    let mut served = 0;
    // The database itself is down after this many failures in a row.
    let mut failed_in_a_row = 0;
    for (did, kind, version) in gaps {
        match serve_gap(pool, &did, &kind, version).await {
            Ok(()) => {
                served += 1;
                failed_in_a_row = 0;
            }
            Err(e) if failed_in_a_row < 2 => {
                failed_in_a_row += 1;
                tracing::warn!(event = "relay_gap_failed", did = %did, error = %e);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(served)
}

/// Serve one `relay_gap` row (deleted unserved for a DID being purged or
/// purged).
async fn serve_gap(pool: &PgPool, did: &str, kind: &str, version: i64) -> Result<(), TxError> {
    let queued = if crate::purge::marked(pool, did).await? {
        None
    } else {
        let mut uris = tracked_uris_of(pool, did).await?;
        if kind == "relay" {
            uris.push(format!("at://{did}/app.bsky.actor.profile/self"));
        }
        for uri in &uris {
            queue_alone(pool, uri, did).await?;
        }
        Some(uris.len())
    };
    sqlx::query("DELETE FROM relay_gap WHERE did = $1 AND version = $2")
        .bind(did)
        .bind(version)
        .execute(pool)
        .await?;
    match queued {
        None => tracing::info!(event = "relay_gap_dropped_purge", did = %did),
        Some(queued) => tracing::warn!(event = "relay_gap", did = %did, kind = %kind, queued),
    }
    Ok(())
}
