//! Follow-up reads and gap serving (,
//! "Bounds against a hostile relay", "Gaps").
//!
//! - **Follow-up read** ([`followup_once`]): a queued URI is read at the
//!   **author's PDS directly** (the `#atproto_pds` of its DID document),
//!   never E5, so neither the E5 clocks nor L58 apply. The read runs
//!   order ("Reading the author's PDS"): `getRepoStatus`, then
//!   `getLatestCommit`, once per DID per pass (a gap's re-reads of one DID
//!   share them, [`AccountChecks`]), then `getRecord` only for an active
//!   repo. A version is stored `author_pds` and sets the live state (a
//!   private post's with `live_from_fallback`, as every PDS write does); a
//!   `RecordNotFound`, or a repo the host no longer has, marks the record
//!   deleted; the URI's report rows are re-evaluated. A taken-down or
//!   deactivated account is a failed read (logged `pds_account_inactive`
//!   outside the own-takedown rule). A not-found while cairn's own takedown
//!   may be applied at that PDS is a failed read ([`OwnTakedownCheck`],
//!   judged with step 1's send time). A failed read is retried on 5/5/15/60/240
//!   minutes (the 1-minute step is 5: no read of a URI within 5 minutes of
//!   the last), then dropped; a success or the drop resets the attempts.
//! - **Gap serving** ([`serve_gaps_once`]): each `relay_gap` row queues a
//!   follow-up of every tracked record of its DID (a relay gap also the
//!   account's profile), each under the per-URI bound and in its own
//!   per-URI transaction, then is deleted only at the version read, so a
//!   gap merged meanwhile is served again; `relay_gap` is logged with its
//!   kind.

use std::collections::HashMap;

use chrono::{DateTime, TimeDelta, Utc};
use sqlx::{PgConnection, PgPool};
use url::Url;

use super::apply::queue_followup;
use crate::clients::did::{DidResolver, Freshness};
use crate::clients::pds::{AccountRead, Read, ReadFailure, RecordAnswer, RecordRef, RecordSource};
use crate::db::{OrderedTx, TxError};
use crate::model::snapshot::chain::{
    Answer, ChainInput, PdsReason, ReadOutcome, account_check, apply_read, read_after_check,
};
use crate::model::subject::Subject;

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
use crate::outbox::own_takedown::{Covered, Judgment};

/// The interim check until  moves this path to the shared rule
/// ([`crate::outbox::own_takedown::OwnTakedownRule`]): any account row of
/// the DID or record row of the URI in the outbox, at any target and in any
/// state, counts as "may be applied". A superset of the rule's answer, so
/// it errs toward a failed read over a false deletion. These paths never
/// read E5, so it answers no URI as under cairn's takedown at prism.
#[derive(Debug, Clone, Copy, Default)]
pub struct AnyOutboxRow;

impl OwnTakedownCheck for AnyOutboxRow {
    async fn judge(
        &self,
        conn: &mut PgConnection,
        _host: &Url,
        covered: Covered<'_>,
        _sent_at: DateTime<Utc>,
    ) -> Result<Judgment, sqlx::Error> {
        let (uri, did) = match covered {
            Covered::Record { uri, did } => (Some(uri), did),
            Covered::Blob { did, .. } | Covered::Account { did } => (None, did),
        };
        let (account_row, subject_row): (bool, bool) = sqlx::query_as(
            "SELECT EXISTS (SELECT 1 FROM enforcement_outbox WHERE kind = 'account' AND did = $2),
                    EXISTS (SELECT 1 FROM enforcement_outbox WHERE kind = 'record' AND uri = $1)",
        )
        .bind(uri)
        .bind(did)
        .fetch_one(conn)
        .await?;
        Ok(Judgment {
            subject_row,
            account_row,
            window: false,
        })
    }

    async fn under_prism_takedown(
        &self,
        _conn: &mut PgConnection,
        _uri: &str,
        _did: &str,
    ) -> Result<bool, sqlx::Error> {
        Ok(false)
    }
}

/// What one follow-up read did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FollowupOutcome {
    /// A completed read.
    Completed,
    /// A failed read, retried later.
    Retry,
    /// A failed read past its last retry: dropped.
    Dropped,
}

fn failed_read(host: Option<Url>, why: &str) -> Read<RecordAnswer> {
    Read {
        sent_at: Utc::now(),
        host: host.unwrap_or_else(|| Url::parse("https://unresolved.invalid").expect("static")),
        outcome: RecordAnswer::Failed(ReadFailure::Fetch(why.to_owned())),
    }
}

/// Steps 1–2 of "Reading the author's PDS" already made in one pass, by
/// DID: a gap's re-reads of one DID (and any other due URIs of it in the
/// same pass) share them.
pub type AccountChecks = HashMap<String, AccountRead>;

/// One follow-up read of `uri`, selected with `due` and `attempts`. The
/// read runs order: the account check (taken from `accounts` when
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
    let (host, read, account) = match &subject {
        None => (None, failed_read(None, "not a moderable record URI"), None),
        Some(s) => {
            let rp = s.record_path().expect("a record subject");
            let host = resolver
                .resolve(s.did(), Freshness::Cached)
                .await
                .ok()
                .and_then(|d| d.pds_endpoint());
            match &host {
                Some(h) => {
                    let account = account_check(pds, h, s.did(), accounts.get(s.did()), None).await;
                    accounts.insert(s.did().to_owned(), account.clone());
                    let record = RecordRef {
                        did: s.did(),
                        collection: rp.collection(),
                        rkey: rp.rkey(),
                    };
                    let read = read_after_check(pds, h, &record, &account, None).await;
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
    let now = tx.db_now().await?;
    let mut read = read;
    // The own-takedown rule, over the whole read: step 1's send time.
    let under_rule = match (&subject, &read.outcome) {
        (Some(s), RecordAnswer::NotFound)
        | (Some(s), RecordAnswer::Failed(ReadFailure::AccountInactive(_))) => {
            own.may_be_applied(tx.conn(), &read.host, uri, s.did(), read.sent_at)
                .await?
        }
        _ => false,
    };
    match &read.outcome {
        RecordAnswer::NotFound if under_rule => {
            read.outcome = RecordAnswer::Failed(ReadFailure::Fetch(
                "cairn's own takedown may be applied at this PDS".to_owned(),
            ));
        }
        RecordAnswer::Failed(ReadFailure::AccountInactive(state)) if !under_rule => {
            tracing::warn!(event = "pds_account_inactive", uri, status = state.as_str());
        }
        _ => {}
    }
    let completed = !matches!(read.outcome, RecordAnswer::Failed(_));
    if completed && let Some(s) = &subject {
        let rp = s.record_path().expect("a record subject");
        let private = s.is_private_post();
        let input = ChainInput {
            pds_host: host.as_ref(),
            ..ChainInput::new(uri, s.did(), rp.collection(), rp.rkey(), private, &[])
        };
        let outcome = ReadOutcome {
            answers: vec![Answer::Pds(read, private.then_some(PdsReason::NoRecord))],
            completed: true,
            degraded: false,
            pds_host: host.clone(),
            account,
        };
        apply_read(tx.conn(), &input, &outcome, false, own).await?;
    }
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
        FollowupOutcome::Completed | FollowupOutcome::Dropped => (None, 0),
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
    tx.commit().await?;
    if result == FollowupOutcome::Dropped {
        tracing::warn!(event = "relay_followup_dropped", uri);
    }
    Ok(result)
}

/// Every follow-up read due now, at most `limit`. Returns how many were
/// made.
///
/// # Errors
///
/// A database error.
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
    let n = due.len();
    let mut accounts = AccountChecks::new();
    for (uri, at, attempts) in due {
        followup(pool, resolver, pds, own, &mut accounts, &uri, at, attempts).await?;
    }
    Ok(n)
}

/// The tracked record URIs of `did`.
///
/// # Errors
///
/// A database error.
pub async fn tracked_uris_of(pool: &PgPool, did: &str) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT subject_uri FROM moderation_event
         WHERE subject_did = $1 AND subject_uri IS NOT NULL
         UNION
         SELECT uri FROM report_snapshot WHERE uri LIKE 'at://' || $1 || '/%'
         ORDER BY 1",
    )
    .bind(did)
    .fetch_all(pool)
    .await
}

async fn queue_alone(pool: &PgPool, uri: &str, did: &str) -> Result<(), TxError> {
    let mut tx = OrderedTx::begin(pool).await?;
    tx.lock_uri(uri).await?;
    let now = tx.db_now().await?;
    queue_followup(tx.conn(), uri, did, now).await?;
    tx.commit().await?;
    Ok(())
}

/// Serve every `relay_gap` row. Returns how many were served.
///
/// # Errors
///
/// A database error.
pub async fn serve_gaps_once(pool: &PgPool) -> Result<usize, TxError> {
    let gaps: Vec<(String, String, i64)> =
        sqlx::query_as("SELECT did, kind, version FROM relay_gap ORDER BY did")
            .fetch_all(pool)
            .await?;
    let n = gaps.len();
    for (did, kind, version) in gaps {
        let mut uris = tracked_uris_of(pool, &did).await?;
        if kind == "relay" {
            uris.push(format!("at://{did}/app.bsky.actor.profile/self"));
        }
        for uri in &uris {
            queue_alone(pool, uri, &did).await?;
        }
        sqlx::query("DELETE FROM relay_gap WHERE did = $1 AND version = $2")
            .bind(&did)
            .bind(version)
            .execute(pool)
            .await?;
        tracing::warn!(event = "relay_gap", did = %did, kind = %kind, queued = uris.len());
    }
    Ok(n)
}
