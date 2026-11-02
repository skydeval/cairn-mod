//! Follow-up reads and gap serving (,
//! "Bounds against a hostile relay", "Gaps").
//!
//! - **Follow-up read** ([`followup_once`]): a queued URI is read at the
//!   **author's PDS directly** (`getRecord` at the `#atproto_pds` of its DID
//!   document), never E5, so neither the E5 clocks nor L58 apply. It is a
//!   completed read: a version is stored `author_pds` and sets the live
//!   state (a private post's with `live_from_fallback`, as every PDS write
//!   does), a `RecordNotFound` marks the record deleted, and the URI's
//!   report rows are re-evaluated. A `RecordNotFound` while cairn's own
//!   takedown may be applied at that PDS is a failed read
//!   ([`OwnTakedownCheck`]). A failed read is retried on 5/5/15/60/240
//!   minutes (the 1-minute step is 5: no read of a URI within 5 minutes of
//!   the last), then dropped; a success or the drop resets the attempts.
//! - **Gap serving** ([`serve_gaps_once`]): each `relay_gap` row queues a
//!   follow-up of every tracked record of its DID (a relay gap also the
//!   account's profile), each under the per-URI bound and in its own
//!   per-URI transaction, then is deleted only at the version read, so a
//!   gap merged meanwhile is served again; `relay_gap` is logged with its
//!   kind.

use std::future::Future;

use chrono::{DateTime, TimeDelta, Utc};
use sqlx::{PgConnection, PgPool};
use url::Url;

use super::apply::queue_followup;
use crate::clients::did::{DidResolver, Freshness};
use crate::clients::pds::{Read, ReadFailure, RecordAnswer, RecordRef, RecordSource};
use crate::db::{OrderedTx, TxError};
use crate::model::snapshot::chain::{Answer, ChainInput, PdsReason, ReadOutcome, apply_read};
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

/// Whether cairn's own takedown may be applied at the PDS a read was sent
/// to: then that PDS's
/// `RecordNotFound` is a failed read, not a deletion.
pub trait OwnTakedownCheck: Send + Sync {
    /// The rule for a read of `uri` (by `did`) sent to `host` at `sent_at`.
    fn may_be_applied(
        &self,
        conn: &mut PgConnection,
        host: &Url,
        uri: &str,
        did: &str,
        sent_at: DateTime<Utc>,
    ) -> impl Future<Output = Result<bool, sqlx::Error>> + Send;
}

/// The interim check until the shared own-takedown predicate lands:
/// any account row of the DID or record row of the URI in the outbox, at
/// any target and in any state, counts as "may be applied". A superset of
/// the rule's answer, so it errs toward a failed read over a false
/// deletion.
#[derive(Debug, Clone, Copy, Default)]
pub struct AnyOutboxRow;

impl OwnTakedownCheck for AnyOutboxRow {
    async fn may_be_applied(
        &self,
        conn: &mut PgConnection,
        _host: &Url,
        uri: &str,
        did: &str,
        _sent_at: DateTime<Utc>,
    ) -> Result<bool, sqlx::Error> {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM enforcement_outbox
                            WHERE (kind = 'account' AND did = $2)
                               OR (kind = 'record' AND uri = $1))",
        )
        .bind(uri)
        .bind(did)
        .fetch_one(conn)
        .await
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

/// One follow-up read of `uri`, selected with `due` and `attempts`.
///
/// # Errors
///
/// A database error.
pub async fn followup<R: RecordSource, O: OwnTakedownCheck>(
    pool: &PgPool,
    resolver: &DidResolver,
    pds: &R,
    own: &O,
    uri: &str,
    due: DateTime<Utc>,
    attempts: i32,
) -> Result<FollowupOutcome, TxError> {
    let subject = Subject::record(uri).ok();
    let (host, read) = match &subject {
        None => (None, failed_read(None, "not a moderable record URI")),
        Some(s) => {
            let rp = s.record_path().expect("a record subject");
            let host = resolver
                .resolve(s.did(), Freshness::Cached)
                .await
                .ok()
                .and_then(|d| d.pds_endpoint());
            let read = match &host {
                Some(h) => {
                    pds.get_record(
                        h,
                        &RecordRef {
                            did: s.did(),
                            collection: rp.collection(),
                            rkey: rp.rkey(),
                        },
                        None,
                    )
                    .await
                }
                None => failed_read(None, "the author's PDS is not known"),
            };
            (host, read)
        }
    };

    let mut tx = OrderedTx::begin(pool).await?;
    tx.lock_uri(uri).await?;
    let now = tx.db_now().await?;
    let mut read = read;
    if let (Some(s), RecordAnswer::NotFound) = (&subject, &read.outcome)
        && own
            .may_be_applied(tx.conn(), &read.host, uri, s.did(), read.sent_at)
            .await?
    {
        read.outcome = RecordAnswer::Failed(ReadFailure::Fetch(
            "cairn's own takedown may be applied at this PDS".to_owned(),
        ));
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
        };
        apply_read(tx.conn(), &input, &outcome, false).await?;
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
    for (uri, at, attempts) in due {
        followup(pool, resolver, pds, own, &uri, at, attempts).await?;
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
