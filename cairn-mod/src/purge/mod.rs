//! The deleted-account purge.
//!
//! - **Learning of a deletion.** The relay consumer's `#account` / `#identity`
//!   transaction calls [`note_frame`]: an `#account` frame with status
//!   `deleted` sets `deleted_seen_at` and owes a confirmation check; an
//!   `#account` frame with `active = true` while `deleted_seen_at` is set, or
//!   any `#identity` frame, owes one too (`purge_check_due`). The consumer
//!   never fetches; [`run_checks`] runs the owed checks.
//! - **The check** ([`DeletionCheck`], [`FreshCheck`]) reads a **fresh**
//!   resolution, never the cache or a stored document: a tombstoned PLC
//!   document, or `RepoNotFound` / status `deleted` from `getRepoStatus` at
//!   the PDS that document names, confirms; a non-tombstoned document whose
//!   PDS shows the repo active is active; anything else is a failed check.
//!   [`apply_answer`] writes its result: active clears both deletion fields
//!   and `purging_at` in one statement; a confirmation sets
//!   `deleted_confirmed_at` if unset (a tombstone also sets
//!   `deleted_seen_at`, the `#identity` case); a failed check changes
//!   nothing, and an unconfirmed deletion is checked again a day later. A
//!   repo gone at a non-tombstoned document never starts the clock on its own
//!   (only after an `#account` `deleted` frame set `deleted_seen_at`). An
//!   answer is written only while the check owed is the one it was made
//!   for: a frame that came during the check owes a new one, which the older
//!   answer must not settle.
//! - **The purge** ([`purge_pass`]): once `deleted_confirmed_at` is older
//!   than `[retention] deleted_account_days`, with no hold ([`held`]) and a
//!   fresh re-confirmation, `purging_at` is committed alone, then one
//!   transaction per record URI ([`purge_uri`]) and one for the account
//!   ([`purge_account`]), each re-reading the row and the holds under the
//!   row's `FOR UPDATE`. A hold, a cleared mark or a cleared confirmation
//!   stops it, clearing `purging_at` when it is still the worker's. A held
//!   or unconfirmed attempt is tried again a day later (`purge_next_at`).
//! - **One DID's error** (a check's or a purge's) is logged and tried again
//!   later, `purging_at` cleared, and the pass goes on; a database that
//!   cannot be reached ends the pass.
//! - **Everything else.** While `purging_at` or `purged_at` is set, every
//!   path other than an event transaction writes nothing for the DID: each
//!   checks [`marked`] after its per-URI lock, and the writers that take no
//!   per-URI lock take the row with [`OrderedTx::lock_tracked_unpurged`].
//!   The one exception is the check an `#account` / `#identity` frame owes
//!   while `purging_at` is set: it is still noted, and [`run_checks`] runs in
//!   a task of its own, so a reactivation seen mid-purge stops the purge.
//!   Event transactions clear both marks (`lock_for_event`), and an account
//!   takedown's capture transactions do too
//!   ([`OrderedTx::clear_purge_marks`]).
//! - **Kept**: `moderation_event`, `kryphocron_view`, `label`, outbox,
//!   report-layer, inbox and safelink rows. A capture of a purged DID's post
//!   is refused with [`snapshot_purged`] and writes no row.
//! - **Nothing decoded** is ever stored: kryphocron posts are decoded from the
//!   stored block as a screen renders them ([`crate::decode`]), so deleting
//!   the `subject_snapshot` rows leaves nothing decoded behind.
//!
//! Every time is the database clock.

use std::future::Future;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgPool};

use crate::clients::did::{DidResolver, FreshAnswer};
use crate::clients::pds::{PdsClient, is_xrpc_4xx};
use crate::db::{OrderedTx, RowLock, TxError};
use crate::error::XrpcError;
use crate::relay::apply::AccountRow;

/// At most this many owed checks per pass.
pub const CHECKS_PER_PASS: i64 = 50;

/// The resolved reason a purged note gets.
pub const NOTE_REASON: &str = "account deleted and purged";

/// Whether `did` is being purged or was purged (a plain read). Every path
/// other than an event transaction writes nothing for the DID when it is.
///
/// # Errors
///
/// A database error.
pub async fn marked<'e>(conn: impl sqlx::PgExecutor<'e>, did: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM tracked_account
                        WHERE did = $1 AND (purging_at IS NOT NULL OR purged_at IS NOT NULL))",
    )
    .bind(did)
    .fetch_one(conn)
    .await
}

/// When `did`'s data was purged, if it was (the subject screen's "purged on
/// `<date>` after the account was deleted").
///
/// # Errors
///
/// A database error.
pub async fn purged_at<'e>(
    conn: impl sqlx::PgExecutor<'e>,
    did: &str,
) -> Result<Option<DateTime<Utc>>, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, Option<DateTime<Utc>>>(
        "SELECT purged_at FROM tracked_account WHERE did = $1",
    )
    .bind(did)
    .fetch_optional(conn)
    .await?
    .flatten())
}

/// The refusal of a read for a purged DID: `404 SnapshotPurged`.
pub fn snapshot_purged() -> XrpcError {
    XrpcError::new(
        axum::http::StatusCode::NOT_FOUND,
        "SnapshotPurged",
        Some("the account was deleted and its stored data purged"),
    )
}

/// Whether an open case holds `did`'s purge: a status row of the account
/// or any of its records whose review state is `open` or `escalated`, or
/// that is `appealed`; or a report ticket of the DID someone is visibly
/// working: `escalated` or
/// `assigned`, or with an active permanent claim (a `moderator_assignment`
/// with its `report_id` and a null `end_at`). An untouched `open` or
/// `queued` ticket adds nothing. The one hold check, used by the daily pass
/// and by each purge transaction's re-read. Report, activity, claim and
/// queue rows are never purged.
///
/// # Errors
///
/// A database error.
pub async fn held<'e>(conn: impl sqlx::PgExecutor<'e>, did: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM moderation_subject_status
                        WHERE did = $1
                          AND (review_state IN ('open', 'escalated') OR appealed IS TRUE))
             OR EXISTS (SELECT 1 FROM report r
                        WHERE r.did = $1 AND r.status <> 'closed'
                          AND (r.status IN ('escalated', 'assigned')
                               OR EXISTS (SELECT 1 FROM moderator_assignment ma
                                          WHERE ma.report_id = r.id AND ma.end_at IS NULL)))",
    )
    .bind(did)
    .fetch_one(conn)
    .await
}

/// Note an `#account` / `#identity` frame of a tracked DID that was not
/// purged, in the consumer's transaction (which holds the row `FOR
/// UPDATE`), at `now` (its clock read). For a DID being purged this is the
/// frame's only write: the check it owes runs beside the purge
/// ([`run_checks`] has its own task), so a reactivation found mid-purge
/// clears `purging_at` and stops it.
///
/// # Errors
///
/// A database error.
pub async fn note_frame(
    conn: &mut PgConnection,
    row: &AccountRow<'_>,
    now: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    let sql = match (row.kind, row.status, row.active) {
        ("account", Some("deleted"), _) => {
            tracing::info!(event = "account_deletion_seen", did = row.did);
            "UPDATE tracked_account SET
                 deleted_seen_at = coalesce(deleted_seen_at, $2),
                 purge_check_due = CASE WHEN deleted_confirmed_at IS NULL THEN $2
                                        ELSE purge_check_due END
             WHERE did = $1"
        }
        ("account", _, Some(true)) => {
            "UPDATE tracked_account SET purge_check_due = $2
             WHERE did = $1 AND deleted_seen_at IS NOT NULL"
        }
        ("identity", _, _) => "UPDATE tracked_account SET purge_check_due = $2 WHERE did = $1",
        _ => return Ok(()),
    };
    sqlx::query(sql)
        .bind(row.did)
        .bind(now)
        .execute(conn)
        .await?;
    Ok(())
}

/// A confirmation check's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// A fresh PLC document is tombstoned.
    Tombstoned,
    /// The PDS a fresh, non-tombstoned document names answers `RepoNotFound`
    /// or status `deleted`.
    RepoGone,
    /// A fresh, non-tombstoned document whose PDS shows the repo active.
    Active,
    /// Anything else: a failed check, never a confirmation.
    Failed,
}

impl Answer {
    /// Whether it confirms a deletion.
    pub fn confirms(self) -> bool {
        matches!(self, Self::Tombstoned | Self::RepoGone)
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Tombstoned => "tombstoned",
            Self::RepoGone => "repo_gone",
            Self::Active => "active",
            Self::Failed => "failed",
        }
    }
}

/// The confirmation check (a seam for tests).
pub trait DeletionCheck: Send + Sync {
    /// Check `did` from a fresh resolution.
    fn check(&self, did: &str) -> impl Future<Output = Answer> + Send;
}

/// The check against the network: a fresh resolution, then `getRepoStatus`
/// at the PDS it names.
#[derive(Debug, Clone)]
pub struct FreshCheck {
    /// The resolver (only its fresh, uncached resolution is used).
    pub resolver: DidResolver,
    /// The PDS client.
    pub pds: Arc<PdsClient>,
}

impl DeletionCheck for FreshCheck {
    async fn check(&self, did: &str) -> Answer {
        let doc = match self.resolver.resolve_for_purge(did).await {
            Ok(FreshAnswer::Tombstoned) => return Answer::Tombstoned,
            Ok(FreshAnswer::Document(doc)) => doc,
            Err(e) => {
                tracing::warn!(event = "purge_check_resolution_failed", did, error = %e);
                return Answer::Failed;
            }
        };
        let Some(host) = doc.pds_endpoint() else {
            return Answer::Failed;
        };
        match self.pds.get_repo_status(&host, did).await.outcome {
            Ok(s) if s.active => Answer::Active,
            Ok(s) if s.status.as_deref() == Some("deleted") => Answer::RepoGone,
            Ok(_) => Answer::Failed,
            Err(f) if is_xrpc_4xx(&f, "RepoNotFound") => Answer::RepoGone,
            Err(_) => Answer::Failed,
        }
    }
}

/// Write a check's answer for `did` (never for a purged DID), made while
/// the check owed was `owed` (`purge_check_due`, read before it): nothing is
/// written when a frame has owed a new one since. Returns whether the
/// deletion is confirmed afterwards.
///
/// # Errors
///
/// A database error.
pub async fn apply_answer(
    pool: &PgPool,
    did: &str,
    answer: Answer,
    owed: Option<DateTime<Utc>>,
) -> Result<bool, sqlx::Error> {
    let sql = match answer {
        // One statement clears the deletion fields and a running purge's
        // mark (only `purging_at`).
        Answer::Active => {
            "UPDATE tracked_account SET deleted_seen_at = NULL, deleted_confirmed_at = NULL,
                 purging_at = NULL, purge_check_due = NULL, purge_next_at = NULL
             WHERE did = $1 AND purged_at IS NULL
               AND coalesce(purge_check_due, 'infinity') = coalesce($2, 'infinity'::timestamptz)
             RETURNING deleted_confirmed_at IS NOT NULL"
        }
        Answer::Tombstoned => {
            "UPDATE tracked_account SET
                 deleted_seen_at = coalesce(deleted_seen_at, clock_timestamp()),
                 deleted_confirmed_at = coalesce(deleted_confirmed_at, clock_timestamp()),
                 purge_check_due = NULL
             WHERE did = $1 AND purged_at IS NULL
               AND coalesce(purge_check_due, 'infinity') = coalesce($2, 'infinity'::timestamptz)
             RETURNING deleted_confirmed_at IS NOT NULL"
        }
        Answer::RepoGone => {
            "UPDATE tracked_account SET
                 deleted_confirmed_at = CASE WHEN deleted_seen_at IS NOT NULL
                                             THEN coalesce(deleted_confirmed_at, clock_timestamp())
                                        END,
                 purge_check_due = NULL
             WHERE did = $1 AND purged_at IS NULL
               AND coalesce(purge_check_due, 'infinity') = coalesce($2, 'infinity'::timestamptz)
             RETURNING deleted_confirmed_at IS NOT NULL"
        }
        Answer::Failed => {
            "UPDATE tracked_account SET purge_check_due =
                 CASE WHEN deleted_seen_at IS NOT NULL AND deleted_confirmed_at IS NULL
                      THEN clock_timestamp() + interval '1 day' END
             WHERE did = $1 AND purged_at IS NULL
               AND coalesce(purge_check_due, 'infinity') = coalesce($2, 'infinity'::timestamptz)
             RETURNING deleted_confirmed_at IS NOT NULL"
        }
    };
    let confirmed: Option<bool> = sqlx::query_scalar(sql)
        .bind(did)
        .bind(owed)
        .fetch_optional(pool)
        .await?;
    tracing::info!(
        event = "purge_check",
        did,
        answer = answer.as_str(),
        confirmed = confirmed.unwrap_or(false)
    );
    Ok(confirmed.unwrap_or(false))
}

/// Whether `e` means the database cannot be reached, so the rows after this
/// one would fail too.
fn unavailable(e: &TxError) -> bool {
    matches!(e, TxError::Db(e) if crate::error::unavailable_sqlstate(e).is_some())
}

/// Run every owed confirmation check (at most [`CHECKS_PER_PASS`]). Returns
/// how many ran. One whose answer cannot be written is logged and checked
/// again 5 minutes later.
///
/// # Errors
///
/// The owed checks could not be read, or one put off.
pub async fn run_checks<C: DeletionCheck>(pool: &PgPool, check: &C) -> Result<usize, sqlx::Error> {
    let due: Vec<(String, DateTime<Utc>)> = sqlx::query_as(
        "SELECT did, purge_check_due FROM tracked_account
         WHERE purge_check_due <= clock_timestamp() AND purged_at IS NULL
         ORDER BY purge_check_due LIMIT $1",
    )
    .bind(CHECKS_PER_PASS)
    .fetch_all(pool)
    .await?;
    for (did, owed) in &due {
        let answer = check.check(did).await;
        if let Err(e) = apply_answer(pool, did, answer, Some(*owed)).await {
            tracing::warn!(event = "purge_check_failed", did = %did, error = %crate::error::Error::from(e));
            // Put off, or it would be first in every pass.
            sqlx::query(
                "UPDATE tracked_account
                 SET purge_check_due = clock_timestamp() + interval '5 minutes'
                 WHERE did = $1 AND purge_check_due = $2",
            )
            .bind(did)
            .bind(owed)
            .execute(pool)
            .await?;
        }
    }
    Ok(due.len())
}

/// How one DID's purge attempt ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purge {
    /// Purged: `purged_at` set.
    Purged,
    /// A hold: nothing purged, tried again a day later.
    Held,
    /// The re-confirmation found the repo active: the deletion is cleared.
    Cancelled,
    /// The re-confirmation failed: tried again a day later.
    Postponed,
    /// A purge transaction found a hold, a cleared mark or a cleared
    /// confirmation: it stopped (what earlier transactions purged stays
    /// purged).
    Stopped,
}

async fn postpone(pool: &PgPool, did: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE tracked_account SET purge_next_at = clock_timestamp() + interval '1 day'
         WHERE did = $1 AND purged_at IS NULL",
    )
    .bind(did)
    .execute(pool)
    .await?;
    Ok(())
}

/// Put off a purge that ended in an error, an hour, and clear the mark it may
/// have left: the DID is not left marked as purging meanwhile.
async fn put_off(pool: &PgPool, did: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE tracked_account
         SET purging_at = NULL, purge_next_at = clock_timestamp() + interval '1 hour'
         WHERE did = $1 AND purged_at IS NULL",
    )
    .bind(did)
    .execute(pool)
    .await?;
    Ok(())
}

/// The purge's pass: every DID whose period has passed and whose next
/// attempt is due. Returns each DID's result, those that ended in an error
/// (logged, tried again an hour later) left out.
///
/// # Errors
///
/// The database cannot be reached.
pub async fn purge_pass<C: DeletionCheck>(
    pool: &PgPool,
    check: &C,
    deleted_account_days: u32,
) -> Result<Vec<(String, Purge)>, TxError> {
    let due: Vec<String> = sqlx::query_scalar(
        "SELECT did FROM tracked_account
         WHERE deleted_confirmed_at IS NOT NULL AND purged_at IS NULL
           AND deleted_confirmed_at + make_interval(days => $1) <= clock_timestamp()
           AND (purge_next_at IS NULL OR purge_next_at <= clock_timestamp())
         ORDER BY did",
    )
    .bind(i32::try_from(deleted_account_days).unwrap_or(i32::MAX))
    .fetch_all(pool)
    .await?;
    let mut out = Vec::with_capacity(due.len());
    for did in due {
        match purge_one(pool, check, &did).await {
            Ok(r) => out.push((did, r)),
            Err(e) if unavailable(&e) => return Err(e),
            Err(e) => {
                tracing::warn!(event = "purge_failed", did = %did, error = %e);
                put_off(pool, &did).await?;
            }
        }
    }
    Ok(out)
}

/// One DID's attempt (module docs).
///
/// # Errors
///
/// A database or lock-order error.
pub async fn purge_one<C: DeletionCheck>(
    pool: &PgPool,
    check: &C,
    did: &str,
) -> Result<Purge, TxError> {
    if held(pool, did).await? {
        // A mark a crashed run left is cleared too: a held DID is never
        // left marked as purging.
        sqlx::query("UPDATE tracked_account SET purging_at = NULL WHERE did = $1")
            .bind(did)
            .execute(pool)
            .await?;
        postpone(pool, did).await?;
        tracing::info!(event = "purge_held", did);
        return Ok(Purge::Held);
    }
    let owed: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT purge_check_due FROM tracked_account WHERE did = $1")
            .bind(did)
            .fetch_optional(pool)
            .await?
            .flatten();
    let answer = check.check(did).await;
    if answer == Answer::Active {
        apply_answer(pool, did, answer, owed).await?;
        tracing::info!(event = "purge_cancelled", did);
        return Ok(Purge::Cancelled);
    }
    if !answer.confirms() {
        postpone(pool, did).await?;
        tracing::info!(event = "purge_postponed", did, answer = answer.as_str());
        return Ok(Purge::Postponed);
    }
    // `purging_at`, committed in a statement of its own.
    let mark: Option<DateTime<Utc>> = sqlx::query_scalar(
        "UPDATE tracked_account SET purging_at = clock_timestamp()
         WHERE did = $1 AND purged_at IS NULL AND deleted_confirmed_at IS NOT NULL
         RETURNING purging_at",
    )
    .bind(did)
    .fetch_optional(pool)
    .await?;
    let Some(mark) = mark else {
        return Ok(Purge::Stopped);
    };
    tracing::info!(event = "purge_started", did);
    // The URIs are listed twice: a write that checked the mark before it
    // was committed may still have been in flight at the first listing.
    for _ in 0..2 {
        for uri in uris_of(pool, did).await? {
            if !purge_uri(pool, did, &uri, mark).await? {
                postpone(pool, did).await?;
                tracing::info!(event = "purge_stopped", did);
                return Ok(Purge::Stopped);
            }
        }
    }
    if !purge_account(pool, did, mark).await? {
        postpone(pool, did).await?;
        tracing::info!(event = "purge_stopped", did);
        return Ok(Purge::Stopped);
    }
    Ok(Purge::Purged)
}

/// Every record URI of `did` cairn holds anything for.
async fn uris_of(pool: &PgPool, did: &str) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT uri FROM subject_snapshot WHERE did = $1
         UNION SELECT uri FROM subject_record_state WHERE did = $1
         UNION SELECT uri FROM hosting_event WHERE did = $1 AND uri IS NOT NULL
         UNION SELECT uri FROM relay_proof WHERE did = $1
         UNION SELECT uri FROM relay_pending_verification WHERE did = $1
         UNION SELECT subject_uri FROM prism_reindex_check
               WHERE subject_did = $1 AND subject_uri IS NOT NULL
         UNION SELECT uri FROM report_snapshot WHERE starts_with(uri, 'at://' || $1 || '/')
         ORDER BY 1",
    )
    .bind(did)
    .fetch_all(pool)
    .await
}

/// Under the row's `FOR UPDATE`: whether the purge may go on (`purging_at`
/// is still `mark`, the deletion still confirmed, no hold). When it may
/// not and `purging_at` is still `mark`, it is cleared here.
async fn may_go_on(
    conn: &mut PgConnection,
    did: &str,
    mark: DateTime<Utc>,
) -> Result<bool, sqlx::Error> {
    let row: Option<(Option<DateTime<Utc>>, bool)> = sqlx::query_as(
        "SELECT purging_at, deleted_confirmed_at IS NOT NULL FROM tracked_account WHERE did = $1",
    )
    .bind(did)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((purging_at, confirmed)) = row else {
        return Ok(false);
    };
    let ours = purging_at == Some(mark);
    if ours && confirmed && !held(&mut *conn, did).await? {
        return Ok(true);
    }
    if ours {
        sqlx::query("UPDATE tracked_account SET purging_at = NULL WHERE did = $1")
            .bind(did)
            .execute(conn)
            .await?;
    }
    Ok(false)
}

/// One record URI's purge transaction: its lock, then the DID's row `FOR
/// UPDATE`, the re-read, and the URI's rows. Returns false when it stopped.
///
/// # Errors
///
/// A database or lock-order error.
pub async fn purge_uri(
    pool: &PgPool,
    did: &str,
    uri: &str,
    mark: DateTime<Utc>,
) -> Result<bool, TxError> {
    let mut tx = OrderedTx::begin(pool).await?;
    tx.lock_uri(uri).await?;
    tx.lock_tracked_account(did, RowLock::Update, false).await?;
    if !may_go_on(tx.conn(), did, mark).await? {
        tx.commit().await?;
        return Ok(false);
    }
    for sql in [
        "DELETE FROM subject_snapshot WHERE uri = $1",
        "DELETE FROM subject_record_state WHERE uri = $1",
        "DELETE FROM report_snapshot WHERE uri = $1",
        "DELETE FROM relay_pending_verification WHERE uri = $1",
        "DELETE FROM relay_proof WHERE uri = $1",
        "DELETE FROM hosting_event WHERE uri = $1",
        "DELETE FROM prism_reindex_check WHERE subject_uri = $1",
    ] {
        sqlx::query(sql).bind(uri).execute(tx.conn()).await?;
    }
    tx.commit().await?;
    Ok(true)
}

/// The account's purge transaction: the DID's row `FOR UPDATE`, the
/// re-read, the DID's remaining rows, its open re-index notes resolved
/// (`resolved_by = 'purge'`), `purged_at` set and `purging_at` cleared.
/// Returns false when it stopped.
///
/// # Errors
///
/// A database or lock-order error.
pub async fn purge_account(pool: &PgPool, did: &str, mark: DateTime<Utc>) -> Result<bool, TxError> {
    let mut tx = OrderedTx::begin(pool).await?;
    tx.lock_tracked_account(did, RowLock::Update, false).await?;
    if !may_go_on(tx.conn(), did, mark).await? {
        tx.commit().await?;
        return Ok(false);
    }
    let now = tx.db_now().await?;
    for sql in [
        "DELETE FROM relay_chain WHERE did = $1",
        "DELETE FROM relay_gap WHERE did = $1",
        "DELETE FROM subject_blob WHERE did = $1",
        "DELETE FROM relay_pending_verification WHERE did = $1",
        "DELETE FROM relay_proof WHERE did = $1",
        "DELETE FROM hosting_event WHERE did = $1",
        "DELETE FROM prism_reindex_check WHERE subject_did = $1",
        "DELETE FROM stored_did_document WHERE did = $1",
    ] {
        sqlx::query(sql).bind(did).execute(tx.conn()).await?;
    }
    crate::model::opened::purge(tx.conn(), did).await?;
    let notes: Vec<i64> = sqlx::query_scalar(
        "UPDATE prism_reindex_note
         SET resolved_by = 'purge', resolved_at = $2, resolved_reason = $3
         WHERE subject_did = $1 AND resolved_by IS NULL
         RETURNING id",
    )
    .bind(did)
    .bind(now)
    .bind(NOTE_REASON)
    .fetch_all(tx.conn())
    .await?;
    sqlx::query(
        "UPDATE tracked_account SET purged_at = $2, purging_at = NULL, purge_check_due = NULL,
             purge_next_at = NULL
         WHERE did = $1",
    )
    .bind(did)
    .bind(now)
    .execute(tx.conn())
    .await?;
    tx.commit().await?;
    for id in &notes {
        tracing::info!(event = "reindex_note_resolved", id, resolved_by = "purge");
    }
    tracing::info!(event = "account_purged", did, notes = notes.len());
    Ok(true)
}

#[cfg(test)]
mod tests;
