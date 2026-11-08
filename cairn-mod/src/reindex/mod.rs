//! The prism re-index check and re-index notes ( "The re-index
//! check", "Re-index notes"; `prism_reindex_check`, `prism_reindex_note`;
//! E6; L54, L66).
//!
//! **Rows.** Every `!takedown` negation cairn writes, on a DID or a URI of
//! any kind, by any release path, opens one check row for its subject
//! ([`open_for_negations`], in the negation's own transaction, after the
//! chain-tip lock). A `!suspend` negation opens none. A row ends rather than
//! being deleted (`ended_at`, `ended_by`, `outcome`); only a takedown that
//! writes a `!takedown` on its subject (for a URI row, also one on its DID)
//! deletes it ([`delete_for_takedown`]), and the purge.
//!
//! **The pass** ([`worker`]) asks prism (E6) about the open rows and, where
//! prism gives no conclusion, runs the fallback steps (E1, E5, the author's
//! PDS).
//!
//! **Notes.** A note is written once per cause for the check's subject
//! ([`NoteCause`]); it is hidden by a later `!takedown`-writing takedown of
//! its subject (read time, [`shown_notes`]), by E5 serving its subject after
//! it was written (`resolved_by = 'e5'`, [`hide_by_e5`]), or by hand
//! ([`resolve_note`]: a moderator's DID, or `operator`). Each logs
//! `reindex_note_resolved`, outside the audit chain. A note is never written
//! for a DID that is being purged or was purged (N842/N845/N849).
//!
//! **One clock ( S13).** Every time written is the database clock,
//! except the `prism_*` times, which are prism's clock as served; the
//! settle-margin test reads `pushed_confirmed_at`, the process clock
//!.

pub mod worker;

#[cfg(test)]
mod tests;

use chrono::{DateTime, TimeDelta, Utc};
use sqlx::{PgConnection, PgPool};

use crate::db::txn::{OrderedTx, TxError};
use crate::model::label_values::TAKEDOWN;
use crate::model::labels::StoredLabel;
use crate::model::subject::Subject;

/// Each subject is asked at most this often.
pub const ASK_EVERY: TimeDelta = TimeDelta::minutes(1);
/// Asking prism stops this long after the negation (prism sweeps a finished
/// state 7 days after it finishes, E6).
pub const ASK_FOR: TimeDelta = TimeDelta::days(7);
/// A terminal answer older than the negation less this is a past cycle's.
pub const STALE_MARGIN: TimeDelta = TimeDelta::seconds(30);
/// A `restoring`, `active` or `removing` answer holds the fallback back
/// until this long past the later of its read and its `nextAttemptAt`.
pub const FRESH_FOR: TimeDelta = TimeDelta::minutes(5);
/// `restoring` with `lastAnswer` `failed` for this long is shown and logged.
pub const FAILING_FOR: TimeDelta = TimeDelta::hours(1);
/// The most tracked records a DID's check probes beside its profile.
pub const PROBE_RECORDS: i64 = 25;
/// The profile collection: a DID's first probe.
pub const PROFILE: &str = "app.bsky.actor.profile";

/// The subject screen's text for a check ended `held_elsewhere` by `none`.
pub const HELD_ELSEWHERE_NEW_CYCLE: &str = "another moderation service took this subject down \
     again at prism; prism restores it when that ends";
/// The text for a check ended `held_elsewhere` by `active` at the 7-day stop.
pub const HELD_ELSEWHERE_ACTIVE: &str = "another moderation service still takes this subject \
     down at prism; prism restores it when that ends";
/// The text for a record check ended `held_elsewhere` after `refused`.
pub const HELD_ELSEWHERE_ACCOUNT: &str = "the author's account is taken down at prism by a \
     takedown cairn is not restoring; prism restores the post when that ends";
/// The text for a record check ended `held_by_account`.
pub const HELD_BY_ACCOUNT: &str =
    "prism finished the author's account restore; the post follows it";
/// The subject and Outbox screens' text while prism's own step keeps
/// failing (`restoring` / `failed` for over an hour).
pub const PRISM_RESTORE_FAILING: &str = "prism's restore of this subject keeps failing on \
     prism's side; its operator sees it on prism's Health card";
/// An unverified note's text.
pub const UNVERIFIED: &str = "cairn could not check whether prism re-indexed this subject; \
     open it in a prism-backed client or ask prism's operator for its `takedowns` row";
/// The remedy every note names.
pub const REMEDY: &str = "once no takedown of cairn's stands at that PDS (the Outbox shows the \
     reversal confirmed), take it down without a duration (`!takedown`; a `!suspend` does not \
     make prism re-fetch) and reverse it again; if prism's latest answer, shown beside the \
     note, has since become `restoring`, wait for it first";

/// How a check ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// prism restored the subject, or E5 serves it again.
    Restored,
    /// Nothing to re-index (deleted, deactivated, gone).
    NothingToReindex,
    /// Another service holds the subject (or its account) at prism.
    HeldElsewhere,
    /// The post follows its account's restore.
    HeldByAccount,
    /// E1 parsed `notMember`.
    NotMember,
    /// A note was written.
    Note,
    /// No answer from prism and no fallback steps.
    Unanswered,
}

impl Outcome {
    /// The stored spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Restored => "restored",
            Self::NothingToReindex => "nothing_to_reindex",
            Self::HeldElsewhere => "held_elsewhere",
            Self::HeldByAccount => "held_by_account",
            Self::NotMember => "not_member",
            Self::Note => "note",
            Self::Unanswered => "unanswered",
        }
    }
}

/// Who ended a check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndedBy {
    /// A conclusion from prism (the PDS step after prism's `restored`
    /// included, and the 7-day stop on `active`).
    Prism,
    /// cairn's own steps (and the unanswered end).
    Fallback,
}

impl EndedBy {
    /// The stored spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Prism => "prism",
            Self::Fallback => "fallback",
        }
    }
}

/// A note's cause.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoteCause {
    /// prism gave up while the PDS kept answering with a takedown.
    PrismAbandoned,
    /// prism does not hold the subject though its PDS serves it.
    PrismNotReindexed,
}

impl NoteCause {
    /// The stored spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PrismAbandoned => "prism_abandoned",
            Self::PrismNotReindexed => "prism_not_reindexed",
        }
    }

    /// The note's text: its cause, then the remedy.
    pub fn text(self) -> String {
        let cause = match self {
            Self::PrismAbandoned => {
                "prism gave up re-fetching this subject because its PDS kept answering with a \
                 takedown"
            }
            Self::PrismNotReindexed => "prism does not hold this subject though its PDS serves it",
        };
        format!("{cause}; {REMEDY}")
    }
}

/// The profile URI of `did`: a DID check's first probe.
pub fn profile_uri(did: &str) -> String {
    format!("at://{did}/{PROFILE}/self")
}

/// The DID of a label subject (a DID, or an at-URI's authority).
fn did_of(subject: &str) -> &str {
    subject
        .strip_prefix("at://")
        .map_or(subject, |r| r.split('/').next().unwrap_or(r))
}

/// Open one check row per `!takedown` negation in `labels` (the negations a
/// release or a reversal just wrote), in that transaction after the
/// chain-tip lock. A subject has at most one row: an existing row is
/// re-opened for the new negation. Returns how many rows were opened.
///
/// # Errors
///
/// The chain-tip lock is not held, or a database error.
pub async fn open_for_negations(
    tx: &mut OrderedTx,
    labels: &[StoredLabel],
) -> Result<u64, TxError> {
    let conn = tx.after_chain_tip()?;
    let mut opened = 0;
    for l in labels
        .iter()
        .filter(|l| l.label.neg && l.label.val == TAKEDOWN)
    {
        let subject = l.label.uri.as_str();
        let uri = subject.starts_with("at://").then_some(subject);
        opened += sqlx::query(
            "INSERT INTO prism_reindex_check
                 (subject_did, subject_uri, negation_label_id, negated_at, due_at)
             VALUES ($1, $2, $3, $4::timestamptz, $4::timestamptz)
             ON CONFLICT (subject_did, coalesce(subject_uri, '')) DO UPDATE SET
                 negation_label_id = EXCLUDED.negation_label_id,
                 negated_at = EXCLUDED.negated_at, due_at = EXCLUDED.due_at,
                 attempts = 0, pds_step = false, follows_did = false,
                 prism_state = NULL, prism_last_answer = NULL, prism_changed_at = NULL,
                 prism_updated_at = NULL, prism_waiting_since = NULL,
                 prism_next_attempt_at = NULL, prism_read_at = NULL,
                 prism_failing_since = NULL, prism_asked_at = NULL, prism_cycle_seen = false,
                 ended_at = NULL, ended_by = NULL, outcome = NULL",
        )
        .bind(did_of(subject))
        .bind(uri)
        .bind(l.id)
        .bind(&l.label.cts)
        .execute(&mut *conn)
        .await?
        .rows_affected();
    }
    Ok(opened)
}

/// A takedown that writes a `!takedown` label on `subject` deletes its check
/// row and, for an account, the check rows of every URI of the DID, in its
/// event transaction after the chain-tip lock. A `!suspend` must not
/// call this: it never ends or deletes a check. Returns how many rows.
///
/// # Errors
///
/// The chain-tip lock is not held, or a database error.
pub async fn delete_for_takedown(tx: &mut OrderedTx, subject: &Subject) -> Result<u64, TxError> {
    let conn = tx.after_chain_tip()?;
    Ok(sqlx::query(
        "DELETE FROM prism_reindex_check
         WHERE subject_did = $1 AND ($2::text IS NULL OR subject_uri = $2)",
    )
    .bind(subject.did())
    .bind(subject.uri())
    .execute(conn)
    .await?
    .rows_affected())
}

/// Write a note for the subject, unless its DID is being purged or was
/// purged. Returns whether one was written. In the caller's transaction,
/// after its chain-tip lock.
pub(crate) async fn write_note(
    conn: &mut PgConnection,
    did: &str,
    uri: Option<&str>,
    cause: NoteCause,
    verified: bool,
    prism_last_answer: Option<&str>,
) -> Result<bool, sqlx::Error> {
    if crate::purge::marked(&mut *conn, did).await? {
        return Ok(false);
    }
    sqlx::query(
        "INSERT INTO prism_reindex_note
             (subject_did, subject_uri, cause, verified, prism_last_answer, event_id_at_write,
              created_at)
         VALUES ($1, $2, $3, $4, $5,
                 (SELECT coalesce(max(id), 0) FROM moderation_event), clock_timestamp())",
    )
    .bind(did)
    .bind(uri)
    .bind(cause.as_str())
    .bind(verified)
    .bind(prism_last_answer)
    .execute(conn)
    .await?;
    tracing::warn!(
        event = "prism_reindex_note",
        did,
        uri = uri.unwrap_or_default(),
        cause = cause.as_str(),
        verified
    );
    Ok(true)
}

/// E5 served `uri` (by `did`) now: unresolved notes of that subject written
/// before now are hidden as `resolved_by = 'e5'` (for an account, its
/// profile's version hides the account's notes). Called where
/// `e5_served_at` is stamped. Returns how many.
///
/// # Errors
///
/// A database error.
pub async fn hide_by_e5(conn: &mut PgConnection, uri: &str, did: &str) -> Result<u64, sqlx::Error> {
    let ids: Vec<i64> = sqlx::query_scalar(
        "UPDATE prism_reindex_note SET resolved_by = 'e5', resolved_at = clock_timestamp()
         WHERE resolved_by IS NULL AND subject_did = $1 AND created_at < clock_timestamp()
           AND (subject_uri = $2 OR (subject_uri IS NULL AND $2 = $3))
         RETURNING id",
    )
    .bind(did)
    .bind(uri)
    .bind(profile_uri(did))
    .fetch_all(conn)
    .await?;
    for id in &ids {
        tracing::info!(event = "reindex_note_resolved", id, resolved_by = "e5");
    }
    Ok(ids.len() as u64)
}

/// A note as the subject and Outbox screens show it.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct Note {
    /// The row id (`cairn admin reindex-note resolve <id>`).
    pub id: i64,
    /// The subject DID.
    pub subject_did: String,
    /// The subject URI (null for an account).
    pub subject_uri: Option<String>,
    /// `prism_abandoned` or `prism_not_reindexed`.
    pub cause: String,
    /// Whether cairn verified the cause.
    pub verified: bool,
    /// prism's last answer behind it, when prism gave one.
    pub prism_last_answer: Option<String>,
    /// When it was written (database clock).
    pub created_at: DateTime<Utc>,
}

/// The notes shown now for one subject (`uri` `None`: the account):
/// unresolved, and with no later takedown of their subject that wrote a
/// `!takedown` (a record takedown, or an account takedown with no
/// duration).
///
/// # Errors
///
/// A database error.
pub async fn shown_notes(
    conn: &mut PgConnection,
    did: &str,
    uri: Option<&str>,
) -> Result<Vec<Note>, sqlx::Error> {
    sqlx::query_as(
        "SELECT n.id, n.subject_did, n.subject_uri, n.cause, n.verified, n.prism_last_answer,
                n.created_at
         FROM prism_reindex_note n
         WHERE n.subject_did = $1 AND n.subject_uri IS NOT DISTINCT FROM $2
           AND n.resolved_by IS NULL
           AND NOT EXISTS (
               SELECT 1 FROM moderation_event e
               WHERE e.id > n.event_id_at_write AND e.action = 'modEventTakedown'
                 AND e.subject_did = n.subject_did
                 AND e.subject_uri IS NOT DISTINCT FROM n.subject_uri
                 AND (n.subject_uri IS NOT NULL OR coalesce(e.duration_in_hours, 0) <= 0))
         ORDER BY n.id",
    )
    .bind(did)
    .bind(uri)
    .fetch_all(conn)
    .await
}

/// Every note shown now, on any subject (the Outbox screen), by the same
/// rule as [`shown_notes`].
///
/// # Errors
///
/// A database error.
pub async fn all_shown_notes(conn: &mut PgConnection) -> Result<Vec<Note>, sqlx::Error> {
    sqlx::query_as(
        "SELECT n.id, n.subject_did, n.subject_uri, n.cause, n.verified, n.prism_last_answer,
                n.created_at
         FROM prism_reindex_note n
         WHERE n.resolved_by IS NULL
           AND NOT EXISTS (
               SELECT 1 FROM moderation_event e
               WHERE e.id > n.event_id_at_write AND e.action = 'modEventTakedown'
                 AND e.subject_did = n.subject_did
                 AND e.subject_uri IS NOT DISTINCT FROM n.subject_uri
                 AND (n.subject_uri IS NOT NULL OR coalesce(e.duration_in_hours, 0) <= 0))
         ORDER BY n.id",
    )
    .fetch_all(conn)
    .await
}

/// The words of a shown note: an unverified one leads with [`UNVERIFIED`].
pub fn note_text(n: &Note) -> String {
    let text = match n.cause.as_str() {
        "prism_abandoned" => NoteCause::PrismAbandoned.text(),
        _ => NoteCause::PrismNotReindexed.text(),
    };
    if n.verified {
        text
    } else {
        format!("{UNVERIFIED}; {text}")
    }
}

/// The subjects whose prism restore keeps failing on prism's side: an open
/// check with `restoring` / `failed` for [`FAILING_FOR`], as
/// `(did, uri)`.
///
/// # Errors
///
/// A database error.
pub async fn failing_restores(
    conn: &mut PgConnection,
) -> Result<Vec<(String, Option<String>)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT subject_did, subject_uri FROM prism_reindex_check
         WHERE ended_at IS NULL AND prism_state = 'restoring' AND prism_last_answer = 'failed'
           AND prism_failing_since <= clock_timestamp() - $1
         ORDER BY id",
    )
    .bind(FAILING_FOR)
    .fetch_all(conn)
    .await
}

/// What a manual resolve did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resolve {
    /// Resolved now.
    Resolved,
    /// No such note.
    NotFound,
    /// Already resolved: nothing changed.
    AlreadyResolved,
}

/// Resolve note `id` by hand: `by` is the moderator's DID (the
/// subject or Outbox screen's "Resolve", moderator+) or `operator` (`cairn
/// admin reindex-note resolve`), with `reason`. Logs
/// `reindex_note_resolved`; not part of the audit chain.
///
/// # Errors
///
/// A database error.
pub async fn resolve_note(
    pool: &PgPool,
    id: i64,
    by: &str,
    reason: &str,
) -> Result<Resolve, sqlx::Error> {
    let done = sqlx::query(
        "UPDATE prism_reindex_note
         SET resolved_by = $2, resolved_at = clock_timestamp(), resolved_reason = $3
         WHERE id = $1 AND resolved_by IS NULL",
    )
    .bind(id)
    .bind(by)
    .bind(reason)
    .execute(pool)
    .await?
    .rows_affected();
    if done == 1 {
        tracing::info!(event = "reindex_note_resolved", id, resolved_by = by);
        return Ok(Resolve::Resolved);
    }
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM prism_reindex_note WHERE id = $1)")
            .bind(id)
            .fetch_one(pool)
            .await?;
    Ok(if exists {
        Resolve::AlreadyResolved
    } else {
        Resolve::NotFound
    })
}

/// The takedown panel's advisory warning before a timed suspension of an
/// account prism may still be restoring.
pub const SUSPENSION_WARNING: &str = "prism may still be restoring this account (or these \
     posts); a timed suspension now can leave it missing at prism after the suspension ends; \
     take it down without a duration instead, and reverse it by hand at the intended end";

/// The margin below prism's deadline: one hour for margin above
/// prism's wait, one for prism's hourly retry and the timed-reverser tick.
pub const SUSPENSION_MARGIN: TimeDelta = TimeDelta::hours(2);

/// Whether a timed suspension of `did` for `duration_hours`, submitted now,
/// warns (; advisory: nothing is written, and the event
/// transaction does not evaluate it again). It holds when the takedown
/// would write an account row at a matching target
/// (`account_row_at_target`, any mode, L67) and the DID, or one of its
/// records, has an open check (a released `!takedown` negation; a pending
/// negation has no row) whose negation was written less than
/// `restore_grace` ago, whatever prism last answered, and the suspension's
/// end (now + its duration) is later than that negation's time plus
/// `restore_grace` less [`SUSPENSION_MARGIN`]. Stored rows only: no E5 or
/// prism call. Callable with no request ( workspace warning).
///
/// # Errors
///
/// A database error.
pub async fn suspension_warns(
    conn: &mut PgConnection,
    did: &str,
    duration_hours: i64,
    account_row_at_target: bool,
    restore_grace: TimeDelta,
) -> Result<bool, sqlx::Error> {
    if !account_row_at_target || duration_hours <= 0 {
        return Ok(false);
    }
    sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM prism_reindex_check
             WHERE subject_did = $1 AND ended_at IS NULL
               AND negated_at + $2 > clock_timestamp()
               AND clock_timestamp() + $3 > negated_at + $2 - $4)",
    )
    .bind(did)
    .bind(restore_grace)
    .bind(TimeDelta::hours(duration_hours))
    .bind(SUSPENSION_MARGIN)
    .fetch_one(conn)
    .await
}
