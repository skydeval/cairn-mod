//! Takedown re-reads: the flag, its failing mark, and the panel notes
//! (`subject_record_state.takedown_reread_*`).
//!
//! - **The flag** ([`flag`]): set by every takedown that writes outbox rows
//!   and every takedown whose capture failed ([`should_flag`]), whatever the
//!   takedown's own read returned: `takedown_reread_next_at` 1 minute out,
//!   then (booked by the worker, [`crate::workers::takedown_reread`]) 5, 15,
//!   60 and 240 minutes after the takedown, then daily. `-infinity` is "not
//!   flagged". The reversal clears it ([`clear`], [`clear_account`]); the
//!   worker also ends it once nothing governs it any more ([`continues`]).
//! - **The failing mark.** While the URI is flagged,
//!   `takedown_reread_failing` is set to the time of the first read that ends
//!   with neither a version answer nor a relay capture or deletion (the
//!   takedown's own read included), and cleared by the next one that brings
//!   either, on any path: every read applied through
//!   [`super::chain::apply_read`] ([`note_read`]), and every relay copy
//!   written ([`relay_seen`]). A relay row clears it only when it is relay
//!   evidence and passes the flag's floor. A version answer also turns a
//!   `failed` capture into `captured_late`.
//! - **Relay evidence** ([`RelayRow::evidence`]): a `verified` row with
//!   `signed_state = newer` (a create or update with `content_held` is a
//!   relay capture, without it no capture; a delete is a relay deletion), or
//!   a stored-unverified row (`identity_unavailable`, `no_key`,
//!   `unsupported_key`, `not_checked`, or a row with no class yet), whose
//!   create or update is a capture when its block is stored. Pending,
//!   refused and older-state rows count for nothing, nor as the latest relay
//!   op.
//! - **Notes** ([`note`], [`Note::text`]): deleted per the author's PDS; the
//!   relay log reports a delete not confirmed by the PDS; could not be
//!   re-read since a time, with the "may never succeed" sentence when no
//!   source cairn can read serves the post while the takedown stands; last
//!   seen via the relay log, when the mark was last cleared by a relay row
//!   alone (the relay-clear marker, `takedown_reread_relay_cleared`, set by
//!   [`relay_seen`] and cleared by [`note_read`], [`flag`] and the flag's
//!   clearing).
//!
//! Every time written or compared here is the database clock, except a
//! verified row's signed rev time, which is the author's clock and is compared
//! only against the flag's time less [`FUTURE_SLACK`].

use chrono::{DateTime, SecondsFormat, TimeDelta, Utc};
use sqlx::PgConnection;

use super::chain::appview_serves;
use crate::config::PublicSource;
use crate::outbox::own_takedown::OwnTakedownRule;
use crate::relay::chain::{FUTURE_SLACK, tid_time};

/// The first re-read: this long after the takedown.
pub const FIRST_AFTER: TimeDelta = TimeDelta::minutes(1);
/// [`FIRST_AFTER`] in seconds, for SQL.
const FIRST_AFTER_SECS: i32 = 60;
/// The minutes from one scheduled re-read to the next after the first four
/// (1→5, 5→15, 15→60, 60→240 minutes after the takedown).
const STEP_MINUTES: [i64; 4] = [4, 10, 45, 180];
/// After the 240-minute re-read: once a day.
const DAILY: TimeDelta = TimeDelta::days(1);

/// Whether a takedown sets up re-reads: it wrote outbox rows (a
/// matching target, in any mode), or its capture failed.
pub fn should_flag(wrote_outbox_rows: bool, capture_failed: bool) -> bool {
    wrote_outbox_rows || capture_failed
}

/// The wait from re-read number `attempts` (1-based, the one just made) to
/// the next, so the reads fall at 1, 5, 15, 60 and 240 minutes after the
/// takedown and then daily.
pub fn step_after(attempts: i32) -> TimeDelta {
    usize::try_from(attempts - 1)
        .ok()
        .and_then(|i| STEP_MINUTES.get(i).copied())
        .map_or(DAILY, TimeDelta::minutes)
}

async fn ensure_row(conn: &mut PgConnection, uri: &str, did: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO subject_record_state (uri, did) VALUES ($1, $2) ON CONFLICT (uri) DO NOTHING",
    )
    .bind(uri)
    .bind(did)
    .execute(conn)
    .await?;
    Ok(())
}

/// Flag `uri` for takedown re-reads, in the takedown's transaction under the
/// URI's lock. `version_answer` is whether the takedown's own read (its
/// capture) ended with a version answer: when it did not, the failing mark
/// is set (kept when already set). A URI already flagged keeps its schedule
/// (a second takedown over it does not restart the re-reads); a version
/// answer clears its failing mark, as on any path. The takedown's own read
/// clears the relay-clear marker. An Umbrae post is never flagged: no source
/// a takedown re-read may use holds one.
///
/// # Errors
///
/// A database error.
pub async fn flag(
    conn: &mut PgConnection,
    uri: &str,
    did: &str,
    version_answer: bool,
) -> Result<(), sqlx::Error> {
    if crate::model::subject::read_tier(uri) == crate::model::subject::ReadTier::Hidden {
        return Ok(());
    }
    ensure_row(conn, uri, did).await?;
    sqlx::query(
        "UPDATE subject_record_state SET
             takedown_reread_attempts = CASE WHEN takedown_reread_next_at = '-infinity' THEN 0
                                             ELSE takedown_reread_attempts END,
             takedown_reread_next_at = CASE
                 WHEN takedown_reread_next_at = '-infinity'
                     THEN clock_timestamp() + $3 * interval '1 second'
                 ELSE takedown_reread_next_at END,
             takedown_reread_failing = CASE WHEN $2 THEN NULL
                                            ELSE coalesce(takedown_reread_failing, clock_timestamp())
                                       END,
             takedown_reread_relay_cleared = NULL
         WHERE uri = $1",
    )
    .bind(uri)
    .bind(version_answer)
    .bind(FIRST_AFTER_SECS)
    .execute(conn)
    .await?;
    Ok(())
}

/// Clear `uri`'s flag (and with it the failing mark): the record takedown
/// was reversed. Returns whether it was flagged.
///
/// # Errors
///
/// A database error.
pub async fn clear(conn: &mut PgConnection, uri: &str) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query(
        "UPDATE subject_record_state
         SET takedown_reread_next_at = '-infinity', takedown_reread_attempts = 0,
             takedown_reread_failing = NULL, takedown_reread_relay_cleared = NULL
         WHERE uri = $1 AND takedown_reread_next_at <> '-infinity'",
    )
    .bind(uri)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

/// Clear the flags an account takedown of `did` set: the account takedown
/// was reversed. A URI whose own record takedown still stands
/// (`moderation_subject_status.takendown` on its record path) keeps its
/// flag, so the caller runs this after its event's status fold. Returns the
/// URIs cleared.
///
/// # Errors
///
/// A database error.
pub async fn clear_account(conn: &mut PgConnection, did: &str) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query(
        "UPDATE subject_record_state s
         SET takedown_reread_next_at = '-infinity', takedown_reread_attempts = 0,
             takedown_reread_failing = NULL, takedown_reread_relay_cleared = NULL
         WHERE s.did = $1 AND s.takedown_reread_next_at <> '-infinity'
           AND NOT EXISTS (
               SELECT 1 FROM moderation_subject_status m
               WHERE m.did = s.did AND m.takendown AND m.record_path <> '' AND m.convo_id = ''
                 AND 'at://' || m.did || '/' || m.record_path = s.uri)",
    )
    .bind(did)
    .execute(conn)
    .await?
    .rows_affected())
}

/// Whether takedown re-reads of `uri` (by `did`) still run: governed by the
/// row when one was written, else by the label, in any mode. They run while a
/// record row of the URI is applied, or an account row of the DID is applied,
/// or, where no record row was written, cairn's `!takedown` on the URI is
/// active, or, where no account row was written, cairn's `!takedown` on the
/// DID is active.
///
/// # Errors
///
/// A database error.
pub async fn continues(
    conn: &mut PgConnection,
    own: &OwnTakedownRule,
    uri: &str,
    did: &str,
) -> Result<bool, sqlx::Error> {
    let key = crate::outbox::record_sql("", uri);
    let (record_rows, record_applied, account_rows, account_applied): (bool, bool, bool, bool) =
        key.bind(
            sqlx::query_as(&format!(
                "SELECT coalesce(bool_or(kind = 'record'), false),
                        coalesce(bool_or(kind = 'record' AND applied), false),
                        coalesce(bool_or(kind = 'account'), false),
                        coalesce(bool_or(kind = 'account' AND applied), false)
                 FROM enforcement_outbox
                 WHERE (({}) OR (kind = 'account' AND did = $1)) AND target_kind = 'pds'",
                key.render(2)
            ))
            .bind(did),
        )
        .fetch_one(&mut *conn)
        .await?;
    if record_applied || account_applied {
        return Ok(true);
    }
    let (on_uri, on_did) = own.takedown_labels_active(conn, uri, did).await?;
    Ok((!record_rows && on_uri) || (!account_rows && on_did))
}

/// A read of `uri` was applied (in the caller's transaction, under the
/// URI's lock): while the URI is flagged, a read that ended with a version
/// answer clears the failing mark (and turns a `failed` capture into
/// `captured_late`), and one that did not sets it unless already set.
/// Either way the last clear is no longer the relay log's alone, so the
/// relay-clear marker is cleared.
///
/// # Errors
///
/// A database error.
pub async fn note_read(
    conn: &mut PgConnection,
    uri: &str,
    version_answer: bool,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE subject_record_state SET
             takedown_reread_failing = CASE WHEN $2 THEN NULL
                                            ELSE coalesce(takedown_reread_failing, clock_timestamp())
                                       END,
             takedown_capture_at = CASE WHEN $2 AND takedown_capture = 'failed'
                                        THEN clock_timestamp() ELSE takedown_capture_at END,
             takedown_capture = CASE WHEN $2 AND takedown_capture = 'failed'
                                     THEN 'captured_late' ELSE takedown_capture END,
             takedown_reread_relay_cleared = NULL
         WHERE uri = $1 AND takedown_reread_next_at <> '-infinity'",
    )
    .bind(uri)
    .bind(version_answer)
    .execute(conn)
    .await?;
    Ok(())
}

/// What a relay row is for these rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Evidence {
    /// A create or update whose content is held.
    Capture,
    /// A delete.
    Deletion,
    /// Relay evidence that is neither (a verified create or update whose
    /// content is not held, a stored-unverified one with no block stored):
    /// shown, and it can be the latest relay op, but it clears nothing.
    Other,
}

/// One `hosting_event` record row of a URI, as these rules read it.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct RelayRow {
    /// `create`, `update` or `delete`.
    pub op: String,
    /// The frame's rev (unsigned unless verified).
    pub rev: String,
    /// The row's class (`None`: none yet, an older row).
    pub verification: Option<String>,
    /// For a verified create or update: its content is held.
    pub content_held: Option<bool>,
    /// For a verified row: its signed rev.
    pub signed_rev: Option<String>,
    /// For a verified row: `newer` or `older`.
    pub signed_state: Option<String>,
    /// The arrival of the copy whose outcome set the class (else its
    /// receipt).
    pub evidence_at: DateTime<Utc>,
    /// The `(uri, cid)` is stored.
    pub block_stored: bool,
}

impl RelayRow {
    /// Whether the row is verified (else stored-unverified, when evidence).
    pub fn verified(&self) -> bool {
        self.verification.as_deref() == Some("verified")
    }

    /// What the row is as relay evidence; `None` when it is not relay
    /// evidence (pending, refused, older state).
    pub fn evidence(&self) -> Option<Evidence> {
        let held = match self.verification.as_deref() {
            None | Some("identity_unavailable" | "no_key" | "unsupported_key" | "not_checked") => {
                self.block_stored
            }
            Some("verified") if self.signed_state.as_deref() == Some("newer") => {
                self.content_held == Some(true)
            }
            _ => return None,
        };
        Some(match self.op.as_str() {
            "delete" => Evidence::Deletion,
            _ if held => Evidence::Capture,
            _ => Evidence::Other,
        })
    }

    /// Whether the row is dated after a failing mark set at `flag`: its
    /// `evidence_at` at or after the flag, and, for a verified row, its signed
    /// rev's time at or after the flag less [`FUTURE_SLACK`].
    pub fn passes_floor(&self, flag: DateTime<Utc>) -> bool {
        if self.evidence_at < flag {
            return false;
        }
        if self.verified() {
            return self
                .signed_rev
                .as_deref()
                .and_then(tid_time)
                .is_some_and(|t| t >= flag - FUTURE_SLACK);
        }
        true
    }
}

/// The select list of a [`RelayRow`] over `hosting_event h`, for every
/// reader of the relay-evidence predicate (a reader that needs more columns
/// adds them and flattens the row).
pub const RELAY_ROW_COLUMNS: &str =
    "h.op, h.rev, h.verification, h.content_held, h.signed_rev, h.signed_state,
     coalesce(h.evidence_at, h.received_at) AS evidence_at,
     EXISTS (SELECT 1 FROM subject_snapshot s WHERE s.uri = h.uri AND s.cid = h.cid)
         AS block_stored";

/// A [`RelayRow`] with its `hosting_event` id.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
struct IdRow {
    id: i64,
    #[sqlx(flatten)]
    row: RelayRow,
}

async fn relay_rows(conn: &mut PgConnection, uri: &str) -> Result<Vec<IdRow>, sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT h.id, {RELAY_ROW_COLUMNS} FROM hosting_event h
         WHERE h.kind = 'record' AND h.uri = $1"
    ))
    .bind(uri)
    .fetch_all(conn)
    .await
}

/// One relay update or delete of a URI that is relay evidence, as the
/// `not_found` status lists it.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct ListedRelayOp {
    /// The row, as the predicate reads it.
    #[sqlx(flatten)]
    pub row: RelayRow,
    /// The op's CID.
    pub cid: String,
    /// The frame's own time, when it carries one.
    pub event_time: Option<DateTime<Utc>>,
    /// When cairn received the row.
    pub received_at: DateTime<Utc>,
}

/// The relay log's updates and deletes of `uri` received after `after` that
/// are relay evidence ([`RelayRow::evidence`]; pending, refused and
/// older-state rows are left out), newest first: what the `not_found`
/// status lists beside the report.
///
/// # Errors
///
/// A database error.
pub async fn relay_ops_after(
    conn: &mut PgConnection,
    uri: &str,
    after: DateTime<Utc>,
) -> Result<Vec<ListedRelayOp>, sqlx::Error> {
    let rows: Vec<ListedRelayOp> = sqlx::query_as(&format!(
        "SELECT {RELAY_ROW_COLUMNS}, h.cid, h.event_time, h.received_at
         FROM hosting_event h
         WHERE h.kind = 'record' AND h.uri = $1 AND h.op IN ('update', 'delete')
           AND h.received_at > $2
         ORDER BY h.received_at DESC, h.id DESC"
    ))
    .bind(uri)
    .bind(after)
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .filter(|r| r.row.evidence().is_some())
        .collect())
}

/// The URI's latest relay op: the relay-evidence row with the greatest
/// `evidence_at`, ties broken by rev.
pub fn latest_relay_op(rows: &[RelayRow]) -> Option<&RelayRow> {
    rows.iter()
        .filter(|r| r.evidence().is_some())
        .max_by(|a, b| (a.evidence_at, &a.rev).cmp(&(b.evidence_at, &b.rev)))
}

/// A relay copy of an op on `uri` was written (in the caller's
/// transaction, under the URI's lock): while the URI is flagged with its
/// failing mark set, a relay capture or relay deletion past the flag's
/// floor clears it, and the clearing row (the latest such row, as
/// [`latest_relay_op`] orders them) is stored as the relay-clear marker for
/// the "last seen via the relay log" note; a relay capture also turns a
/// `failed` capture into `captured_late`.
///
/// # Errors
///
/// A database error.
pub async fn relay_seen(conn: &mut PgConnection, uri: &str) -> Result<(), sqlx::Error> {
    let state: Option<(Option<DateTime<Utc>>, Option<String>)> = sqlx::query_as(
        "SELECT takedown_reread_failing, takedown_capture FROM subject_record_state
         WHERE uri = $1 AND takedown_reread_next_at <> '-infinity'",
    )
    .bind(uri)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((failing, capture)) = state else {
        return Ok(());
    };
    if failing.is_none() && capture.as_deref() != Some("failed") {
        return Ok(());
    }
    let rows = relay_rows(conn, uri).await?;
    let cleared_by = failing.and_then(|f| {
        rows.iter()
            .filter(|r| {
                matches!(
                    r.row.evidence(),
                    Some(Evidence::Capture | Evidence::Deletion)
                ) && r.row.passes_floor(f)
            })
            .max_by(|a, b| (a.row.evidence_at, &a.row.rev).cmp(&(b.row.evidence_at, &b.row.rev)))
            .map(|r| r.id)
    });
    let captured = rows
        .iter()
        .any(|r| r.row.evidence() == Some(Evidence::Capture));
    sqlx::query(
        "UPDATE subject_record_state SET
             takedown_reread_failing = CASE WHEN $2::bigint IS NOT NULL THEN NULL
                                            ELSE takedown_reread_failing END,
             takedown_reread_relay_cleared = coalesce($2, takedown_reread_relay_cleared),
             takedown_capture_at = CASE WHEN $3 AND takedown_capture = 'failed'
                                        THEN clock_timestamp() ELSE takedown_capture_at END,
             takedown_capture = CASE WHEN $3 AND takedown_capture = 'failed'
                                     THEN 'captured_late' ELSE takedown_capture END
         WHERE uri = $1",
    )
    .bind(uri)
    .bind(cleared_by)
    .bind(captured)
    .execute(conn)
    .await?;
    Ok(())
}

/// A URI's flag, as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlagState {
    /// The next re-read.
    pub next_at: DateTime<Utc>,
    /// Re-reads made.
    pub attempts: i32,
    /// The failing mark.
    pub failing: Option<DateTime<Utc>>,
}

/// `uri`'s flag; `None` when not flagged.
///
/// # Errors
///
/// A database error.
pub async fn flag_state(
    conn: &mut PgConnection,
    uri: &str,
) -> Result<Option<FlagState>, sqlx::Error> {
    let row: Option<(DateTime<Utc>, i32, Option<DateTime<Utc>>)> = sqlx::query_as(
        "SELECT takedown_reread_next_at, takedown_reread_attempts, takedown_reread_failing
         FROM subject_record_state WHERE uri = $1 AND takedown_reread_next_at <> '-infinity'",
    )
    .bind(uri)
    .fetch_optional(conn)
    .await?;
    Ok(row.map(|(next_at, attempts, failing)| FlagState {
        next_at,
        attempts,
        failing,
    }))
}

/// The takedown panel's and subject screen's note for a flagged URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Note {
    /// The failing mark is set.
    CouldNotReread {
        /// The mark's time.
        since: DateTime<Utc>,
        /// No source cairn can read serves the post while the takedown
        /// stands (and no relay is reachable).
        may_never_succeed: bool,
    },
    /// The stored live state is a deletion (only the author's PDS sets it).
    DeletedPerPds {
        /// `deleted_at`.
        at: DateTime<Utc>,
    },
    /// The latest relay op is a delete no PDS read has confirmed.
    RelayDeleteUnconfirmed {
        /// A stored-unverified row's arrival, or a verified row's signed
        /// rev time (the author's clock).
        at: DateTime<Utc>,
        /// The row is verified.
        verified: bool,
    },
    /// The failing mark was last cleared by a relay capture or relay
    /// deletion alone, not a version answer.
    LastSeenViaRelay {
        /// A stored-unverified row's arrival, or a verified row's signed
        /// rev time (the author's clock).
        at: DateTime<Utc>,
        /// The row is verified.
        verified: bool,
    },
}

fn at(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, true)
}

impl Note {
    /// The note's words.
    pub fn text(&self) -> String {
        match self {
            Self::CouldNotReread {
                since,
                may_never_succeed,
            } => {
                let mut s = format!(
                    "This post could not be re-read since {}; media the author added since \
                     cairn's last read may not be covered yet.",
                    at(*since)
                );
                if *may_never_succeed {
                    s.push_str(
                        " No source cairn can read serves this post while the takedown stands, \
                         so the re-reads may never succeed; an edit made under the takedown may \
                         be seen only after the reversal.",
                    );
                }
                s
            }
            Self::DeletedPerPds { at: t } => format!(
                "The author deleted this post at {} (per the author's PDS); cairn keeps the \
                 versions it captured, and the takedown still covers their media.",
                at(*t)
            ),
            Self::RelayDeleteUnconfirmed {
                at: t,
                verified: false,
            } => format!(
                "The relay log reports a delete at {} (unverified), not confirmed by the \
                 author's PDS; cairn keeps the versions it captured, and the takedown still \
                 covers their media.",
                at(*t)
            ),
            Self::RelayDeleteUnconfirmed {
                at: t,
                verified: true,
            } => format!(
                "The relay log shows no record at this path in the author's signed repo as of \
                 {}, not confirmed by the author's PDS; cairn keeps the versions it captured, \
                 and the takedown still covers their media.",
                at(*t)
            ),
            Self::LastSeenViaRelay {
                at: t,
                verified: false,
            } => format!(
                "Last seen via the relay log (unverified) at {}; the author's PDS and prism \
                 could not be read.",
                at(*t)
            ),
            Self::LastSeenViaRelay {
                at: t,
                verified: true,
            } => format!(
                "Last seen via the relay log at {} (in the author's signed repo; author's \
                 clock); the author's PDS and prism could not be read.",
                at(*t)
            ),
        }
    }
}

/// When a relay row happened, as the notes say it: a verified row's signed
/// rev time (the author's clock), else its arrival.
fn relay_time(row: &RelayRow) -> DateTime<Utc> {
    if row.verified() {
        row.signed_rev
            .as_deref()
            .and_then(tid_time)
            .unwrap_or(row.evidence_at)
    } else {
        row.evidence_at
    }
}

/// Whether a takedown of `uri` (by `did`) may be held at a PDS: a record
/// row of the URI or an account row of the DID that may still be applied,
/// at any target.
async fn pushed(conn: &mut PgConnection, uri: &str, did: &str) -> Result<bool, sqlx::Error> {
    let key = crate::outbox::record_sql("", uri);
    key.bind(
        sqlx::query_scalar(&format!(
            "SELECT EXISTS (
                 SELECT 1 FROM enforcement_outbox
                 WHERE (({}) OR (kind = 'account' AND did = $1)) AND target_kind = 'pds'
                   AND {})",
            key.render(2),
            crate::outbox::may_be_applied("")
        ))
        .bind(did),
    )
    .fetch_one(conn)
    .await
}

/// The note for `uri` (by `did`, in `collection`) while it is flagged
/// (`None` otherwise, or when no note applies): deleted per the PDS, else
/// the relay's unconfirmed delete, else could not be re-read, else last seen
/// via the relay log (the mark last cleared by a relay row alone). The "may never
/// succeed" sentence is added when `relay_reachable` is false and no source
/// cairn reads under a takedown can serve the post: prism never can; the
/// author's PDS only while no row may hold the takedown there; a record
/// cache always can; an appview only for the collections it serves. A
/// `postPrivate` is read only from the author's PDS.
///
/// # Errors
///
/// A database error.
pub async fn note(
    conn: &mut PgConnection,
    uri: &str,
    did: &str,
    collection: &str,
    public_sources: &[PublicSource],
    relay_reachable: bool,
) -> Result<Option<Note>, sqlx::Error> {
    type State = (Option<DateTime<Utc>>, Option<DateTime<Utc>>, Option<i64>);
    let row: Option<State> = sqlx::query_as(
        "SELECT takedown_reread_failing, deleted_at, takedown_reread_relay_cleared
         FROM subject_record_state
         WHERE uri = $1 AND takedown_reread_next_at <> '-infinity'",
    )
    .bind(uri)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((failing, deleted_at, relay_cleared)) = row else {
        return Ok(None);
    };
    if let Some(at) = deleted_at {
        return Ok(Some(Note::DeletedPerPds { at }));
    }
    let rows: Vec<IdRow> = relay_rows(conn, uri).await?;
    let plain: Vec<RelayRow> = rows.iter().map(|r| r.row.clone()).collect();
    if let Some(latest) = latest_relay_op(&plain)
        && latest.evidence() == Some(Evidence::Deletion)
    {
        return Ok(Some(Note::RelayDeleteUnconfirmed {
            at: relay_time(latest),
            verified: latest.verified(),
        }));
    }
    let Some(since) = failing else {
        // The last clear came from the relay log alone: the clearing row,
        // read as it is now (a row no longer a capture or deletion, or gone,
        // gives no note).
        return Ok(relay_cleared
            .and_then(|id| rows.iter().find(|r| r.id == id))
            .filter(|r| {
                matches!(
                    r.row.evidence(),
                    Some(Evidence::Capture | Evidence::Deletion)
                )
            })
            .map(|r| Note::LastSeenViaRelay {
                at: relay_time(&r.row),
                verified: r.row.verified(),
            }));
    };
    let may_never_succeed = !relay_reachable && {
        let pds_can = !pushed(conn, uri, did).await?;
        // A takedown re-read reads no E5; an Umbrae post has no other source.
        let any = match crate::model::subject::read_tier(uri) {
            crate::model::subject::ReadTier::Hidden => false,
            crate::model::subject::ReadTier::Private => pds_can,
            crate::model::subject::ReadTier::Public => public_sources.iter().any(|s| match s {
                PublicSource::Prism => false,
                PublicSource::Pds => pds_can,
                PublicSource::RecordCache(_) => true,
                PublicSource::Appview(_) => appview_serves(collection),
            }),
        };
        !any
    };
    Ok(Some(Note::CouldNotReread {
        since,
        may_never_succeed,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(op: &str, verification: Option<&str>) -> RelayRow {
        RelayRow {
            op: op.to_owned(),
            rev: "3kaaaaaaaaa22".to_owned(),
            verification: verification.map(str::to_owned),
            content_held: None,
            signed_rev: None,
            signed_state: None,
            evidence_at: Utc::now(),
            block_stored: false,
        }
    }

    fn verified(op: &str, state: &str, held: Option<bool>, signed: DateTime<Utc>) -> RelayRow {
        RelayRow {
            content_held: held,
            signed_rev: Some(crate::relay::chain::tid_at(signed)),
            signed_state: Some(state.to_owned()),
            ..row(op, Some("verified"))
        }
    }

    #[test]
    fn the_reads_fall_at_1_5_15_60_240_minutes_then_daily() {
        let m = TimeDelta::minutes;
        let mut t = FIRST_AFTER;
        let mut at = vec![t];
        for n in 1..=6 {
            t += step_after(n);
            at.push(t);
        }
        assert_eq!(
            at,
            [
                m(1),
                m(5),
                m(15),
                m(60),
                m(240),
                m(240) + DAILY,
                m(240) + DAILY * 2
            ]
        );
        assert_eq!(FIRST_AFTER.num_seconds(), i64::from(FIRST_AFTER_SECS));
        assert!(should_flag(true, false) && should_flag(false, true));
        assert!(!should_flag(false, false));
    }

    #[test]
    fn which_relay_rows_are_evidence() {
        let now = Utc::now();
        // Stored-unverified rows: a capture only with the block stored.
        for class in [
            None,
            Some("not_checked"),
            Some("identity_unavailable"),
            Some("no_key"),
            Some("unsupported_key"),
        ] {
            let mut r = row("update", class);
            assert_eq!(r.evidence(), Some(Evidence::Other), "{class:?}");
            r.block_stored = true;
            assert_eq!(r.evidence(), Some(Evidence::Capture), "{class:?}");
            assert_eq!(row("delete", class).evidence(), Some(Evidence::Deletion));
        }
        // Verified newer state: content held decides; a stored block from
        // another path does not make a capture.
        let mut v = verified("create", "newer", Some(false), now);
        v.block_stored = true;
        assert_eq!(v.evidence(), Some(Evidence::Other));
        assert_eq!(
            verified("create", "newer", Some(true), now).evidence(),
            Some(Evidence::Capture)
        );
        assert_eq!(
            verified("delete", "newer", None, now).evidence(),
            Some(Evidence::Deletion)
        );
        // Older state, pending and refused rows count for nothing.
        assert_eq!(verified("delete", "older", None, now).evidence(), None);
        assert_eq!(
            verified("update", "older", Some(true), now).evidence(),
            None
        );
        for class in ["pending", "bad_signature", "mst_mismatch", "deferred_cap"] {
            let mut r = row("delete", Some(class));
            r.block_stored = true;
            assert_eq!(r.evidence(), None, "{class}");
        }
    }

    #[test]
    fn the_flags_floor() {
        let flag = Utc::now();
        let s = TimeDelta::seconds;
        // Stored-unverified: by arrival alone.
        let mut r = row("delete", Some("not_checked"));
        r.evidence_at = flag;
        assert!(r.passes_floor(flag));
        r.evidence_at = flag - s(1);
        assert!(!r.passes_floor(flag), "arrived before the flag");
        // Verified: arrival and the signed rev, with the 5-minute slack.
        let mut v = verified("delete", "newer", None, flag - s(299));
        v.evidence_at = flag + s(1);
        assert!(v.passes_floor(flag));
        let mut old = verified("delete", "newer", None, flag - s(301));
        old.evidence_at = flag + s(1);
        assert!(
            !old.passes_floor(flag),
            "signed before cairn started failing"
        );
        v.evidence_at = flag - s(1);
        assert!(!v.passes_floor(flag), "arrived before the flag");
    }

    #[test]
    fn the_latest_relay_op_is_by_arrival_then_rev() {
        let t = Utc::now();
        let mut a = row("delete", Some("not_checked"));
        a.evidence_at = t;
        a.rev = "3zzzzzzzzzz22".into();
        let mut b = row("update", Some("not_checked"));
        b.evidence_at = t + TimeDelta::seconds(1);
        b.rev = "3aaaaaaaaaa22".into();
        // A refused row arriving last is not the latest op.
        let mut refused = row("delete", Some("bad_signature"));
        refused.evidence_at = t + TimeDelta::seconds(9);
        let rows = vec![a.clone(), b.clone(), refused];
        assert_eq!(latest_relay_op(&rows), Some(&b), "arrival, not rev");
        let mut tie = a.clone();
        tie.evidence_at = b.evidence_at;
        let rows = vec![tie.clone(), b];
        assert_eq!(latest_relay_op(&rows), Some(&tie), "a tie goes to the rev");
    }

    #[test]
    fn each_note_has_its_words() {
        let t = DateTime::parse_from_rfc3339("2026-01-02T03:04:05Z")
            .unwrap()
            .with_timezone(&Utc);
        let n = Note::CouldNotReread {
            since: t,
            may_never_succeed: false,
        }
        .text();
        assert!(
            n.starts_with("This post could not be re-read since 2026-01-02T03:04:05Z;"),
            "{n}"
        );
        assert!(!n.contains("may never succeed"));
        let n = Note::CouldNotReread {
            since: t,
            may_never_succeed: true,
        }
        .text();
        assert!(n.contains("may never succeed"), "{n}");
        let n = Note::DeletedPerPds { at: t }.text();
        assert!(n.contains("deleted this post at 2026-01-02T03:04:05Z (per the author's PDS)"));
        assert!(n.contains("the takedown still covers their media"));
        let n = Note::RelayDeleteUnconfirmed {
            at: t,
            verified: false,
        }
        .text();
        assert!(n.contains("reports a delete at 2026-01-02T03:04:05Z (unverified)"));
        assert!(n.contains("not confirmed by the author's PDS"));
        let n = Note::RelayDeleteUnconfirmed {
            at: t,
            verified: true,
        }
        .text();
        assert!(n.contains("in the author's signed repo as of 2026-01-02T03:04:05Z"));
        assert!(!n.contains("unverified"));
        let n = Note::LastSeenViaRelay {
            at: t,
            verified: false,
        }
        .text();
        assert_eq!(
            n,
            "Last seen via the relay log (unverified) at 2026-01-02T03:04:05Z; the author's \
             PDS and prism could not be read."
        );
        let n = Note::LastSeenViaRelay {
            at: t,
            verified: true,
        }
        .text();
        assert_eq!(
            n,
            "Last seen via the relay log at 2026-01-02T03:04:05Z (in the author's signed \
             repo; author's clock); the author's PDS and prism could not be read."
        );
    }

    /// Status: the
    /// `not_found` list holds only relay-evidence updates and deletes after
    /// the report, through the one predicate.
    #[crate::testing::cairn_test]
    async fn the_not_found_list_holds_relay_evidence_only(pool: sqlx::PgPool) {
        let uri = "at://did:plc:evidencezaaaaaaaaaaaaaaa/app.bsky.feed.post/3kevidence";
        let report = Utc::now();
        // (op, rev, class, signed_state, after the report)
        type Seed<'a> = (&'a str, &'a str, Option<&'a str>, Option<&'a str>, bool);
        let rows: [Seed<'_>; 9] = [
            ("update", "r01", None, None, true),
            ("update", "r02", Some("not_checked"), None, true),
            ("delete", "r03", Some("identity_unavailable"), None, true),
            ("update", "r04", Some("verified"), Some("newer"), true),
            ("update", "r05", Some("verified"), Some("older"), true),
            ("update", "r06", Some("pending"), None, true),
            ("update", "r07", Some("bad_signature"), None, true),
            ("update", "r08", Some("mst_invalid"), None, true),
            ("update", "r09", None, None, false),
        ];
        for (i, (op, rev, class, state, after)) in rows.iter().enumerate() {
            sqlx::query(
                "INSERT INTO hosting_event (did, uri, kind, op, cid, rev, relay, seq, received_at,
                     verification, signed_state, signed_rev)
                 VALUES ('did:plc:evidencezaaaaaaaaaaaaaaa', $1, 'record', $2, 'bafyop' || $3, $3, 'wss://r.example',
                         $4, $5, $6, $7, CASE WHEN $6 = 'verified' THEN $3 END)",
            )
            .bind(uri)
            .bind(op)
            .bind(rev)
            .bind(i as i64)
            .bind(if *after {
                report + TimeDelta::seconds(1 + i as i64)
            } else {
                report - TimeDelta::seconds(10)
            })
            .bind(class)
            .bind(state)
            .execute(&pool)
            .await
            .unwrap();
        }
        let mut conn = pool.acquire().await.unwrap();
        let listed: Vec<String> = relay_ops_after(&mut conn, uri, report)
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.row.rev)
            .collect();
        assert_eq!(listed, ["r04", "r03", "r02", "r01"], "newest first");
    }
}
