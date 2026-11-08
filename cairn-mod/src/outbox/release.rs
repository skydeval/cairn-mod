//! The reversal order and the negation release ( "Reversal
//! order, every mode"; L54 (3), L66, L67).
//!
//! **Deferring.** When a reversal changes the desired state of its
//! subject's account or record row (that row was `applied = true`, so there
//! is a push to wait for), its `!takedown` / `!suspend` negations are not
//! written: [`defer_or_negate`] records one `label_negation_pending` entry
//! (`own`) per such row, with the generation the reversal set. A **record**
//! reversal is in addition held while an account row of its DID, at any
//! target, may still be applied and the DID carries no active `!takedown`
//! (a timed suspension: prism's re-fetch would meet cairn's own account
//! suspension at the PDS): one `author_account` entry per such account row,
//! with or without a bumped record row. A reversal with no entry negates in
//! its own transaction.
//!
//! **Releasing** ([`release_pass`], every 30 s and after each pusher pass
//! that confirmed something): a reversal's negations are written once
//! **every** one of its entries is releasable:
//!
//! - `own`: the row is confirmed at or past the recorded generation with
//!   `pushed_applied = false` and no `uncertain_until`, or it is `dead` or
//!   `reconcile_failed`, or it no longer exists;
//! - `author_account`: the account row no longer may be applied (confirmed
//!   lifted), or it is `dead` / `reconcile_failed` with desired `applied =
//!   false`, or it no longer exists, or the DID now carries an active
//!   `!takedown` (prism then refuses the URI until the DID's own negation).
//!   A `dead` / `reconcile_failed` row with desired `applied = true` keeps
//!   holding: the suspension still stands.
//!
//! Each release is one transaction: the subject's per-URI lock (a record),
//! the chain-tip lock, one database clock read ( S13: the negations'
//! `cts`), a re-check that no later takedown of the subject was written
//! (then the entries are deleted and nothing is negated), the negations of
//! every active row of the subject's labeler, and the deletion of all
//! the reversal's entries. A release whose entry was settled by `dead` or
//! `reconcile_failed` logs `negation_released_unconfirmed`. A takedown
//! deletes its subject's entries in its own event transaction
//! ([`delete_for_takedown`]). Every `!takedown` negation written here, at
//! once or by a release, opens its subject's re-index check in the same
//! transaction ([`crate::reindex::open_for_negations`]).
//!
//! Blob rows hold no negation (prism serves no blobs, L40).

use std::sync::Arc;
use std::time::Duration;

use sqlx::{PgConnection, PgPool};
use tokio::sync::Notify;

use crate::db::txn::{OrderedTx, TxError};
use crate::model::events::{Event, EventType, Written};
use crate::model::label_values::{SUSPEND, TAKEDOWN};
use crate::model::labels::{
    LabelError, Labelers, StoredLabel, emit_for_event, is_active, negate_active,
};
use crate::model::snapshot::takedown_reread;
use crate::model::subject::Subject;
use crate::outbox::rows::{self, Changed};

/// How often the release checks the pending entries.
pub const POLL: Duration = Duration::from_secs(30);

/// The panel text while a negation waits for the PDS.
pub const WAITS_FOR_PDS: &str = "reversed; label lift waits for the PDS";
/// The panel text while a record's negation waits for its author's account
/// restriction to be lifted.
pub const WAITS_FOR_ACCOUNT: &str =
    "label lift waits for the author's account restriction to be lifted at the PDS";
/// The subject screen's text after a release the PDS did not confirm.
pub const UNCONFIRMED: &str = "the PDS did not confirm the reversal; prism's re-fetch may meet \
     cairn's takedown there and give up";

/// What a reversal's labels did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reversal {
    /// The negations were written now.
    Negated(Vec<StoredLabel>),
    /// Deferred: this many pending entries.
    Deferred(usize),
}

/// The labels a reversal negates on `subject`.
fn values(subject: &Subject) -> &'static [&'static str] {
    if subject.is_record() {
        &[TAKEDOWN]
    } else {
        &[TAKEDOWN, SUSPEND]
    }
}

/// The SQL test of on an outbox row `o`.
const MAY_BE_APPLIED: &str = "(o.applied OR o.pushed_applied OR o.pushed_generation < o.generation
      OR o.uncertain_until <> '-infinity' OR o.dead OR o.reconcile_failed)";

/// Whether `did` carries an active `!takedown` on the public labeler (L66:
/// a DID's labels are the public labeler's).
async fn did_taken_down(
    conn: &mut PgConnection,
    labelers: &Labelers,
    did: &str,
) -> Result<bool, sqlx::Error> {
    is_active(conn, labelers.public.did.as_str(), did, TAKEDOWN).await
}

/// A reversal's labels, in its event transaction after its event and rows
///: defer behind the rows `changed` bumped (the account and record
/// rows among them; blob rows hold nothing) and, for a record, behind its
/// author's account rows that may still be applied while the DID carries no
/// active `!takedown`; or, with no entry, negate now.
///
/// # Errors
///
/// The chain-tip lock is not held; a signing or database error.
pub async fn defer_or_negate(
    tx: &mut OrderedTx,
    labelers: &Labelers,
    ev: &Event,
    written: &Written,
    changed: &[Changed],
) -> Result<Reversal, LabelError> {
    let subject = &ev.subject;
    let uri = subject.uri();
    let now = written.created_at;
    let mut entries = 0;
    {
        let conn = tx.after_chain_tip()?;
        for c in changed.iter().filter(|c| !c.blob) {
            sqlx::query(
                "INSERT INTO label_negation_pending
                     (kind, subject_did, subject_uri, reversal_event_id, outbox_row_id,
                      generation_at_reversal, created_at)
                 VALUES ('own', $1, $2, $3, $4, $5, $6)",
            )
            .bind(subject.did())
            .bind(&uri)
            .bind(written.event_id)
            .bind(c.id)
            .bind(c.generation)
            .bind(now)
            .execute(&mut *conn)
            .await?;
            entries += 1;
        }
        if uri.is_some() && !did_taken_down(conn, labelers, subject.did()).await? {
            let held: Vec<i64> = sqlx::query_scalar(&format!(
                "SELECT o.id FROM enforcement_outbox o
                 WHERE o.kind = 'account' AND o.did = $1 AND {MAY_BE_APPLIED}
                 ORDER BY o.id"
            ))
            .bind(subject.did())
            .fetch_all(&mut *conn)
            .await?;
            for id in held {
                sqlx::query(
                    "INSERT INTO label_negation_pending
                         (kind, subject_did, subject_uri, reversal_event_id, outbox_row_id,
                          created_at)
                     VALUES ('author_account', $1, $2, $3, $4, $5)",
                )
                .bind(subject.did())
                .bind(&uri)
                .bind(written.event_id)
                .bind(id)
                .bind(now)
                .execute(&mut *conn)
                .await?;
                entries += 1;
            }
        }
    }
    if entries > 0 {
        return Ok(Reversal::Deferred(entries));
    }
    let labels = emit_for_event(tx, labelers, ev, written).await?;
    // Every `!takedown` negation opens its subject's re-index check.
    crate::reindex::open_for_negations(tx, &labels).await?;
    Ok(Reversal::Negated(labels))
}

/// A record reverseTakedown's own `subjectBlobCids` ( "Record
/// reverseTakedown"): its blob rows' CIDs, read in the event transaction
/// under the URI's lock before the event is written. Leaves any other event
/// as it is. Shared by emitEvent and the timed reverser.
///
/// # Errors
///
/// A database error.
pub async fn set_reversal_cids(conn: &mut PgConnection, ev: &mut Event) -> Result<(), sqlx::Error> {
    if ev.kind == EventType::ReverseTakedown
        && let Some(u) = ev.subject.uri()
    {
        ev.blob_cids = rows::reversal_blob_cids(conn, ev.subject.did(), &u).await?;
    }
    Ok(())
}

/// What a reverseTakedown's steps after its event did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reversed {
    /// The outbox rows whose desired state changed (the pusher has work
    /// when any did).
    pub changed: Vec<Changed>,
    /// The labels: negated now, or deferred.
    pub labels: Reversal,
}

/// A reverseTakedown's steps after its event, in its event transaction
/// (any mode, L67): the reversal rows, the deferred or immediate
/// negations ([`defer_or_negate`]) and the takedown re-read flags cleared
/// (: a record's own, or for an account every flag its takedown set
/// whose URI has no standing record takedown). Shared by emitEvent and the
/// timed reverser.
///
/// # Errors
///
/// The chain-tip lock is not held; a signing or database error.
pub async fn after_reversal(
    tx: &mut OrderedTx,
    labelers: &Labelers,
    ev: &Event,
    written: &Written,
) -> Result<Reversed, LabelError> {
    let did = ev.subject.did();
    let uri = ev.subject.uri();
    let written_rows = rows::write_reversal_rows(tx, did, uri.as_deref()).await?;
    let labels = defer_or_negate(tx, labelers, ev, written, &written_rows.changed).await?;
    let conn = tx.after_chain_tip()?;
    match &uri {
        Some(u) => {
            takedown_reread::clear(conn, u).await?;
        }
        None => {
            takedown_reread::clear_account(conn, did).await?;
        }
    }
    Ok(Reversed {
        changed: written_rows.changed,
        labels,
    })
}

/// A takedown of `subject` deletes its pending entries, in its event
/// transaction after the chain-tip lock: the labels they would
/// negate are in force again. Returns how many.
///
/// # Errors
///
/// The chain-tip lock is not held, or a database error.
pub async fn delete_for_takedown(tx: &mut OrderedTx, subject: &Subject) -> Result<u64, TxError> {
    let conn = tx.after_chain_tip()?;
    Ok(sqlx::query(
        "DELETE FROM label_negation_pending
         WHERE subject_did = $1 AND subject_uri IS NOT DISTINCT FROM $2",
    )
    .bind(subject.did())
    .bind(subject.uri())
    .execute(conn)
    .await?
    .rows_affected())
}

/// One pending entry with the facts its releasability depends on.
#[derive(Debug, sqlx::FromRow)]
struct Entry {
    kind: String,
    subject_did: String,
    subject_uri: Option<String>,
    /// The row exists.
    found: bool,
    /// `own`: confirmed at or past the recorded generation, lifted, with no
    /// outstanding push; `author_account`: no longer may be applied.
    confirmed: bool,
    /// The row is `dead` or `reconcile_failed`.
    failed: bool,
    /// The row's desired state.
    applied: bool,
}

impl Entry {
    fn releasable(&self, did_taken_down: bool) -> bool {
        if !self.found {
            return true;
        }
        match self.kind.as_str() {
            "own" => self.confirmed || self.failed,
            _ => self.confirmed || (self.failed && !self.applied) || did_taken_down,
        }
    }

    /// Released by `dead` / `reconcile_failed`, not a confirmation.
    fn unconfirmed(&self) -> bool {
        self.found && !self.confirmed && self.failed
    }
}

/// What one release did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Released {
    /// Not every entry is releasable yet.
    Waiting,
    /// A later takedown of the subject stands: the entries were deleted and
    /// nothing negated.
    Superseded,
    /// The negations were written (the reversal's entries deleted).
    Negated {
        /// The negation rows.
        labels: Vec<StoredLabel>,
        /// Some entry was settled by `dead` / `reconcile_failed`.
        unconfirmed: bool,
    },
}

async fn entries(conn: &mut PgConnection, reversal: i64) -> Result<Vec<Entry>, sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT p.kind, p.subject_did, p.subject_uri,
                o.id IS NOT NULL AS found,
                coalesce(CASE p.kind
                    WHEN 'own' THEN o.pushed_generation >= p.generation_at_reversal
                                    AND NOT o.pushed_applied
                                    AND o.uncertain_until = '-infinity'
                    ELSE NOT {MAY_BE_APPLIED} END, false) AS confirmed,
                coalesce(o.dead OR o.reconcile_failed, false) AS failed,
                coalesce(o.applied, false) AS applied
         FROM label_negation_pending p
         LEFT JOIN enforcement_outbox o ON o.id = p.outbox_row_id
         WHERE p.reversal_event_id = $1
         ORDER BY p.id"
    ))
    .bind(reversal)
    .fetch_all(conn)
    .await
}

/// Release reversal `reversal`'s negations if every entry is releasable
/// (module docs), in one transaction.
///
/// # Errors
///
/// A lock-order, signing or database error; nothing is written.
pub async fn release(
    pool: &PgPool,
    labelers: &Labelers,
    reversal: i64,
) -> Result<Released, LabelError> {
    // A first look without locks, so a waiting reversal takes none. While
    // labels are held after a restore nothing is released, and no lock is
    // taken.
    let first = {
        let mut c = pool.acquire().await?;
        if crate::outbox::restore::labels_held(&mut c).await? {
            return Ok(Released::Waiting);
        }
        entries(&mut c, reversal).await?
    };
    let Some(head) = first.first() else {
        return Ok(Released::Waiting);
    };
    let (did, uri) = (head.subject_did.clone(), head.subject_uri.clone());
    let mut tx = OrderedTx::begin(pool).await?;
    if let Some(u) = &uri {
        tx.lock_uri(u).await?;
    }
    tx.lock_chain_tip().await?;
    let now = tx.db_now().await?;
    let conn = tx.after_chain_tip()?;
    let list = entries(conn, reversal).await?;
    if list.is_empty() {
        return Ok(Released::Waiting);
    }
    let taken_down = did_taken_down(conn, labelers, &did).await?;
    if !list.iter().all(|e| e.releasable(taken_down)) {
        tx.rollback().await?;
        return Ok(Released::Waiting);
    }
    let unconfirmed = list.iter().any(Entry::unconfirmed);
    // A later takedown of the subject: its labels are in force again.
    let later: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM moderation_event
                        WHERE id > $1 AND action = 'modEventTakedown'
                          AND subject_did = $2 AND subject_uri IS NOT DISTINCT FROM $3)",
    )
    .bind(reversal)
    .bind(&did)
    .bind(&uri)
    .fetch_one(&mut *conn)
    .await?;
    let out = if later {
        Released::Superseded
    } else {
        let subject = match &uri {
            Some(u) => Subject::record(u),
            None => Subject::account(&did),
        }
        .map_err(|_| sqlx::Error::Decode("a pending entry's subject does not parse".into()))?;
        let labels = negate_active(
            &mut tx,
            labelers,
            &subject.label_uri(),
            values(&subject),
            now,
            Some(reversal),
        )
        .await?;
        // Every released `!takedown` negation opens its subject's re-index
        // check, in the release's transaction.
        crate::reindex::open_for_negations(&mut tx, &labels).await?;
        if unconfirmed {
            tracing::warn!(
                event = "negation_released_unconfirmed",
                did = %did,
                uri = uri.as_deref().unwrap_or_default(),
                reversal
            );
        }
        Released::Negated {
            labels,
            unconfirmed,
        }
    };
    sqlx::query("DELETE FROM label_negation_pending WHERE reversal_event_id = $1")
        .bind(reversal)
        .execute(tx.after_chain_tip()?)
        .await?;
    tx.commit().await?;
    Ok(out)
}

/// One release pass over every reversal with pending entries. Returns the
/// releases that wrote negations or were superseded, by reversal id.
///
/// # Errors
///
/// A database error listing the entries (one reversal's failure is logged
/// and the others go on).
pub async fn release_pass(
    pool: &PgPool,
    labelers: &Labelers,
) -> Result<Vec<(i64, Released)>, sqlx::Error> {
    let reversals: Vec<i64> = sqlx::query_scalar(
        "SELECT DISTINCT reversal_event_id FROM label_negation_pending ORDER BY 1",
    )
    .fetch_all(pool)
    .await?;
    let mut out = Vec::new();
    for r in reversals {
        match release(pool, labelers, r).await {
            Ok(Released::Waiting) => {}
            Ok(done) => out.push((r, done)),
            Err(e) => tracing::warn!(event = "negation_release_failed", reversal = r, error = %e),
        }
    }
    Ok(out)
}

/// Run [`release_pass`] every [`POLL`] and whenever `completed` (the
/// pusher's completion signal) fires, forever.
pub async fn run(pool: PgPool, labelers: Labelers, completed: Arc<Notify>) {
    loop {
        if let Err(e) = release_pass(&pool, &labelers).await {
            tracing::warn!(
                event = "negation_release_pass_failed",
                error = %crate::error::Error::from(e)
            );
        }
        let _ = tokio::time::timeout(POLL, completed.notified()).await;
    }
}

/// What the panel says about a subject's pending or unconfirmed reversal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingNote {
    /// A negation waits for the PDS.
    WaitsForPds,
    /// A record's negation waits for its author's account restriction.
    WaitsForAccount,
    /// Released, but the PDS did not confirm the reversal (a row of the
    /// subject is `dead` or `reconcile_failed` with desired `applied =
    /// false`).
    Unconfirmed,
}

impl PendingNote {
    /// The panel text.
    pub fn text(self) -> &'static str {
        match self {
            Self::WaitsForPds => WAITS_FOR_PDS,
            Self::WaitsForAccount => WAITS_FOR_ACCOUNT,
            Self::Unconfirmed => UNCONFIRMED,
        }
    }
}

/// The panel note for `subject`, if any (read from the entries and rows).
///
/// # Errors
///
/// A database error.
pub async fn pending_note(
    conn: &mut PgConnection,
    subject: &Subject,
) -> Result<Option<PendingNote>, sqlx::Error> {
    // An `own` entry whose row is already confirmed lifted (or settled by
    // `dead` / `reconcile_failed`) no longer waits for the PDS: a record
    // whose push confirmed but whose author's account row still holds it
    // reads as waiting for the account restriction.
    let kinds: Vec<(String, bool)> = sqlx::query_as(
        "SELECT p.kind,
                coalesce(p.kind = 'own' AND o.id IS NOT NULL
                    AND NOT (o.dead OR o.reconcile_failed)
                    AND NOT (o.pushed_generation >= p.generation_at_reversal
                             AND NOT o.pushed_applied
                             AND o.uncertain_until = '-infinity'), false)
         FROM label_negation_pending p
         LEFT JOIN enforcement_outbox o ON o.id = p.outbox_row_id
         WHERE p.subject_did = $1 AND p.subject_uri IS NOT DISTINCT FROM $2",
    )
    .bind(subject.did())
    .bind(subject.uri())
    .fetch_all(&mut *conn)
    .await?;
    if kinds.iter().any(|(_, waiting_own)| *waiting_own) {
        return Ok(Some(PendingNote::WaitsForPds));
    }
    if kinds.iter().any(|(k, _)| k == "author_account") {
        return Ok(Some(PendingNote::WaitsForAccount));
    }
    if !kinds.is_empty() {
        return Ok(Some(PendingNote::WaitsForPds));
    }
    let unconfirmed: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM enforcement_outbox
                        WHERE NOT applied AND (dead OR reconcile_failed)
                          AND ((kind = 'account' AND did = $1 AND $2::text IS NULL)
                               OR (kind = 'record' AND uri = $2)))",
    )
    .bind(subject.did())
    .bind(subject.uri())
    .fetch_one(conn)
    .await?;
    Ok(unconfirmed.then_some(PendingNote::Unconfirmed))
}

#[cfg(test)]
mod tests;
