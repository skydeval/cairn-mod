//! The reversal order and the negation release, in every mode.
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
//! the chain-tip lock, one database clock read (the negations'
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
//! Blob rows hold no negation (prism serves no blobs).
//!
//! **Several labelers.** Entries belong to the reversing
//! labeler (`labeler_id`), whose identity for the subject writes the
//! negations. A reversal that leaves a row held by another labeler pushes
//! nothing for it: when a prism-removing takedown of the instance still
//! stands on the subject (an active `!takedown` from another identity
//! confirmed at prism, [`crate::reindex::prism_removing_stands`]) the
//! negations are written at once; otherwise the `!takedown` negation waits
//! as an **`other_holder`** entry on the row, released when the row is
//! confirmed lifted, when it is `dead` / `reconcile_failed` with desired
//! `applied = false`, or once a prism-removing takedown stands. A takedown
//! by M deletes only M's own entries on its subject; another labeler's
//! `own` entry on a row M's takedown applied again waits for the PDS to
//! confirm M's push (`confirm_applied`) when M's takedown is
//! prism-removing, and becomes `other_holder` when it is not. "The DID
//! carries an active `!takedown`" reads every identity.

use std::sync::Arc;
use std::time::Duration;

use sqlx::{PgConnection, PgPool};
use tokio::sync::Notify;

use crate::db::txn::{OrderedTx, TxError};
use crate::model::events::{Event, EventType, Written};
use crate::model::label_values::{SUSPEND, TAKEDOWN};
use crate::model::labels::{LabelError, Labelers, StoredLabel, emit_for_event, negate_active};
use crate::model::snapshot::takedown_reread;
use crate::model::subject::{Enforceable, Subject};
use crate::outbox::rows::{self, RowsWritten};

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
fn values(subject: &Enforceable) -> &'static [&'static str] {
    match subject {
        Enforceable::Record { .. } => &[TAKEDOWN],
        Enforceable::Account { .. } => &[TAKEDOWN, SUSPEND],
    }
}

/// Whether `did` carries an active `!takedown` from any identity of the
/// instance (a pending negation still counts).
async fn did_taken_down(conn: &mut PgConnection, did: &str) -> Result<bool, sqlx::Error> {
    crate::reindex::takedown_active(conn, did, None).await
}

/// A reversal's labels, in its event transaction after its event and rows:
/// defer behind the rows the reversal bumped (the account and record
/// rows among them; blob rows hold nothing), behind the rows another
/// labeler still holds while no prism-removing takedown of the instance
/// stands on the subject (`other_holder`) and, for a record,
/// behind its author's account rows that may still be applied while the DID
/// carries no active `!takedown`; or, with no entry, negate now. Entries
/// carry the event's labeler.
///
/// # Errors
///
/// The chain-tip lock is not held; the labeler has no identity for the
/// subject; a signing or database error.
pub async fn defer_or_negate(
    tx: &mut OrderedTx,
    labelers: &Labelers,
    ev: &Event,
    subject: &Enforceable,
    written: &Written,
    rows: &RowsWritten,
) -> Result<Reversal, LabelError> {
    let uri = subject.uri();
    let now = written.created_at;
    let src = labelers.route(ev.labeler_id, &ev.subject)?.did.clone();
    let mut entries = 0;
    {
        let conn = tx.after_chain_tip()?;
        // The release waits for PDS rows only (prism reads the PDS, not an
        // AppView); an AppView row is lifted beside it.
        let ids: Vec<i64> = rows
            .changed
            .iter()
            .filter(|c| !c.blob)
            .map(|c| c.id)
            .chain(rows.held.iter().copied())
            .collect();
        let pds_ids: Vec<i64> = sqlx::query_scalar(
            "SELECT id FROM enforcement_outbox WHERE id = ANY($1) AND target_kind = 'pds'",
        )
        .bind(&ids)
        .fetch_all(&mut *conn)
        .await?;
        let held: Vec<i64> = rows
            .held
            .iter()
            .copied()
            .filter(|id| pds_ids.contains(id))
            .collect();
        for c in rows
            .changed
            .iter()
            .filter(|c| !c.blob && pds_ids.contains(&c.id))
        {
            sqlx::query(
                "INSERT INTO label_negation_pending
                     (kind, subject_did, subject_uri, reversal_event_id, outbox_row_id,
                      generation_at_reversal, created_at, labeler_id)
                 VALUES ('own', $1, $2, $3, $4, $5, $6, $7)",
            )
            .bind(subject.did())
            .bind(uri)
            .bind(written.event_id)
            .bind(c.id)
            .bind(c.generation)
            .bind(now)
            .bind(ev.labeler_id)
            .execute(&mut *conn)
            .await?;
            entries += 1;
        }
        // Rows another labeler still holds. prism keeps the
        // subject removed while a prism-removing takedown stands; otherwise
        // the negation waits for the row's lift.
        if !held.is_empty()
            && !crate::reindex::prism_removing_stands(conn, subject.label_uri(), Some(&src)).await?
        {
            for id in &held {
                sqlx::query(
                    "INSERT INTO label_negation_pending
                         (kind, subject_did, subject_uri, reversal_event_id, outbox_row_id,
                          created_at, labeler_id)
                     VALUES ('other_holder', $1, $2, $3, $4, $5, $6)",
                )
                .bind(subject.did())
                .bind(uri)
                .bind(written.event_id)
                .bind(id)
                .bind(now)
                .bind(ev.labeler_id)
                .execute(&mut *conn)
                .await?;
                entries += 1;
            }
        }
        if uri.is_some() && !did_taken_down(conn, subject.did()).await? {
            let held: Vec<i64> = sqlx::query_scalar(&format!(
                "SELECT o.id FROM enforcement_outbox o
                 WHERE o.kind = 'account' AND o.did = $1 AND o.target_kind = 'pds' AND {}
                 ORDER BY o.id",
                crate::outbox::may_be_applied("o")
            ))
            .bind(subject.did())
            .fetch_all(&mut *conn)
            .await?;
            for id in held {
                sqlx::query(
                    "INSERT INTO label_negation_pending
                         (kind, subject_did, subject_uri, reversal_event_id, outbox_row_id,
                          created_at, labeler_id)
                     VALUES ('author_account', $1, $2, $3, $4, $5, $6)",
                )
                .bind(subject.did())
                .bind(uri)
                .bind(written.event_id)
                .bind(id)
                .bind(now)
                .bind(ev.labeler_id)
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

/// A record reverseTakedown's own `subjectBlobCids`: its blob rows' CIDs, read in
/// the event transaction under the URI's lock before the event is written. Leaves any other event
/// as it is. Shared by emitEvent and the timed reverser.
///
/// # Errors
///
/// A database error.
pub async fn set_reversal_cids(conn: &mut PgConnection, ev: &mut Event) -> Result<(), sqlx::Error> {
    if ev.kind == EventType::ReverseTakedown
        && let Some(Enforceable::Record { did, uri, .. }) = ev.subject.enforceable()
    {
        ev.blob_cids = rows::reversal_blob_cids(conn, ev.labeler_id, &did, &uri).await?;
    }
    Ok(())
}

/// What a reverseTakedown's steps after its event did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reversed {
    /// The outbox rows whose desired state changed (the pusher has work
    /// when any did).
    pub changed: Vec<rows::Changed>,
    /// The labels: negated now, or deferred.
    pub labels: Reversal,
}

/// A reverseTakedown's steps after its event on `subject` (the event's
/// subject; a message or a conversation never reaches it), in its event
/// transaction (any mode): the reversal rows, the deferred or immediate
/// negations ([`defer_or_negate`]) and the takedown re-read flags cleared
/// (a record's own, or for an account every flag its takedown set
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
    subject: &Enforceable,
    written: &Written,
) -> Result<Reversed, LabelError> {
    let written_rows = rows::write_reversal_rows(tx, ev.labeler_id, subject).await?;
    let labels = defer_or_negate(tx, labelers, ev, subject, written, &written_rows).await?;
    let conn = tx.after_chain_tip()?;
    match subject {
        Enforceable::Record { uri, .. } => {
            takedown_reread::clear(conn, uri).await?;
        }
        Enforceable::Account { did } => {
            takedown_reread::clear_account(conn, did).await?;
        }
    }
    Ok(Reversed {
        changed: written_rows.changed,
        labels,
    })
}

/// A takedown of `subject` by labeler `labeler_id`, signed by its identity
/// `src` (`takedown`: it writes a `!takedown`, not a `!suspend`), in its
/// event transaction after the chain-tip lock and after its rows:
/// the labeler's own pending entries on the subject are deleted, since the
/// labels they would negate are in force again. Another labeler's `own`
/// entry on a row this takedown applied again waits for the PDS to confirm
/// this takedown's push at the row's new generation when the takedown is
/// prism-removing (a `!takedown` from an identity confirmed at prism),
/// and turns into `other_holder` otherwise. Returns how many entries were
/// deleted.
///
/// # Errors
///
/// The chain-tip lock is not held, or a database error.
pub async fn delete_for_takedown(
    tx: &mut OrderedTx,
    labeler_id: i64,
    subject: &Enforceable,
    src: &str,
    takedown: bool,
) -> Result<u64, TxError> {
    let conn = tx.after_chain_tip()?;
    // The table holds enforceable subjects only: no URI is the account.
    let uri = subject.uri().unwrap_or_default();
    let deleted = sqlx::query(
        "DELETE FROM label_negation_pending
         WHERE subject_did = $1 AND coalesce(subject_uri, '') = $2 AND labeler_id = $3",
    )
    .bind(subject.did())
    .bind(uri)
    .bind(labeler_id)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    let removing = takedown && crate::reindex::confirmed_at_prism(conn, src).await?;
    sqlx::query(
        "UPDATE label_negation_pending p SET
             kind = CASE WHEN $4 THEN 'own' ELSE 'other_holder' END,
             confirm_applied = $4,
             generation_at_reversal = CASE WHEN $4 THEN o.generation END
         FROM enforcement_outbox o
         WHERE o.id = p.outbox_row_id AND o.applied AND p.kind = 'own'
           AND p.subject_did = $1 AND coalesce(p.subject_uri, '') = $2
           AND p.labeler_id <> $3",
    )
    .bind(subject.did())
    .bind(uri)
    .bind(labeler_id)
    .bind(removing)
    .execute(conn)
    .await?;
    Ok(deleted)
}

/// One pending entry with the facts its releasability depends on.
#[derive(Debug, sqlx::FromRow)]
struct Entry {
    kind: String,
    subject_did: String,
    subject_uri: Option<String>,
    /// The reversing labeler.
    labeler_id: i64,
    /// The row exists.
    found: bool,
    /// `own`: confirmed at or past the recorded generation, with no
    /// outstanding push, at the state it waits for (lifted, or for
    /// `confirm_applied` applied); `author_account` and `other_holder`: no
    /// longer may be applied.
    confirmed: bool,
    /// The row is `dead` or `reconcile_failed`.
    failed: bool,
    /// The row's desired state.
    applied: bool,
}

impl Entry {
    fn releasable(&self, did_taken_down: bool, prism_removing: bool) -> bool {
        if !self.found {
            return true;
        }
        match self.kind.as_str() {
            "own" => self.confirmed || self.failed,
            "other_holder" => self.confirmed || (self.failed && !self.applied) || prism_removing,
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
        "SELECT p.kind, p.subject_did, p.subject_uri, p.labeler_id,
                o.id IS NOT NULL AS found,
                coalesce(CASE p.kind
                    WHEN 'own' THEN o.pushed_generation >= p.generation_at_reversal
                                    AND (p.confirm_applied OR NOT o.pushed_applied)
                                    AND o.uncertain_until = '-infinity'
                    ELSE NOT {may} END, false) AS confirmed,
                coalesce(o.dead OR o.reconcile_failed, false) AS failed,
                coalesce(o.applied, false) AS applied
         FROM label_negation_pending p
         LEFT JOIN enforcement_outbox o ON o.id = p.outbox_row_id
         WHERE p.reversal_event_id = $1
         ORDER BY p.id",
        may = crate::outbox::may_be_applied("o")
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
    let labeler_id = list[0].labeler_id;
    // Rebuilt as stored, never refused: a stored subject a live bound would
    // refuse still has its negation released.
    let enforceable = Enforceable::from_enforcement_row(&did, uri.as_deref());
    let subject: Subject = enforceable.to_subject();
    let src = labelers.route(labeler_id, &subject)?.did.clone();
    let taken_down = did_taken_down(conn, &did).await?;
    let prism_removing = list.iter().any(|e| e.kind == "other_holder")
        && crate::reindex::prism_removing_stands(conn, enforceable.label_uri(), Some(&src)).await?;
    if !list
        .iter()
        .all(|e| e.releasable(taken_down, prism_removing))
    {
        tx.rollback().await?;
        return Ok(Released::Waiting);
    }
    let unconfirmed = list.iter().any(Entry::unconfirmed);
    // A later takedown of the subject by the same labeler: its labels are in
    // force again (another labeler's takedown is its own).
    let key = subject.event_key().pred("");
    let later: bool = key
        .bind(
            sqlx::query_scalar(&format!(
                "SELECT EXISTS (SELECT 1 FROM moderation_event
                                WHERE id > $1 AND action = 'modEventTakedown'
                                  AND labeler_id = $2 AND {})",
                key.render(3)
            ))
            .bind(reversal)
            .bind(labeler_id),
        )
        .fetch_one(&mut *conn)
        .await?;
    let out = if later {
        Released::Superseded
    } else {
        let labels = negate_active(
            &mut tx,
            labelers,
            labeler_id,
            enforceable.label_uri(),
            values(&enforceable),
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
    subject: &Enforceable,
) -> Result<Option<PendingNote>, sqlx::Error> {
    let uri = subject.uri().unwrap_or_default();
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
         WHERE p.subject_did = $1 AND coalesce(p.subject_uri, '') = $2",
    )
    .bind(subject.did())
    .bind(uri)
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
    let unconfirmed: bool = match subject {
        Enforceable::Account { did } => {
            sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM enforcement_outbox
                                WHERE NOT applied AND (dead OR reconcile_failed)
                                  AND target_kind = 'pds' AND kind = 'account' AND did = $1)",
            )
            .bind(did)
            .fetch_one(conn)
            .await?
        }
        Enforceable::Record { uri, .. } => {
            let key = crate::outbox::record_sql("", uri);
            key.bind(sqlx::query_scalar(&format!(
                "SELECT EXISTS (SELECT 1 FROM enforcement_outbox
                                WHERE NOT applied AND (dead OR reconcile_failed)
                                  AND target_kind = 'pds' AND {})",
                key.render(1)
            )))
            .fetch_one(conn)
            .await?
        }
    };
    Ok(unconfirmed.then_some(PendingNote::Unconfirmed))
}

#[cfg(test)]
mod tests;
