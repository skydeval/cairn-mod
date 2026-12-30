//! The timed reverser.
//!
//! Every minute, unless `timed_reversals_held_after_restore` is set
//! ([`timed_hold`], which the scheduler shares), the two expiries are
//! handled independently:
//!
//! - `takendown` and `suspend_until < now`: `modEventReverseTakedown`
//!   through the normal event path, sharing emitEvent's reversal steps
//!   ([`set_reversal_cids`], [`write_event`], [`after_reversal`]: a record's
//!   blob rows' CIDs, the outbox reversal rows, the deferred or immediate
//!   negations on the subject's labeler, the re-read flags
//!   cleared), `created_by` the moderator of the latest takedown that
//!   carried a duration, with [`COMMENT`];
//! - `mute_until < now`: `modEventUnmute` the same way, `created_by` the
//!   moderator of the latest mute.
//!
//! Then the tag-expiry pass ([`crate::model::expiring_tags`]): the
//! due `expiring_tag` rows, one event transaction per `(did, record_path,
//! created_by)` group, as the original tagger.
//!
//! With no originating event the reversal is the service DID's, logged
//! `scheduled_reversal_orphan`; an expired value is never left in place. The
//! reverser acts as the service: no role is checked.
//!
//! **One clock.** "Expired" is compared with the database's
//! `clock_timestamp()` in the query, again under the subject's lock before
//! the write; the event's time is its transaction's one clock read.

#![deny(clippy::wildcard_enum_match_arm)]

use std::time::Duration;

use chrono::{DateTime, Utc};
use sqlx::PgPool;

use crate::db::{OrderedTx, TxError};
use crate::model::events::{Event, EventError, EventType, write_event};
use crate::model::labels::{LabelError, Labelers};
use crate::model::subject::{Enforceable, Pred, StatusKey, Subject, SubjectType, sql};
use crate::outbox::pusher::PusherHandle;
use crate::outbox::release::{after_reversal, set_reversal_cids};

/// How often the reverser runs.
pub const TICK: Duration = Duration::from_secs(60);
/// The `service_state` key of the restore's timed hold (JSON `true` while
/// set; `cairn admin restored` sets it, `restore-done` clears it).
pub const TIMED_HOLD_KEY: &str = "timed_reversals_held_after_restore";
/// A timed reversal's comment.
pub const COMMENT: &str = "[SCHEDULED_REVERSAL] Reverting action as originally scheduled";
/// The most expiries of each kind one pass handles.
pub const BATCH: i64 = 100;

/// How long from `now` to the next whole minute (at least 1 ms), and that
/// minute, for the minute-aligned workers.
pub fn until_next_minute(now: DateTime<Utc>) -> (Duration, DateTime<Utc>) {
    let into = now.timestamp_millis().rem_euclid(60_000);
    let wait = u64::try_from(60_000 - into).unwrap_or(60_000).max(1);
    let minute =
        DateTime::from_timestamp_millis(now.timestamp_millis() - into + 60_000).unwrap_or(now);
    (Duration::from_millis(wait), minute)
}

/// Sleep until the database clock's next whole minute and return it; when
/// the clock cannot be read, sleep [`TICK`] and return `None`.
pub async fn next_minute(pool: &PgPool) -> Option<DateTime<Utc>> {
    match crate::xrpc::compat::db_now(pool).await {
        Ok(now) => {
            let (wait, minute) = until_next_minute(now);
            tokio::time::sleep(wait).await;
            Some(minute)
        }
        Err(_) => {
            tokio::time::sleep(TICK).await;
            None
        }
    }
}

/// Whether the restore's timed hold is set.
///
/// # Errors
///
/// A database error.
pub async fn timed_hold(pool: &PgPool) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM service_state WHERE key = $1 AND value = 'true'::jsonb)",
    )
    .bind(TIMED_HOLD_KEY)
    .fetch_one(pool)
    .await
}

/// Which expiry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expiry {
    /// A timed takedown (`suspend_until`).
    Suspension,
    /// A mute (`mute_until`).
    Mute,
}

impl Expiry {
    /// The status test, on the database clock.
    fn due(self) -> &'static str {
        match self {
            Self::Suspension => "takendown AND suspend_until < clock_timestamp()",
            Self::Mute => "mute_until < clock_timestamp()",
        }
    }
}

/// What one pass did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReverserReport {
    /// The timed hold was set: nothing ran.
    pub held: bool,
    /// Suspensions reversed.
    pub reversed: usize,
    /// Mutes ended.
    pub unmuted: usize,
    /// Of those, with no originating event (the service DID's).
    pub orphans: usize,
    /// Tag-expiry reversals written.
    pub tags_expired: usize,
    /// Labels-only manual expiries taken.
    pub manual_expired: usize,
}

/// Why one expiry was not written (logged; it stays due).
#[derive(Debug, thiserror::Error)]
pub enum ReverseError {
    /// The event write refused or failed.
    #[error(transparent)]
    Event(#[from] EventError),
    /// The negations failed.
    #[error(transparent)]
    Label(#[from] LabelError),
    /// A lock-order or database failure.
    #[error(transparent)]
    Tx(#[from] TxError),
}

impl From<sqlx::Error> for ReverseError {
    fn from(e: sqlx::Error) -> Self {
        Self::Tx(TxError::Db(e))
    }
}

/// A due status row: its labeler and full key.
#[derive(Debug, sqlx::FromRow)]
struct Due {
    id: i64,
    labeler_id: i64,
    #[sqlx(flatten)]
    key: StatusKey,
}

/// The reverser.
#[derive(Debug, Clone)]
pub struct Reverser {
    /// The database.
    pub pool: PgPool,
    /// Both labelers (each reversal negates on its subject's).
    pub labelers: Labelers,
    /// The service DID, for an orphan.
    pub service_did: String,
    /// Kicked after a pass that reversed something (its rows have work).
    pub pusher: Option<PusherHandle>,
}

impl Reverser {
    /// One pass (module docs).
    ///
    /// # Errors
    ///
    /// A database error reading the hold or the due subjects; one subject's
    /// failure is logged and leaves it due.
    pub async fn pass(&self) -> Result<ReverserReport, sqlx::Error> {
        let mut report = ReverserReport::default();
        if timed_hold(&self.pool).await? {
            report.held = true;
            return Ok(report);
        }
        for kind in [Expiry::Suspension, Expiry::Mute] {
            // Each status row is one labeler's: its expiry is
            // reversed in that labeler's case space, by its identity.
            // Read on past rows that fail, so they hold up no others.
            let mut done: i64 = 0;
            let mut after: i64 = 0;
            while done < BATCH {
                let due: Vec<Due> = sqlx::query_as(&format!(
                    "SELECT id, labeler_id, did, record_path, convo_id
                     FROM moderation_subject_status
                     WHERE {} AND id > $2 ORDER BY id LIMIT $1",
                    kind.due()
                ))
                .bind(BATCH)
                .bind(after)
                .fetch_all(&self.pool)
                .await?;
                let Some(last) = due.last() else {
                    break;
                };
                after = last.id;
                for Due {
                    labeler_id, key, ..
                } in due
                {
                    // Rebuilt from the full key, never refused: a conversation
                    // stays a conversation, and a stored subject a live bound
                    // would refuse is reversed as any other.
                    let subject = key.to_subject();
                    let param = key.to_param();
                    match self.reverse(labeler_id, &subject, kind).await {
                        Ok(None) => {}
                        Ok(Some(orphan)) => {
                            done += 1;
                            report.orphans += usize::from(orphan);
                            match kind {
                                Expiry::Suspension => report.reversed += 1,
                                Expiry::Mute => report.unmuted += 1,
                            }
                        }
                        Err(e) => tracing::warn!(
                            event = "scheduled_reversal_failed",
                            subject = %param,
                            error = %e
                        ),
                    }
                }
            }
        }
        // The tag-expiry pass, in the same held
        // minute, after the suspension and mute passes.
        let mut after = None;
        loop {
            let (groups, next) =
                crate::model::expiring_tags::due_groups(&self.pool, after.as_ref()).await?;
            let mut done = false;
            for g in groups {
                match crate::model::expiring_tags::expire_group(&self.pool, &g).await {
                    Ok(written) => {
                        done = true;
                        report.tags_expired += usize::from(written.is_some());
                    }
                    Err(e) => tracing::warn!(
                        event = "tag_expiry_failed",
                        subject = %g.key.to_param(),
                        error = %e
                    ),
                }
            }
            after = next;
            // A page of nothing but failures holds up no later one.
            if done || after.is_none() {
                break;
            }
        }
        // Labels-only manual expiries leave their
        // holdings; no event, no PDS push.
        report.manual_expired =
            crate::model::labels::holding::expire_due(&self.pool, &self.labelers).await?;
        if report.reversed > 0
            && let Some(p) = &self.pusher
        {
            p.kick();
        }
        Ok(report)
    }

    /// Reverse one expiry of `subject` in labeler `labeler_id`'s case space,
    /// in one event transaction. `None` when it is no longer due; else
    /// whether it was an orphan.
    ///
    /// # Errors
    ///
    /// Any [`ReverseError`]; nothing is written.
    pub async fn reverse(
        &self,
        labeler_id: i64,
        subject: &Subject,
        kind: Expiry,
    ) -> Result<Option<bool>, ReverseError> {
        let mut tx = OrderedTx::begin(&self.pool).await?;
        let enforceable = subject.enforceable();
        if let Some(Enforceable::Record { uri, .. }) = &enforceable {
            tx.lock_uri(uri).await?;
        }
        let key = subject.status_key();
        let key_pred = key.pred("");
        let due: bool = key_pred
            .bind(
                sqlx::query_scalar(&format!(
                    "SELECT EXISTS (SELECT 1 FROM moderation_subject_status
                                    WHERE labeler_id = $1 AND {} AND {})",
                    key_pred.render(2),
                    kind.due()
                ))
                .bind(labeler_id),
            )
            .fetch_one(tx.conn())
            .await?;
        if !due {
            tx.rollback().await?;
            return Ok(None);
        }
        let (action, which) = match kind {
            // A takedown "that carried a duration": 0 is permanent.
            Expiry::Suspension => ("modEventTakedown", "AND duration_in_hours > 0"),
            Expiry::Mute => ("modEventMute", ""),
        };
        // The events that fold into this status row: for the account's, its
        // account events and its conversation events with convo id ''; for
        // any other, the subject's own.
        let events = match key.kind() {
            SubjectType::Account => Pred::sql("subject_did = ")
                .and_text(subject.did())
                .and(Pred::sql(sql::account_status_events_sql(""))),
            SubjectType::Record | SubjectType::Message | SubjectType::Convo => {
                subject.event_key().pred("")
            }
        };
        let by: Option<String> = events
            .bind(
                sqlx::query_scalar(&format!(
                    "SELECT created_by FROM moderation_event
                     WHERE action = $1 AND labeler_id = $2 AND {} {which}
                     ORDER BY id DESC LIMIT 1",
                    events.render(3)
                ))
                .bind(action)
                .bind(labeler_id),
            )
            .fetch_optional(tx.conn())
            .await?;
        let orphan = by.is_none();
        let param = subject.to_param();
        if orphan {
            tracing::warn!(
                event = "scheduled_reversal_orphan",
                subject = %param,
                action
            );
        }
        let created_by = by.unwrap_or_else(|| self.service_did.clone());
        let mut ev = match kind {
            Expiry::Suspension => {
                let mut ev = Event::new(EventType::ReverseTakedown, subject.clone(), &created_by);
                ev.comment = Some(COMMENT.to_owned());
                ev
            }
            Expiry::Mute => Event::new(EventType::Unmute, subject.clone(), &created_by),
        };
        ev.subject_cid = None;
        ev.labeler_id = labeler_id;
        // The same reversal steps as emitEvent's: a
        // record reversal's blob rows' CIDs before the event, then the rows,
        // the negations and the re-read flags cleared.
        set_reversal_cids(tx.conn(), &mut ev).await?;
        let written = write_event(&mut tx, &ev).await?;
        // A conversation's expiry folds its status only: no push, no label.
        if kind == Expiry::Suspension
            && let Some(e) = &enforceable
        {
            after_reversal(&mut tx, &self.labelers, &ev, e, &written).await?;
        }
        tx.commit().await?;
        tracing::info!(
            event = "scheduled_reversal",
            subject = %param,
            kind = match kind {
                Expiry::Suspension => "reverse_takedown",
                Expiry::Mute => "unmute",
            },
            event_id = written.event_id
        );
        Ok(Some(orphan))
    }

    /// Run [`Reverser::pass`] once a minute, aligned to the database clock's
    /// minute, forever, publishing on `marks` the minute of each pass once
    /// it has finished (the scheduler's pass for a minute
    /// waits, at most 30 s, for that minute's reversal pass). A pacing
    /// signal only: nothing is stamped from it.
    pub async fn run_marked(self, marks: tokio::sync::watch::Sender<Option<DateTime<Utc>>>) {
        loop {
            let minute = next_minute(&self.pool).await;
            if let Err(e) = self.pass().await {
                tracing::warn!(
                    event = "scheduled_reversal_pass_failed",
                    error = %crate::error::Error::from(e)
                );
            }
            marks.send_replace(minute);
        }
    }

    /// Run [`Reverser::pass`] every [`TICK`], forever.
    pub async fn run(self) {
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            if let Err(e) = self.pass().await {
                tracing::warn!(
                    event = "scheduled_reversal_pass_failed",
                    error = %crate::error::Error::from(e)
                );
            }
        }
    }
}

#[cfg(test)]
mod tests;
