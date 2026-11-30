//! The queue router worker.
//!
//! `cairn serve` runs it in every mode and while unscoped: one batch
//! ([`crate::model::reports::router::run_batch`], up to 100 report events)
//! every [`TICK`] (60 s, fixed, as Ozone's queue router), so a
//! backlog drains at 100 a minute. A failed batch is rolled back and retried
//! on the next tick. Each successful batch sets [`LAST_SUCCESS_GAUGE`]
//! (Ozone's `lastSuccess`), so a stall shows as a stale gauge.
//!
//! `cairn migrate` runs [`drain`] after the SQL migrations: batch after
//! batch, each its own transaction locking the cursor row, until no report
//! event is left above the cursor. The cursor row lock serializes it with a
//! running router.
//!
//! **No events passed over.** A `moderation_event` id is drawn by its
//! `INSERT` inside the event transaction, after the chain-tip lock, which
//! is held until commit ([`crate::db::audit::append_event`]),
//! so ids commit in order and the cursor never passes an id that commits
//! later.
//!
//! Shutdown follows the other serve tasks: the task is aborted when the
//! server stops; an aborted batch's transaction is rolled back.

#[cfg(test)]
mod tests;

use std::time::Duration;

use sqlx::PgPool;

use crate::db::TxError;
use crate::model::reports::router::{BatchOutcome, SKIPPED_METRIC, run_batch};

/// The router's fixed interval.
pub const TICK: Duration = Duration::from_secs(60);
/// The gauge of the last successful batch, in Unix seconds.
pub const LAST_SUCCESS_GAUGE: &str = "cairn_report_router_last_success_timestamp_seconds";

/// The router worker.
#[derive(Debug, Clone)]
pub struct ReportRouter {
    /// The database.
    pub pool: PgPool,
    /// The service DID, the author of routing notes.
    pub service_did: String,
}

fn note_success() {
    // A metric, not a stored time: the process clock is fine here.
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64());
    metrics::gauge!(LAST_SUCCESS_GAUGE).set(secs);
}

/// Register [`SKIPPED_METRIC`] at 0, so `/metrics` carries it before the
/// first skip (a counter is otherwise only rendered once incremented).
pub fn register_metrics() {
    metrics::counter!(SKIPPED_METRIC).increment(0);
}

impl ReportRouter {
    /// One batch; sets the gauge when it succeeded.
    ///
    /// # Errors
    ///
    /// As [`run_batch`]; nothing is written.
    pub async fn tick(&self) -> Result<BatchOutcome, TxError> {
        let out = run_batch(&self.pool, &self.service_did).await?;
        note_success();
        Ok(out)
    }

    /// Run [`Self::tick`] every [`TICK`], forever (the first at once).
    pub async fn run(self) {
        register_metrics();
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            match self.tick().await {
                Ok(out) if out.processed > 0 => tracing::info!(
                    event = "report_router_batch",
                    processed = out.processed,
                    inserted = out.inserted,
                    skipped = out.skipped,
                    cursor = out.cursor
                ),
                Ok(_) => {}
                Err(e) => tracing::warn!(event = "report_router_batch_failed", error = %e),
            }
        }
    }
}

/// What [`drain`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Drained {
    /// Batches committed (the last, empty one not counted).
    pub batches: usize,
    /// Report rows inserted.
    pub inserted: usize,
    /// Events skipped.
    pub skipped: usize,
    /// The cursor at the end.
    pub cursor: i64,
}

/// Run batches until none is left above the cursor (`cairn migrate`'s
/// step after the SQL migrations).
///
/// # Errors
///
/// A batch's error; the batches before it stay committed, so a retry goes
/// on from there.
pub async fn drain(pool: &PgPool, service_did: &str) -> Result<Drained, TxError> {
    let mut d = Drained::default();
    loop {
        let out = run_batch(pool, service_did).await?;
        d.cursor = out.cursor;
        if out.processed == 0 {
            return Ok(d);
        }
        d.batches += 1;
        d.inserted += out.inserted;
        d.skipped += out.skipped;
    }
}
