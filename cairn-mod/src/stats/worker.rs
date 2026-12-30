//! The stats computer (Ozone's).
//!
//! `cairn serve` runs it in every mode and while unscoped: a cycle at
//! startup, then `[stats] computer_interval_minutes` after each cycle
//! **ends**; below 1 it never runs. No advisory lock (one instance;
//! the guarded write makes a concurrent `refreshStats` harmless). It is not held
//! by the restore holds (`labels_held_after_restore`,
//! `timed_reversals_held_after_restore`): it reads and writes only
//! `report_stat`.
//!
//! A cycle reads `T0 = clock_timestamp()`; today and yesterday are its UTC
//! date and the day before. It computes today ([`Mode::Today`]), then,
//! whether or not that failed (each step for every labeler, one labeler's
//! failure logged and the later ones computed), finalizes yesterday when its aggregate row
//! is missing or not `finalized` and both gates hold:
//!
//! - **router:** no `modEventReport` event with an id above
//!   `report_router_cursor` was created before today's start. The gate is
//!   read **before** the finalization's snapshot is taken, so every event
//!   the gate saw materialized is visible to it;
//! - **time:** `T0 >= today's start + finalize_after_minutes`.
//!
//! While the router gate holds finalization for more than 60 minutes
//! (measured statelessly, as `T0 − (today's start +
//! finalize_after_minutes) > 60 min`), each cycle logs
//! `stats_finalization_waiting` (warn) and `cairn_stats_finalization_pending`
//! is 1. A day still not finalized when the day after it has ended is
//! logged once per process as `stats_finalization_abandoned` (warn);
//! `refreshStats` repairs it. Each cycle logs `stats_computer_cycle`
//! (duration, rows written, staleness of today's newest row) and, when both
//! steps succeeded, sets `cairn_stats_last_success_timestamp_seconds`; a
//! failure is `stats_computer_failed`.

use std::collections::HashSet;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use chrono::{DateTime, NaiveDate, TimeDelta, Utc};
use sqlx::PgPool;

use super::compute::{Mode, compute_date, day_bounds};
use super::groups::Group;

#[cfg(test)]
mod tests;

/// The gauge of the last successful cycle, in Unix seconds.
pub const LAST_SUCCESS_GAUGE: &str = "cairn_stats_last_success_timestamp_seconds";
/// 1 while the router gate has held finalization for over 60 minutes.
pub const PENDING_GAUGE: &str = "cairn_stats_finalization_pending";
/// How long the router gate may hold finalization before the warning.
pub const WAITING_AFTER: TimeDelta = TimeDelta::minutes(60);

/// What yesterday's finalization step did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Finalization {
    /// Already final.
    AlreadyFinal,
    /// Before `finalize_after_minutes`.
    TooEarly,
    /// The router has not materialized every report event of yesterday.
    RouterBehind {
        /// Held for more than [`WAITING_AFTER`].
        warned: bool,
    },
    /// Finalized now (the aggregate row was written with the mark).
    Finalized,
    /// Computed, but a newer computation kept the aggregate row: the mark is
    /// unset and the next cycle retries.
    Lost,
}

/// What one cycle did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cycle {
    /// `T0`.
    pub t0: DateTime<Utc>,
    /// Today's rows written, or the error's text.
    pub today: Result<u64, String>,
    /// Yesterday's step, or the error's text.
    pub yesterday: Result<Finalization, String>,
}

/// The worker.
#[derive(Debug)]
pub struct StatsComputer {
    /// The database.
    pub pool: PgPool,
    /// `[stats] computer_interval_minutes`.
    pub interval_minutes: i64,
    /// `[stats] finalize_after_minutes`.
    pub finalize_after_minutes: u32,
    abandoned: Mutex<HashSet<(i64, NaiveDate)>>,
}

/// Whether the router has materialized every report event created before
/// `before` (a partial index answers it).
///
/// # Errors
///
/// A database error.
pub async fn router_caught_up(pool: &PgPool, before: DateTime<Utc>) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT NOT EXISTS (
             SELECT 1 FROM moderation_event e
             WHERE e.action = 'modEventReport'
               AND e.id > (SELECT (value ->> 'event_id')::bigint FROM service_state
                           WHERE key = 'report_router_cursor')
               AND e.created_at < $1)",
    )
    .bind(before)
    .fetch_one(pool)
    .await
}

/// The router cursor (for the waiting log).
async fn router_cursor(pool: &PgPool) -> Result<Option<i64>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT (value ->> 'event_id')::bigint FROM service_state WHERE key = 'report_router_cursor'",
    )
    .fetch_optional(pool)
    .await
    .map(Option::flatten)
}

/// Whether labeler `labeler_id`'s aggregate row of `date` is marked final:
/// `None` with no row.
async fn aggregate_final(
    pool: &PgPool,
    labeler_id: i64,
    date: NaiveDate,
) -> Result<Option<bool>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT finalized FROM report_stat
         WHERE date = $1 AND group_key = $2 AND labeler_id = $3",
    )
    .bind(date)
    .bind(Group::aggregate().key())
    .bind(labeler_id)
    .fetch_optional(pool)
    .await
}

/// Every moderation labeler, by id (each has its own stats;
/// a labels-only labeler has no reports).
///
/// # Errors
///
/// A database error.
pub async fn moderation_labelers(pool: &PgPool) -> Result<Vec<i64>, sqlx::Error> {
    sqlx::query_scalar("SELECT id FROM labeler WHERE kind = 'moderation' ORDER BY id")
        .fetch_all(pool)
        .await
}

/// The Umbrae labelers' ids: their stats are computed like any labeler's,
/// but `/metrics` (on the public origin) counts public work only and their
/// lines go at `DEBUG`.
async fn umbrae_ids(pool: &PgPool) -> Result<HashSet<i64>, sqlx::Error> {
    let ids: Vec<i64> = sqlx::query_scalar("SELECT id FROM labeler WHERE umbrae_id IS NOT NULL")
        .fetch_all(pool)
        .await?;
    Ok(ids.into_iter().collect())
}

/// Log labeler `labeler_id`'s failure and keep the first in `failed`. An
/// error when the database cannot be reached: the later labelers would fail
/// too.
fn note_failure(
    failed: &mut Option<sqlx::Error>,
    labeler_id: i64,
    umbrae: bool,
    e: sqlx::Error,
) -> Result<(), sqlx::Error> {
    if crate::error::unavailable_sqlstate(&e).is_some() {
        return Err(e);
    }
    let code = e
        .as_database_error()
        .and_then(|d| d.code())
        .map_or_else(|| "none".to_owned(), std::borrow::Cow::into_owned);
    crate::labeler_log!(
        umbrae,
        WARN,
        event = "stats_labeler_failed",
        labeler_id,
        sqlstate = %code,
        "a labeler's stats were not computed; the others go on"
    );
    failed.get_or_insert(e);
    Ok(())
}

fn set_gauge(name: &'static str, v: f64) {
    metrics::gauge!(name).set(v);
}

impl StatsComputer {
    /// A computer with `[stats]`'s settings.
    pub fn new(pool: PgPool, config: &crate::config::StatsConfig) -> Self {
        Self {
            pool,
            interval_minutes: config.computer_interval_minutes,
            finalize_after_minutes: config.finalize_after_minutes,
            abandoned: Mutex::new(HashSet::new()),
        }
    }

    /// Yesterday's step at `t0` (module docs) for every moderation labeler,
    /// each on its own; the primary's outcome is returned. One labeler's
    /// error does not stop the later ones; the step then fails with the
    /// first. The pending gauge is 1 while the router gate warns for any.
    ///
    /// # Errors
    ///
    /// A database error: some labeler's day was not finalized.
    pub async fn finalize_yesterday(&self, t0: DateTime<Utc>) -> Result<Finalization, sqlx::Error> {
        let mut first = None;
        let mut warned_any = false;
        let mut failed = None;
        let umbrae = umbrae_ids(&self.pool).await?;
        for l in moderation_labelers(&self.pool).await? {
            let f = match self.finalize_yesterday_of(l, t0, umbrae.contains(&l)).await {
                Ok(f) => f,
                Err(e) => {
                    note_failure(&mut failed, l, umbrae.contains(&l), e)?;
                    continue;
                }
            };
            // The gauge counts public labelers only.
            warned_any |=
                !umbrae.contains(&l) && matches!(f, Finalization::RouterBehind { warned: true });
            first.get_or_insert(f);
        }
        set_gauge(PENDING_GAUGE, if warned_any { 1.0 } else { 0.0 });
        failed.map_or(Ok(first.unwrap_or(Finalization::AlreadyFinal)), Err)
    }

    /// Labeler `labeler_id`'s yesterday step at `t0`.
    async fn finalize_yesterday_of(
        &self,
        labeler_id: i64,
        t0: DateTime<Utc>,
        umbrae: bool,
    ) -> Result<Finalization, sqlx::Error> {
        let today = t0.date_naive();
        let yesterday = today - TimeDelta::days(1);
        if aggregate_final(&self.pool, labeler_id, yesterday).await? == Some(true) {
            return Ok(Finalization::AlreadyFinal);
        }
        let (today_start, _) = day_bounds(today);
        let open_at = today_start + TimeDelta::minutes(i64::from(self.finalize_after_minutes));
        if t0 < open_at {
            return Ok(Finalization::TooEarly);
        }
        // The gate is read before the finalization's snapshot (module docs).
        if !router_caught_up(&self.pool, today_start).await? {
            let warned = t0 - open_at > WAITING_AFTER;
            if warned {
                let cursor = router_cursor(&self.pool).await?;
                crate::labeler_log!(
                    umbrae,
                    WARN,
                    event = "stats_finalization_waiting",
                    date = %yesterday,
                    labeler_id,
                    router_cursor = cursor,
                    "the queue router has not materialized every report event of the day"
                );
            }
            return Ok(Finalization::RouterBehind { warned });
        }
        let out = compute_date(&self.pool, labeler_id, yesterday, &Mode::Finalize).await?;
        Ok(if out.aggregate_written {
            Finalization::Finalized
        } else {
            Finalization::Lost
        })
    }

    /// Log a day left unfinalized past the next midnight, once per labeler
    /// and date.
    async fn note_abandoned(&self, today: NaiveDate) -> Result<(), sqlx::Error> {
        let day = today - TimeDelta::days(2);
        let umbrae = umbrae_ids(&self.pool).await?;
        for l in moderation_labelers(&self.pool).await? {
            if aggregate_final(&self.pool, l, day).await? == Some(false) {
                let first = self.abandoned.lock().expect("lock").insert((l, day));
                if first {
                    crate::labeler_log!(
                        umbrae.contains(&l),
                        WARN,
                        event = "stats_finalization_abandoned",
                        date = %day,
                        labeler_id = l,
                        "a day was never finalized; refreshStats recomputes it"
                    );
                }
            }
        }
        Ok(())
    }

    /// Today's computation for every moderation labeler: the rows written.
    /// As [`StatsComputer::finalize_yesterday`], one labeler's error does not
    /// stop the later ones.
    async fn compute_today(&self, today: NaiveDate) -> Result<u64, sqlx::Error> {
        let mut written = 0;
        let mut failed = None;
        let umbrae = umbrae_ids(&self.pool).await?;
        for l in moderation_labelers(&self.pool).await? {
            match compute_date(&self.pool, l, today, &Mode::Today).await {
                Ok(c) => written += c.written,
                Err(e) => note_failure(&mut failed, l, umbrae.contains(&l), e)?,
            }
        }
        failed.map_or(Ok(written), Err)
    }

    /// One cycle.
    ///
    /// # Errors
    ///
    /// Reading `T0` failed; each step's own failure is in the [`Cycle`].
    pub async fn cycle(&self) -> Result<Cycle, sqlx::Error> {
        let started = Instant::now();
        let t0: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&self.pool)
            .await?;
        let today = t0.date_naive();
        let today_step = self
            .compute_today(today)
            .await
            .map_err(|e| crate::error::Error::from(e).to_string());
        let yesterday_step = self
            .finalize_yesterday(t0)
            .await
            .map_err(|e| crate::error::Error::from(e).to_string());
        if let Err(e) = self.note_abandoned(today).await {
            tracing::warn!(event = "stats_computer_failed", error = %crate::error::Error::from(e));
        }
        let staleness: Option<f64> = sqlx::query_scalar(
            "SELECT extract(epoch FROM clock_timestamp() - max(computed_at))::float8
             FROM report_stat WHERE date = $1",
        )
        .bind(today)
        .fetch_one(&self.pool)
        .await
        .ok()
        .flatten();
        let cycle = Cycle {
            t0,
            today: today_step,
            yesterday: yesterday_step,
        };
        match (&cycle.today, &cycle.yesterday) {
            (Ok(rows), Ok(fin)) => {
                tracing::info!(
                    event = "stats_computer_cycle",
                    duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    rows = rows,
                    yesterday = ?fin,
                    staleness_secs = staleness
                );
                // A metric, not a stored time: the process clock is fine.
                let secs = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0.0, |d| d.as_secs_f64());
                set_gauge(LAST_SUCCESS_GAUGE, secs);
            }
            (today, yesterday) => tracing::warn!(
                event = "stats_computer_failed",
                today = ?today.as_ref().err(),
                yesterday = ?yesterday.as_ref().err()
            ),
        }
        Ok(cycle)
    }

    /// Run a cycle at once, then `interval_minutes` after each ends,
    /// forever; returns at once when the interval is below 1.
    pub async fn run(self) {
        if self.interval_minutes < 1 {
            tracing::info!(event = "stats_computer_disabled");
            return;
        }
        set_gauge(PENDING_GAUGE, 0.0);
        let every = Duration::from_secs(u64::try_from(self.interval_minutes).unwrap_or(15) * 60);
        loop {
            if let Err(e) = self.cycle().await {
                tracing::warn!(event = "stats_computer_failed", error = %crate::error::Error::from(e));
            }
            tokio::time::sleep(every).await;
        }
    }
}
