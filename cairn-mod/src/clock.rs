//! The process clock, injectable for tests.
//!
//! **One clock.** Every time cairn stores and compares
//! in SQL comes from the database: one read of `clock_timestamp()` after the
//! transaction's locks (the transaction pipeline's `db_now()`). This clock is
//! for the few times the locked design keeps on the process clock, compared
//! only with each other: `pushed_confirmed_at` and each
//! PDS read's send time, and in-memory timers. Nothing else
//! reads it.

use std::sync::{Arc, Mutex, PoisonError};

use chrono::{DateTime, TimeDelta, Utc};

/// A source of the current wall-clock time.
pub trait Clock: Send + Sync + std::fmt::Debug {
    /// The current time.
    fn now(&self) -> DateTime<Utc>;
}

/// The host's clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

/// A clock that moves only when told to. Clones share one time.
#[derive(Debug, Clone)]
pub struct ManualClock {
    now: Arc<Mutex<DateTime<Utc>>>,
}

impl ManualClock {
    /// A clock stopped at `at`.
    pub fn at(at: DateTime<Utc>) -> Self {
        Self {
            now: Arc::new(Mutex::new(at)),
        }
    }

    /// A clock stopped at the host's current time plus `skew` (negative for a
    /// clock behind).
    pub fn skewed(skew: TimeDelta) -> Self {
        Self::at(Utc::now() + skew)
    }

    /// Move the clock forward by `by` (backward when negative).
    pub fn advance(&self, by: TimeDelta) {
        let mut now = self.now.lock().unwrap_or_else(PoisonError::into_inner);
        *now += by;
    }

    /// Set the clock to `at`.
    pub fn set(&self, at: DateTime<Utc>) {
        *self.now.lock().unwrap_or_else(PoisonError::into_inner) = at;
    }
}

impl Clock for ManualClock {
    fn now(&self) -> DateTime<Utc> {
        *self.now.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_clock_advances_and_clones_share_time() {
        let start = DateTime::parse_from_rfc3339("2026-11-02T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let clock = ManualClock::at(start);
        let other = clock.clone();
        assert_eq!(clock.now(), start);
        clock.advance(TimeDelta::seconds(90));
        assert_eq!(other.now(), start + TimeDelta::seconds(90));
        other.advance(TimeDelta::seconds(-30));
        assert_eq!(clock.now(), start + TimeDelta::seconds(60));
        clock.set(start);
        assert_eq!(other.now(), start);
    }

    #[test]
    fn a_skewed_clock_is_off_by_its_skew() {
        let clock = ManualClock::skewed(TimeDelta::minutes(5));
        let delta = clock.now() - SystemClock.now();
        assert!(
            delta > TimeDelta::minutes(4) && delta <= TimeDelta::minutes(5),
            "{delta}"
        );
    }

    #[test]
    fn the_clock_is_usable_as_a_trait_object() {
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::at(DateTime::UNIX_EPOCH));
        assert_eq!(clock.now(), DateTime::UNIX_EPOCH);
    }
}
