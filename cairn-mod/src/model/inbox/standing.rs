//! Account standing (; ; T3,
//! T4).
//!
//! From the account status row `(did, '')` against a given "now" (the
//! database clock, S13):
//!
//! - `atRisk` when the account is `takendown` or `suspend_until > now`
//!   (: or its active strikes reach the third threshold);
//! - else `warning` when `mute_until > now` (: or reporting is muted,
//!   or strikes reach the second threshold);
//! - else `good`.
//!
//! Until  there are no strikes, which is Ozone with an empty
//! `strikeSuspension` config (both thresholds infinite). A suspension past
//! `suspend_until` keeps `takendown` until the timed reverser runs, so it
//! reads `atRisk` until then.

use chrono::{DateTime, Utc};
use sqlx::PgConnection;

/// A standing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Standing {
    /// `good`.
    Good,
    /// `warning`.
    Warning,
    /// `atRisk`.
    AtRisk,
}

impl Standing {
    /// The wire spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Good => "good",
            Self::Warning => "warning",
            Self::AtRisk => "atRisk",
        }
    }
}

/// The account status row's columns standing reads.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct AccountState {
    /// Taken down.
    pub takendown: bool,
    /// The suspension's end.
    pub suspend_until: Option<DateTime<Utc>>,
    /// The mute's end.
    pub mute_until: Option<DateTime<Utc>>,
    /// The row's `updated_at`.
    pub updated_at: DateTime<Utc>,
}

impl AccountState {
    /// The running suspension's end, if one runs at `now`.
    pub fn running_suspension(&self, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
        self.suspend_until.filter(|t| *t > now)
    }
}

/// The standing of an account whose status row is `row` (`None`: no row).
///  strike and reporter-mute terms are empty here.
pub fn derive(row: Option<&AccountState>, now: DateTime<Utc>) -> Standing {
    let Some(r) = row else {
        return Standing::Good;
    };
    if r.takendown || r.running_suspension(now).is_some() {
        Standing::AtRisk
    } else if r.mute_until.is_some_and(|t| t > now) {
        Standing::Warning
    } else {
        Standing::Good
    }
}

/// `did`'s account status row, on `conn` (a pool connection for an
/// endpoint, or an event transaction's, under its chain-tip lock).
///
/// # Errors
///
/// A database error.
pub async fn account_state(
    conn: &mut PgConnection,
    did: &str,
) -> Result<Option<AccountState>, sqlx::Error> {
    sqlx::query_as(
        "SELECT takendown, suspend_until, mute_until, updated_at
         FROM moderation_subject_status WHERE did = $1 AND record_path = ''",
    )
    .bind(did)
    .fetch_optional(conn)
    .await
}

/// `did`'s standing at `now`.
///
/// # Errors
///
/// A database error.
pub async fn standing(
    conn: &mut PgConnection,
    did: &str,
    now: DateTime<Utc>,
) -> Result<Standing, sqlx::Error> {
    Ok(derive(account_state(conn, did).await?.as_ref(), now))
}

#[cfg(test)]
mod tests {
    use chrono::TimeDelta;

    use super::*;

    fn row(takendown: bool, suspend: Option<i64>, mute: Option<i64>) -> AccountState {
        let now = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        AccountState {
            takendown,
            suspend_until: suspend.map(|h| now + TimeDelta::hours(h)),
            mute_until: mute.map(|h| now + TimeDelta::hours(h)),
            updated_at: now,
        }
    }

    #[test]
    fn each_state() {
        let now = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        assert_eq!(derive(None, now), Standing::Good);
        assert_eq!(derive(Some(&row(false, None, None)), now), Standing::Good);
        assert_eq!(derive(Some(&row(true, None, None)), now), Standing::AtRisk);
        assert_eq!(
            derive(Some(&row(true, Some(2), None)), now),
            Standing::AtRisk
        );
        // Past suspend_until but not yet reversed: still taken down.
        assert_eq!(
            derive(Some(&row(true, Some(-1), None)), now),
            Standing::AtRisk
        );
        assert_eq!(
            derive(Some(&row(false, Some(-1), None)), now),
            Standing::Good
        );
        assert_eq!(
            derive(Some(&row(false, None, Some(1))), now),
            Standing::Warning
        );
        // An expired mute reads good by the clock alone.
        assert_eq!(
            derive(Some(&row(false, None, Some(-1))), now),
            Standing::Good
        );
        assert_eq!(
            derive(Some(&row(true, None, Some(1))), now),
            Standing::AtRisk
        );
        assert_eq!(Standing::AtRisk.as_str(), "atRisk");
    }
}
