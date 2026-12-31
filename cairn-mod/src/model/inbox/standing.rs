//! Account standing (Ozone's).
//!
//! From the account status row `(did, '')` of one labeler's case space
//! (one standing per labeler) against a given "now" (the
//! database clock):
//!
//! - `atRisk` when the account is `takendown` or `suspend_until > now`
//!   (or its active strikes reach the third threshold);
//! - else `warning` when `mute_until > now` (or reporting is muted,
//!   or strikes reach the second threshold);
//! - else `good`.
//!
//! The strike count is the stored `active_strike_count`
//! against the configured thresholds' second (warning) and third (at-risk)
//! counts. A suspension past
//! `suspend_until` keeps `takendown` until the timed reverser runs, so it
//! reads `atRisk` until then, and [`Enforcement`] still calls it a
//! suspension, with that end.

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
    /// A reporter mute's end.
    pub mute_reporting_until: Option<DateTime<Utc>>,
    /// The row's `updated_at`.
    pub updated_at: DateTime<Utc>,
}

impl AccountState {
    /// The running suspension's end, if one runs at `now`.
    pub fn running_suspension(&self, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
        self.suspend_until.filter(|t| *t > now)
    }
}

/// What is in force on an account now, whatever its strikes say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Enforcement {
    /// Nothing.
    None,
    /// Suspended until then. A suspension past its end stays one until it is
    /// reversed.
    Suspended(DateTime<Utc>),
    /// Taken down.
    Takendown,
}

impl Enforcement {
    /// From a status row's `takendown` and `suspend_until`, at `now`.
    pub fn of(takendown: bool, suspend_until: Option<DateTime<Utc>>, now: DateTime<Utc>) -> Self {
        match suspend_until {
            Some(t) if takendown || t > now => Self::Suspended(t),
            Some(_) | None if takendown => Self::Takendown,
            Some(_) | None => Self::None,
        }
    }

    /// The wire spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Suspended(_) => "suspended",
            Self::Takendown => "takendown",
        }
    }

    /// A suspension's end.
    pub fn expires_at(self) -> Option<DateTime<Utc>> {
        match self {
            Self::Suspended(t) => Some(t),
            Self::None | Self::Takendown => None,
        }
    }
}

/// The strike terms of standing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StrikeTerms {
    /// The stored `active_strike_count` (0 with no row).
    pub count: i64,
    /// The warning threshold (`None`: infinite).
    pub warning: Option<u64>,
    /// The at-risk threshold (`None`: infinite).
    pub at_risk: Option<u64>,
    /// `last_strike_at`.
    pub last_strike_at: Option<DateTime<Utc>>,
}

impl StrikeTerms {
    fn reaches(self, threshold: Option<u64>) -> bool {
        threshold.is_some_and(|t| u64::try_from(self.count).is_ok_and(|c| c >= t))
    }
}

/// The standing of an account whose status row is `row` (`None`: no row),
/// with its strike terms.
pub fn derive(row: Option<&AccountState>, strikes: StrikeTerms, now: DateTime<Utc>) -> Standing {
    let taken = row.is_some_and(|r| r.takendown || r.running_suspension(now).is_some());
    if taken || strikes.reaches(strikes.at_risk) {
        return Standing::AtRisk;
    }
    let muted = row.is_some_and(|r| {
        r.mute_until.is_some_and(|t| t > now) || r.mute_reporting_until.is_some_and(|t| t > now)
    });
    if muted || strikes.reaches(strikes.warning) {
        Standing::Warning
    } else {
        Standing::Good
    }
}

/// `updatedAt`: the later of the row's `updated_at` and
/// `last_strike_at`, else the Unix epoch.
pub fn updated_at(row: Option<&AccountState>, strikes: StrikeTerms) -> DateTime<Utc> {
    [row.map(|r| r.updated_at), strikes.last_strike_at]
        .into_iter()
        .flatten()
        .max()
        .unwrap_or(DateTime::UNIX_EPOCH)
}

/// `did`'s account status row in labeler `labeler_id`'s case space (one
/// standing per labeler), on `conn` (a pool connection for
/// an endpoint, or an event transaction's, under its chain-tip lock).
///
/// # Errors
///
/// A database error.
pub async fn account_state(
    conn: &mut PgConnection,
    labeler_id: i64,
    did: &str,
) -> Result<Option<AccountState>, sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT takendown, suspend_until, mute_until, mute_reporting_until, updated_at
         FROM moderation_subject_status
         WHERE did = $1 AND {} AND labeler_id = $2",
        crate::model::subject::sql::account_status_sql("")
    ))
    .bind(did)
    .bind(labeler_id)
    .fetch_optional(conn)
    .await
}

/// `did`'s strike terms in labeler `labeler_id`: its stored count there and
/// the instance thresholds ([`crate::model::strikes::load_thresholds`]).
///
/// # Errors
///
/// A database error.
pub async fn strike_terms(
    conn: &mut PgConnection,
    labeler_id: i64,
    did: &str,
) -> Result<StrikeTerms, sqlx::Error> {
    let t = crate::model::strikes::load_thresholds(&mut *conn).await?;
    let row = crate::model::strikes::account_strike(&mut *conn, labeler_id, did).await?;
    Ok(StrikeTerms {
        count: row.as_ref().map_or(0, |r| r.active_strike_count),
        warning: t.warning(),
        at_risk: t.at_risk(),
        last_strike_at: row.and_then(|r| r.last_strike_at),
    })
}

/// `did`'s standing in labeler `labeler_id` at `now`.
///
/// # Errors
///
/// A database error.
pub async fn standing(
    conn: &mut PgConnection,
    labeler_id: i64,
    did: &str,
    now: DateTime<Utc>,
) -> Result<Standing, sqlx::Error> {
    let row = account_state(&mut *conn, labeler_id, did).await?;
    let strikes = strike_terms(conn, labeler_id, did).await?;
    Ok(derive(row.as_ref(), strikes, now))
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
            mute_reporting_until: None,
            updated_at: now,
        }
    }

    fn derive(row: Option<&AccountState>, now: DateTime<Utc>) -> Standing {
        super::derive(row, StrikeTerms::default(), now)
    }

    /// `"3:24,6:72,9:Infinity"` (warning 6, at-risk 9),
    /// a reporter mute reads warning, and `updatedAt` takes the last strike.
    #[test]
    fn strikes_and_reporter_mute() {
        let now = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        let terms = |count| StrikeTerms {
            count,
            warning: Some(6),
            at_risk: Some(9),
            last_strike_at: Some(now + TimeDelta::hours(1)),
        };
        assert_eq!(super::derive(None, terms(5), now), Standing::Good);
        assert_eq!(super::derive(None, terms(6), now), Standing::Warning);
        assert_eq!(super::derive(None, terms(9), now), Standing::AtRisk);
        // A negative total (Ozone's unclamped sum)
        // reaches no threshold, as 0 does.
        assert_eq!(super::derive(None, terms(-1), now), Standing::Good);
        assert!(!terms(-1).reaches(Some(1)));
        let mut r = row(false, None, None);
        r.mute_reporting_until = Some(now + TimeDelta::hours(2));
        assert_eq!(derive(Some(&r), now), Standing::Warning);
        r.mute_reporting_until = Some(now - TimeDelta::hours(2));
        assert_eq!(derive(Some(&r), now), Standing::Good);
        assert_eq!(updated_at(Some(&r), terms(1)), now + TimeDelta::hours(1));
        assert_eq!(
            updated_at(None, StrikeTerms::default()),
            DateTime::UNIX_EPOCH
        );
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
