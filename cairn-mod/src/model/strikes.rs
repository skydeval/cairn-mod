//! Strikes: the configured suspension thresholds
//! (`[strikes] suspension`, P12), read by standing and by cairn's UI, and the
//! per-DID `account_strike` recompute.

use std::collections::BTreeMap;

/// One threshold's suspension: whole hours, or permanent (`Infinity`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hours {
    /// A suspension of this many hours.
    Finite(u32),
    /// A permanent takedown.
    Infinite,
}

/// Ozone's `NEXT_PUBLIC_STRIKE_SUSPENSION_CONFIG`
/// (`ozone/config/strike-suspension.ts`): `count:hours` pairs separated by
/// commas, a map keyed by count (a repeated count keeps its last hours).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Thresholds {
    raw: String,
    tiers: BTreeMap<u64, Hours>,
}

/// JavaScript's `Number.MAX_SAFE_INTEGER`.
const MAX_SAFE: u64 = (1 << 53) - 1;

impl Thresholds {
    /// Parse the configured value. Empty (or blank) is no thresholds.
    ///
    /// # Errors
    ///
    /// A pair that is not `count:hours`, a count that is not a positive safe
    /// integer, or hours that are not a positive whole number or `Infinity`
    /// (cairn requires whole hours: each becomes an integer
    /// `durationInHours`).
    pub fn parse(value: &str) -> Result<Self, String> {
        let mut tiers = BTreeMap::new();
        if !value.trim().is_empty() {
            for pair in value.split(',') {
                let parts: Vec<&str> = pair.split(':').map(str::trim).collect();
                let bad = || format!("invalid entry {pair:?}: expected count:hours");
                let [count, hours] = parts.as_slice() else {
                    return Err(bad());
                };
                let count: u64 = count
                    .parse()
                    .ok()
                    .filter(|c| *c > 0 && *c <= MAX_SAFE)
                    .ok_or_else(bad)?;
                let hours = if *hours == "Infinity" {
                    Hours::Infinite
                } else {
                    Hours::Finite(hours.parse().ok().filter(|h| *h > 0).ok_or_else(bad)?)
                };
                tiers.insert(count, hours);
            }
        }
        Ok(Self {
            raw: value.to_owned(),
            tiers,
        })
    }

    /// The configured text.
    pub fn raw(&self) -> &str {
        &self.raw
    }

    /// The tiers, by count ascending.
    pub fn tiers(&self) -> impl Iterator<Item = (u64, Hours)> + '_ {
        self.tiers.iter().map(|(c, h)| (*c, *h))
    }

    fn nth(&self, n: usize) -> Option<u64> {
        self.tiers.keys().nth(n).copied()
    }

    /// The warning threshold: the second distinct count (`None` is
    /// infinite; ).
    pub fn warning(&self) -> Option<u64> {
        self.nth(1)
    }

    /// The at-risk threshold: the third distinct count.
    pub fn at_risk(&self) -> Option<u64> {
        self.nth(2)
    }

    /// The highest tier at or below `count` (the suspension that applies at
    /// that many active strikes), if any.
    pub fn tier_at(&self, count: i64) -> Option<(u64, Hours)> {
        let c = u64::try_from(count).ok()?;
        self.tiers.range(..=c).next_back().map(|(c, h)| (*c, *h))
    }
}

/// The `service_state` key serve writes the configured value to at start,
/// so every writer of an event (the request paths, the workers, the CLI)
/// judges standing on the same thresholds.
pub const THRESHOLDS_KEY: &str = "strike_suspension";

/// Persist `t` as the instance's thresholds.
///
/// # Errors
///
/// A database error.
pub async fn store_thresholds(pool: &sqlx::PgPool, t: &Thresholds) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO service_state (key, value, updated_at)
         VALUES ($1, to_jsonb($2::text), clock_timestamp())
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at",
    )
    .bind(THRESHOLDS_KEY)
    .bind(t.raw())
    .execute(pool)
    .await?;
    Ok(())
}

/// The instance's thresholds as serve stored them (none when never stored
/// or unparseable, which a stored value never is).
///
/// # Errors
///
/// A database error.
pub async fn load_thresholds(conn: &mut sqlx::PgConnection) -> Result<Thresholds, sqlx::Error> {
    let raw: Option<String> =
        sqlx::query_scalar("SELECT value #>> '{}' FROM service_state WHERE key = $1")
            .bind(THRESHOLDS_KEY)
            .fetch_optional(conn)
            .await?
            .flatten();
    Ok(raw
        .and_then(|r| Thresholds::parse(&r).ok())
        .unwrap_or_default())
}

/// `account_strike`'s row for one DID.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct AccountStrike {
    /// The first strike event's time.
    pub first_strike_at: Option<chrono::DateTime<chrono::Utc>>,
    /// The last strike event's time.
    pub last_strike_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Active strikes (as of the last recompute).
    pub active_strike_count: i64,
    /// All strikes.
    pub total_strike_count: i64,
}

/// `did`'s `account_strike` row in labeler `labeler_id`'s case space (one
/// standing per labeler, ,), if any.
///
/// # Errors
///
/// A database error.
pub async fn account_strike(
    conn: &mut sqlx::PgConnection,
    labeler_id: i64,
    did: &str,
) -> Result<Option<AccountStrike>, sqlx::Error> {
    sqlx::query_as(
        "SELECT first_strike_at, last_strike_at, active_strike_count, total_strike_count
         FROM account_strike WHERE labeler_id = $2 AND did = $1",
    )
    .bind(did)
    .bind(labeler_id)
    .fetch_optional(conn)
    .await
}

/// The recompute in labeler
/// `labeler_id`'s case space: over every event of that labeler on `did`
/// (record and account subjects pooled) with a non-zero `strike_count`, the
/// total, the active sum (no expiry, or one later than `now`, the caller's
/// one clock read), and the first and last times, summed in `bigint`;
/// upserted on `(labeler_id, did)`. With no such event nothing is written.
///
/// The upsert is an update, else an insert, in one statement: no uniqueness
/// key is named as a conflict target, since the key gains `labeler_id`
/// and differs before and after the contract step.
///
/// # Errors
///
/// A database error, which fails the caller's transaction.
pub async fn recompute(
    conn: &mut sqlx::PgConnection,
    labeler_id: i64,
    did: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "WITH agg AS (
             SELECT min(created_at) AS first_at, max(created_at) AS last_at,
                    coalesce(sum(strike_count::bigint)
                             FILTER (WHERE strike_expires_at IS NULL
                                        OR strike_expires_at > $2), 0) AS active,
                    coalesce(sum(strike_count::bigint), 0) AS total
             FROM moderation_event
             WHERE labeler_id = $3 AND subject_did = $1 AND strike_count <> 0
             HAVING count(*) > 0
         ), upd AS (
             UPDATE account_strike a SET
                 first_strike_at = agg.first_at,
                 last_strike_at = agg.last_at,
                 active_strike_count = agg.active,
                 total_strike_count = agg.total
             FROM agg
             WHERE a.labeler_id = $3 AND a.did = $1
             RETURNING 1
         )
         INSERT INTO account_strike
             (labeler_id, did, first_strike_at, last_strike_at, active_strike_count,
              total_strike_count)
         SELECT $3, $1, first_at, last_at, active, total FROM agg
         WHERE NOT EXISTS (SELECT 1 FROM upd)
         ON CONFLICT DO NOTHING",
    )
    .bind(did)
    .bind(now)
    .bind(labeler_id)
    .execute(conn)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_thresholds_table() {
        let t = Thresholds::parse("1:24,4:72,5:Infinity").unwrap();
        assert_eq!((t.warning(), t.at_risk()), (Some(4), Some(5)));
        assert_eq!(t.tier_at(4), Some((4, Hours::Finite(72))));
        assert_eq!(t.tier_at(9), Some((5, Hours::Infinite)));
        assert_eq!(t.tier_at(0), None);
        let t = Thresholds::parse(" 3 : 24 , 6:72, 3:48").unwrap();
        assert_eq!(
            t.tiers().collect::<Vec<_>>(),
            [(3, Hours::Finite(48)), (6, Hours::Finite(72))],
            "a repeated count keeps its last hours"
        );
        assert_eq!((t.warning(), t.at_risk()), (Some(6), None));
        for empty in ["", "  "] {
            let t = Thresholds::parse(empty).unwrap();
            assert_eq!((t.warning(), t.at_risk()), (None, None));
        }
        for bad in [
            "1:1.5",
            "1:0",
            "1:-2",
            "0:24",
            "-1:24",
            "1.5:24",
            "x",
            "1:24,",
            "1:2:3",
            "1:inf",
            "1:24,junk",
            "9007199254740992:1",
        ] {
            assert!(Thresholds::parse(bad).is_err(), "{bad}");
        }
    }
}
