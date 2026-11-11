//! `refreshStats` as a service function,
//! callable without an XRPC caller (the scripted restore replay calls it
//! in-process; gap recorded on ).
//!
//! `startDate` and `endDate` are each a `YYYY-MM-DD` date or an RFC 3339
//! datetime, taken as its UTC date (both stated divergences from Ozone's raw
//! `new Date()` loop). An `endDate` after today on the database clock is
//! refused; start after end computes nothing; more than [`MAX_DAYS`] days is
//! refused. Each date, in order, is one forced computation with its own
//! snapshot; the call is not atomic across dates. A refresh never sets the
//! `finalized` mark.

use chrono::{DateTime, NaiveDate, TimeDelta, Utc};
use sqlx::PgPool;

use super::compute::{Mode, compute_date};
use crate::error::{Error, XrpcError};

/// The most days one refresh computes (a stated tightening).
pub const MAX_DAYS: i64 = 100;

/// A `startDate` / `endDate` value's UTC date.
///
/// # Errors
///
/// Neither a `YYYY-MM-DD` date nor an RFC 3339 datetime: `400`.
pub fn parse_date(field: &str, v: &str) -> Result<NaiveDate, XrpcError> {
    if let Ok(d) = NaiveDate::parse_from_str(v, "%Y-%m-%d")
        && v.len() == 10
    {
        return Ok(d);
    }
    DateTime::parse_from_rfc3339(v)
        .map(|t| t.with_timezone(&Utc).date_naive())
        .map_err(|_| XrpcError::invalid_request(format!("{field} must be a date or a datetime")))
}

/// What a refresh did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Refreshed {
    /// The dates computed, in order.
    pub dates: Vec<NaiveDate>,
    /// Rows written.
    pub written: u64,
}

/// Recompute labeler `labeler_id`'s `start..=end`, only
/// `queue_ids`' groups when non-empty (de-duplicated).
///
/// # Errors
///
/// `400 InvalidRequest` for a future `end` or a range over [`MAX_DAYS`];
/// a database error (dates before it stay written).
pub async fn refresh(
    pool: &PgPool,
    labeler_id: i64,
    start: NaiveDate,
    end: NaiveDate,
    queue_ids: &[i32],
) -> Result<Refreshed, Error> {
    let today = super::read::today(pool).await?;
    if end > today {
        return Err(
            XrpcError::invalid_request("Cannot refresh statistics for future dates").into(),
        );
    }
    let mut out = Refreshed::default();
    if start > end {
        return Ok(out);
    }
    if (end - start).num_days() + 1 > MAX_DAYS {
        return Err(XrpcError::invalid_request(format!(
            "A refresh covers at most {MAX_DAYS} days"
        ))
        .into());
    }
    let mut ids = queue_ids.to_vec();
    ids.sort_unstable();
    ids.dedup();
    let mode = Mode::Refresh { queue_ids: ids };
    let mut d = start;
    while d <= end {
        let o = compute_date(pool, labeler_id, d, &mode).await?;
        out.written += o.written;
        out.dates.push(d);
        d += TimeDelta::days(1);
    }
    Ok(out)
}
