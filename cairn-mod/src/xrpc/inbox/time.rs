//! Inbox time precision.
//!
//! cairn stores microseconds; Ozone serves and compares milliseconds. So
//! every inbox datetime is served truncated to milliseconds ([`serve`]),
//! and every comparison of a stored time with a watermark or a
//! client-supplied time uses the stored value truncated to milliseconds
//! ([`ms`], [`is_read`]; in SQL [`MS_SQL`]). Watermarks are stored truncated,
//! so a served `createdAt` echoed back as `seenAt` compares equal. Stored
//! times compared with each other keep full precision.

use chrono::{DateTime, DurationRound, TimeDelta, Utc};

/// The SQL form of [`ms`] for a column `c`: `date_trunc('milliseconds', c)`.
pub const MS_SQL: &str = "date_trunc('milliseconds', {})";

/// `t` truncated to milliseconds.
pub fn ms(t: DateTime<Utc>) -> DateTime<Utc> {
    t.duration_trunc(TimeDelta::milliseconds(1)).unwrap_or(t)
}

/// `col` truncated to milliseconds, in SQL.
pub fn ms_sql(col: &str) -> String {
    MS_SQL.replace("{}", col)
}

/// A time as the inbox serves it (RFC 3339, milliseconds, `Z`).
pub fn serve(t: DateTime<Utc>) -> String {
    crate::xrpc::compat::time(ms(t))
}

/// Whether a stored time reads as seen under `watermark`: at or before it,
/// at millisecond precision; never with no watermark.
pub fn is_read(stored: DateTime<Utc>, watermark: Option<DateTime<Utc>>) -> bool {
    watermark.is_some_and(|w| ms(stored) <= w)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncation_and_the_read_rule() {
        let t = DateTime::from_timestamp_micros(1_790_000_000_123_456).unwrap();
        let w = DateTime::from_timestamp_micros(1_790_000_000_123_000).unwrap();
        assert_eq!(ms(t), w);
        assert_eq!(serve(t), "2026-09-21T14:13:20.123Z");
        // A µs value equal to the watermark at ms reads read.
        assert!(is_read(t, Some(w)));
        assert!(!is_read(t, Some(w - TimeDelta::milliseconds(1))));
        assert!(!is_read(t, None));
        assert_eq!(
            ms_sql("n.created_at"),
            "date_trunc('milliseconds', n.created_at)"
        );
    }
}
