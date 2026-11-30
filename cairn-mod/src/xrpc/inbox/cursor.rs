//! The inbox's keyset cursors: opaque
//! `<microseconds>::<id>`, carrying the sort value at full stored precision
//! so paging never skips or repeats a row, as every cairn keyset
//! cursor does. A cursor that does not parse is `400 InvalidRequest`
//! ("Invalid cursor", as Ozone's).

use chrono::{DateTime, Utc};

use crate::error::XrpcError;

/// `400 InvalidRequest` ("Invalid cursor").
pub fn invalid() -> XrpcError {
    XrpcError::invalid_request("Invalid cursor")
}

/// The cursor after a row sorted at `t` with id `id`.
pub fn encode(t: DateTime<Utc>, id: i64) -> String {
    format!("{}::{id}", t.timestamp_micros())
}

/// A cursor's sort value and id.
///
/// # Errors
///
/// `400 InvalidRequest` ("Invalid cursor").
pub fn decode(c: &str) -> Result<(DateTime<Utc>, i64), XrpcError> {
    let (t, id) = c.split_once("::").ok_or_else(invalid)?;
    let id: i64 = id.parse().map_err(|_| invalid())?;
    let micros: i64 = t.parse().map_err(|_| invalid())?;
    let t = DateTime::from_timestamp_micros(micros).ok_or_else(invalid)?;
    Ok((t, id))
}

/// The cursor after a row of labeler `labeler` in a merged list
/// (one cursor over the newest-first stream, ties broken by labeler
/// id then row id): [`encode`]'s for the primary's rows, so a deployment
/// with only the primary serves the same cursors as before, else
/// `<microseconds>::<id>::<labeler>`.
pub fn encode_in(t: DateTime<Utc>, labeler: i64, id: i64) -> String {
    if labeler == crate::model::labeler::PRIMARY {
        encode(t, id)
    } else {
        format!("{}::{id}::{labeler}", t.timestamp_micros())
    }
}

/// An [`encode_in`] cursor's sort value, labeler and id.
///
/// # Errors
///
/// `400 InvalidRequest` ("Invalid cursor").
pub fn decode_in(c: &str) -> Result<(DateTime<Utc>, i64, i64), XrpcError> {
    match c.rsplit_once("::") {
        Some((head, labeler)) if head.contains("::") => {
            let labeler: i64 = labeler.parse().map_err(|_| invalid())?;
            if labeler < 1 {
                return Err(invalid());
            }
            let (t, id) = decode(head)?;
            Ok((t, labeler, id))
        }
        _ => {
            let (t, id) = decode(c)?;
            Ok((t, crate::model::labeler::PRIMARY, id))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merged_cursors_carry_the_labeler() {
        let t = DateTime::from_timestamp_micros(1_790_000_000_123_456).unwrap();
        assert_eq!(encode_in(t, 1, 42), encode(t, 42));
        assert_eq!(decode_in(&encode_in(t, 1, 42)).unwrap(), (t, 1, 42));
        assert_eq!(decode_in(&encode_in(t, 2, 42)).unwrap(), (t, 2, 42));
        for bad in ["1::2::x", "1::2::0", "1::x::2", "::1::2", "1::2::3::4"] {
            assert!(decode_in(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn round_trip_at_full_precision_and_refusals() {
        let t = DateTime::from_timestamp_micros(1_790_000_000_123_456).unwrap();
        assert_eq!(decode(&encode(t, 42)).unwrap(), (t, 42));
        for bad in [
            "",
            "x",
            "1::",
            "::1",
            "a::1",
            "1::b",
            "1:2",
            "99999999999999999999::1",
        ] {
            let e = decode(bad).unwrap_err();
            assert_eq!(e.body().error, "InvalidRequest", "{bad}");
            assert_eq!(e.body().message.as_deref(), Some("Invalid cursor"), "{bad}");
        }
    }
}
