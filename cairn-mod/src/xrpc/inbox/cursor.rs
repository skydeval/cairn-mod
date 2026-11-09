//! The inbox's keyset cursors: opaque
//! `<microseconds>::<id>`, carrying the sort value at full stored precision
//! so paging never skips or repeats a row, as every cairn keyset
//! cursor does. A cursor that does not parse is `400 InvalidRequest`
//! ("Invalid cursor", ).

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

#[cfg(test)]
mod tests {
    use super::*;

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
