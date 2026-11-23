//! The verification record, `app.bsky.graph.verification` `{subject,
//! handle, displayName, createdAt}`, in its issuer's repo: how cairn writes
//! one, and the checks a listed or streamed one must pass before it is kept.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, SecondsFormat, Utc};
use proto_blue::syntax::{AtUri, Datetime, Did, Handle, RecordKey, Tid};
use serde_json::{Value, json};

/// The record's collection.
pub const COLLECTION: &str = "app.bsky.graph.verification";

/// The handle an account has when its handle does not resolve: a
/// verification naming it is refused, as Ozone refuses it.
pub const HANDLE_INVALID: &str = "handle.invalid";

/// A record's fields, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fields {
    /// The verified account.
    pub subject: String,
    /// Its handle at the time of verifying.
    pub handle: String,
    /// Its display name at the time of verifying.
    pub display_name: String,
    /// The record's `createdAt`, as written.
    pub created_at: String,
}

/// A record value's fields when it is a verification record a reader would
/// take (the lexicon's safe parse, as Ozone's listener does): `subject` a
/// DID, `handle` a handle, `displayName` a string, `createdAt` an atproto
/// datetime. `None` for anything else, one without `handle` or
/// `displayName` included.
pub fn parse(value: &Value) -> Option<Fields> {
    let subject = value.get("subject")?.as_str()?;
    let handle = value.get("handle")?.as_str()?;
    let display_name = value.get("displayName")?.as_str()?;
    let created_at = value.get("createdAt")?.as_str()?;
    if Did::new(subject).is_err() || Handle::new(handle).is_err() {
        return None;
    }
    if Datetime::new(created_at).is_err() {
        return None;
    }
    Some(Fields {
        subject: subject.to_owned(),
        handle: handle.to_owned(),
        display_name: display_name.to_owned(),
        created_at: created_at.to_owned(),
    })
}

/// The record's URI in `issuer`'s repo at `rkey`.
pub fn uri(issuer: &str, rkey: &str) -> String {
    format!("at://{issuer}/{COLLECTION}/{rkey}")
}

/// Whether `uri` is a strict AT-URI of a verification record: a DID
/// authority, this collection and a valid record key.
pub fn strict_uri(uri: &str) -> bool {
    let Ok(u) = AtUri::new(uri) else {
        return false;
    };
    Did::new(u.authority()).is_ok()
        && u.collection() == Some(COLLECTION)
        && u.rkey().is_some_and(|k| RecordKey::new(k).is_ok())
}

/// The record cairn writes for a grant: Ozone's fields, `issuer` among
/// them, with `$type`.
pub fn value(issuer: &str, f: &Fields) -> Value {
    json!({
        "$type": COLLECTION,
        "subject": f.subject,
        "handle": f.handle,
        "displayName": f.display_name,
        "createdAt": f.created_at,
        "issuer": issuer,
    })
}

/// Whether a record read back is the one cairn wrote for `f` (a grant
/// retried after a lost answer).
pub fn same(read: &Value, issuer: &str, f: &Fields) -> bool {
    parse(read).is_some_and(|r| r == *f)
        && read
            .get("issuer")
            .and_then(Value::as_str)
            .is_none_or(|i| i == issuer)
}

/// A time as the verification rows store it: RFC 3339, UTC, milliseconds
/// (Ozone's `currentDatetimeString`).
pub fn time_string(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// A fresh TID for a grant's record key: the time now in microseconds, one
/// clock id per process, never the same twice in a process.
pub fn next_tid() -> String {
    static LAST: AtomicU64 = AtomicU64::new(0);
    static CLOCK: OnceLock<u16> = OnceLock::new();
    let clock = *CLOCK.get_or_init(|| {
        let b = proto_blue::crypto::random_bytes(2);
        u16::from_le_bytes([b[0], b[1]]) & 0x3FF
    });
    let now = u64::try_from(Utc::now().timestamp_micros()).unwrap_or(0);
    let mut prev = LAST.load(Ordering::Relaxed);
    loop {
        let t = now.max(prev + 1);
        match LAST.compare_exchange_weak(prev, t, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return Tid::from_timestamp(t, clock).into_inner(),
            Err(p) => prev = p,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> Value {
        json!({"$type": COLLECTION, "subject": "did:plc:szaaaaaaaaaaaaaaaaaaaaaa",
               "handle": "s.test", "displayName": "S", "createdAt": "2026-11-15T00:00:00.000Z"})
    }

    #[test]
    fn a_record_without_its_fields_or_with_bad_ones_is_not_taken() {
        assert!(parse(&record()).is_some());
        for (k, bad) in [
            ("handle", Value::Null),
            ("displayName", Value::Null),
            ("subject", json!("not a did")),
            ("handle", json!("not a handle!")),
            ("createdAt", json!("yesterday")),
        ] {
            let mut v = record();
            if bad.is_null() {
                v.as_object_mut().unwrap().remove(k);
            } else {
                v[k] = bad;
            }
            assert!(parse(&v).is_none(), "{k}");
        }
    }

    #[test]
    fn uris_and_tids() {
        let tid = next_tid();
        assert!(Tid::is_valid(&tid));
        assert_ne!(tid, next_tid(), "never the same twice");
        let u = uri("did:plc:vzaaaaaaaaaaaaaaaaaaaaaa", &tid);
        assert!(strict_uri(&u));
        assert!(!strict_uri(
            "at://did:plc:vzaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/3k"
        ));
        assert!(!strict_uri(
            "at://handle.test/app.bsky.graph.verification/3k"
        ));
        let f = parse(&record()).unwrap();
        assert!(same(
            &value("did:plc:vzaaaaaaaaaaaaaaaaaaaaaa", &f),
            "did:plc:vzaaaaaaaaaaaaaaaaaaaaaa",
            &f
        ));
    }
}
