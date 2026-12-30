//! The award records in their issuer's repo: how cairn writes one, and the
//! checks a listed or streamed one must pass before it is kept.
//!
//! - **The default badge** (`verified`) is the stock verification record,
//!   `app.bsky.graph.verification` `{subject, handle, displayName,
//!   createdAt}`.
//! - **Any other badge** prism defines is an
//!   `app.nearhorizon.verification.badge` record `{subject, badge, handle,
//!   displayName, createdAt}` at a TID rkey, every field required, `badge`
//!   the badge's id (at most [`BADGE_ID_MAX`] bytes, none of the characters
//!   prism refuses: [`badge_id_ok`]). Its shape is built in
//!   one place, [`badge_value`].
//!
//! Both name the subject's handle and display name as they are when the
//! record is written (an empty display name when the profile has none); a
//! reader counts the record only while they still match.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, SecondsFormat, Utc};
use proto_blue::syntax::{AtUri, Datetime, Did, Handle, RecordKey, Tid};
use serde_json::{Value, json};

/// The stock verification record's collection (the default badge).
pub const COLLECTION: &str = "app.bsky.graph.verification";

/// The badge record's collection (every badge but the default one).
pub const BADGE_COLLECTION: &str = "app.nearhorizon.verification.badge";

/// Both collections cairn indexes and writes.
pub const COLLECTIONS: [&str; 2] = [COLLECTION, BADGE_COLLECTION];

/// The default badge's id: written as a stock verification record.
pub const DEFAULT_BADGE: &str = "verified";

/// The longest badge id the lexicon takes, in bytes.
pub const BADGE_ID_MAX: usize = 64;

/// The longest display name an indexed record may carry, in bytes: well
/// over what a profile holds (640), so no record cairn writes is near it.
pub const DISPLAY_NAME_MAX: usize = 4096;

/// The longest CID an indexed record may have, in bytes.
pub const CID_MAX: usize = 256;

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
    /// The badge id of a badge record; `None` for a stock verification
    /// record (the default badge).
    pub badge: Option<String>,
}

impl Fields {
    /// The collection the record is in.
    pub fn collection(&self) -> &'static str {
        if self.badge.is_some() {
            BADGE_COLLECTION
        } else {
            COLLECTION
        }
    }

    /// The badge the record awards (the default one for a stock record).
    pub fn badge_id(&self) -> &str {
        self.badge.as_deref().unwrap_or(DEFAULT_BADGE)
    }
}

/// Whether `id` is a badge id prism takes: not empty, at most
/// [`BADGE_ID_MAX`] bytes, and no whitespace, control character, `|`, `,`
/// or `=`.
pub fn badge_id_ok(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= BADGE_ID_MAX
        && !id
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '|' | ',' | '='))
}

/// Whether `cid` can be stored as a record's CID: printable ASCII, not
/// empty, at most [`CID_MAX`] bytes.
pub fn cid_ok(cid: &str) -> bool {
    !cid.is_empty() && cid.len() <= CID_MAX && cid.bytes().all(|b| b.is_ascii_graphic())
}

/// The `badge` a grant of badge `id` writes: `None` (a stock record) for
/// the default badge.
pub fn badge_field(id: &str) -> Option<String> {
    (id != DEFAULT_BADGE).then(|| id.to_owned())
}

/// A record value's fields when it is a record of `collection` a reader
/// would take (the lexicon's safe parse, as Ozone's listener does):
/// `subject` a DID, `handle` a handle, `displayName` a string of at most
/// [`DISPLAY_NAME_MAX`] bytes without U+0000 (which the database cannot
/// store), `createdAt` an atproto datetime, and for a badge record `badge` a badge id. `None`
/// for anything else, one without `handle` or `displayName` included, and
/// for a collection that is neither.
pub fn parse(collection: &str, value: &Value) -> Option<Fields> {
    let badge = match collection {
        COLLECTION => None,
        BADGE_COLLECTION => {
            let b = value.get("badge")?.as_str()?;
            if !badge_id_ok(b) {
                return None;
            }
            Some(b.to_owned())
        }
        _ => return None,
    };
    let subject = value.get("subject")?.as_str()?;
    let handle = value.get("handle")?.as_str()?;
    let display_name = value.get("displayName")?.as_str()?;
    let created_at = value.get("createdAt")?.as_str()?;
    if display_name.len() > DISPLAY_NAME_MAX || display_name.contains('\0') {
        return None;
    }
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
        badge,
    })
}

/// A stock verification record's URI in `issuer`'s repo at `rkey`.
pub fn uri(issuer: &str, rkey: &str) -> String {
    uri_in(issuer, COLLECTION, rkey)
}

/// A record's URI in `issuer`'s repo, in `collection`, at `rkey`.
pub fn uri_in(issuer: &str, collection: &str, rkey: &str) -> String {
    format!("at://{issuer}/{collection}/{rkey}")
}

/// Whether `uri` is a strict AT-URI of an award record: a DID authority,
/// one of [`COLLECTIONS`] and a valid record key.
pub fn strict_uri(uri: &str) -> bool {
    let Ok(u) = AtUri::new(uri) else {
        return false;
    };
    Did::new(u.authority()).is_ok()
        && u.collection().is_some_and(|c| COLLECTIONS.contains(&c))
        && u.rkey().is_some_and(|k| RecordKey::new(k).is_ok())
}

/// The badge record for `f` (whose `badge` is set): the lexicon's fields,
/// all required, `displayName` written even when empty.
pub fn badge_value(f: &Fields, badge: &str) -> Value {
    json!({
        "$type": BADGE_COLLECTION,
        "subject": f.subject,
        "badge": badge,
        "handle": f.handle,
        "displayName": f.display_name,
        "createdAt": f.created_at,
    })
}

/// The record cairn writes for a grant: for the default badge Ozone's
/// fields, `issuer` among them, with `$type`; for any other the badge
/// record ([`badge_value`]).
pub fn value(issuer: &str, f: &Fields) -> Value {
    match &f.badge {
        Some(b) => badge_value(f, b),
        None => json!({
            "$type": COLLECTION,
            "subject": f.subject,
            "handle": f.handle,
            "displayName": f.display_name,
            "createdAt": f.created_at,
            "issuer": issuer,
        }),
    }
}

/// Whether a record read back is the one cairn wrote for `f` (a grant
/// retried after a lost answer).
pub fn same(read: &Value, issuer: &str, f: &Fields) -> bool {
    parse(f.collection(), read).is_some_and(|r| r == *f)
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
        assert!(parse(COLLECTION, &record()).is_some());
        for (k, bad) in [
            ("handle", Value::Null),
            ("displayName", Value::Null),
            ("subject", json!("not a did")),
            ("handle", json!("not a handle!")),
            ("createdAt", json!("yesterday")),
            ("displayName", json!("S\0")),
            ("displayName", json!("S".repeat(DISPLAY_NAME_MAX + 1))),
        ] {
            let mut v = record();
            if bad.is_null() {
                v.as_object_mut().unwrap().remove(k);
            } else {
                v[k] = bad;
            }
            assert!(parse(COLLECTION, &v).is_none(), "{k}");
        }
        assert!(parse("app.bsky.feed.post", &record()).is_none());
    }

    /// The badge record has the lexicon's fields, all of them, an empty
    /// display name written as one; a badge id over 64 bytes, or none, is
    /// not taken.
    #[test]
    fn the_badge_record_has_every_field_and_a_bounded_id() {
        let f = Fields {
            subject: "did:plc:szaaaaaaaaaaaaaaaaaaaaaa".into(),
            handle: "s.test".into(),
            display_name: String::new(),
            created_at: "2026-11-23T00:00:00.000Z".into(),
            badge: badge_field("founder"),
        };
        assert_eq!(f.collection(), BADGE_COLLECTION);
        let v = value("did:plc:vzaaaaaaaaaaaaaaaaaaaaaa", &f);
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "$type",
                "badge",
                "createdAt",
                "displayName",
                "handle",
                "subject"
            ]
        );
        assert_eq!(v["$type"], BADGE_COLLECTION);
        assert_eq!(v["badge"], "founder");
        assert_eq!(v["displayName"], "", "written, not left out");
        assert_eq!(parse(BADGE_COLLECTION, &v), Some(f.clone()));
        assert!(same(&v, "did:plc:vzaaaaaaaaaaaaaaaaaaaaaa", &f));
        assert!(parse(COLLECTION, &v).is_some_and(|s| s.badge.is_none()));
        let mut long = v.clone();
        long["badge"] = json!("b".repeat(BADGE_ID_MAX + 1));
        assert!(parse(BADGE_COLLECTION, &long).is_none());
        long["badge"] = json!("b".repeat(BADGE_ID_MAX));
        assert!(parse(BADGE_COLLECTION, &long).is_some());
        for bad in ["a b", "a\tb", "a|b", "a,b", "a=b", "a\0b"] {
            assert!(!badge_id_ok(bad), "{bad:?}");
        }
        assert!(badge_id_ok("early-supporter_2026.x"));
        let mut none = v;
        none.as_object_mut().unwrap().remove("badge");
        assert!(parse(BADGE_COLLECTION, &none).is_none());
        assert_eq!(badge_field(DEFAULT_BADGE), None, "the default is stock");
    }

    #[test]
    fn a_cid_is_bounded_and_printable() {
        assert!(cid_ok("bafyreiverificationcid"));
        for bad in ["", "bafy\0", "bafy rei"] {
            assert!(!cid_ok(bad), "{bad:?}");
        }
        assert!(!cid_ok(&"b".repeat(CID_MAX + 1)));
    }

    #[test]
    fn uris_and_tids() {
        let tid = next_tid();
        assert!(Tid::is_valid(&tid));
        assert_ne!(tid, next_tid(), "never the same twice");
        let u = uri("did:plc:vzaaaaaaaaaaaaaaaaaaaaaa", &tid);
        assert!(strict_uri(&u));
        assert!(strict_uri(&uri_in(
            "did:plc:vzaaaaaaaaaaaaaaaaaaaaaa",
            BADGE_COLLECTION,
            &tid
        )));
        assert!(!strict_uri(
            "at://did:plc:vzaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/3k"
        ));
        assert!(!strict_uri(
            "at://handle.test/app.bsky.graph.verification/3k"
        ));
        let f = parse(COLLECTION, &record()).unwrap();
        assert!(same(
            &value("did:plc:vzaaaaaaaaaaaaaaaaaaaaaa", &f),
            "did:plc:vzaaaaaaaaaaaaaaaaaaaaaa",
            &f
        ));
    }
}
