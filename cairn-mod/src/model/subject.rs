//! Subjects: accounts `(did, '')` and moderable records
//! `(did, collection/rkey)`.
//!
//! Status is keyed by URI, never by CID. A record's collection must be one of
//! the **moderable collections**: `tools.kryphocron.feed.postPrivate`,
//! guarded by `Tier::from_nsid` returning `Private`, and every
//! `app.bsky.*` collection (posts, profiles, lists, feeds,
//! starter packs, likes, follows and the rest). Anything else,
//! `tools.kryphocron.feed.postPublic`, other `tools.kryphocron.*` records,
//! `chat.bsky.*` and every `app.nearhorizon.*` record included, is
//! `400 UnknownCollection`. A public subject is accepted on every path in
//! every mode; only a private post's admission depends on the mode
//! ([`crate::model::scope`]).

use kryphocron_lexicons::Tier;
use proto_blue::syntax::{AtUri, Did, Nsid};

use crate::error::XrpcError;

/// The one moderable kryphocron collection.
pub const POST_PRIVATE: &str = "tools.kryphocron.feed.postPrivate";

/// The prefix of every moderable public collection.
pub const PUBLIC_PREFIX: &str = "app.bsky.";

/// The public collections apps offer reports on: the queue picker's
/// choices, and the list a labeler without a twin declares. Every other
/// `app.bsky.*` collection is moderable too ([`moderable_collection`]).
pub const PUBLIC_MODERABLE: [&str; 5] = [
    "app.bsky.feed.post",
    "app.bsky.actor.profile",
    "app.bsky.feed.generator",
    "app.bsky.graph.list",
    "app.bsky.graph.starterpack",
];

/// The tier of a moderable collection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CollectionTier {
    /// `tools.kryphocron.feed.postPrivate`.
    Private,
    /// An `app.bsky.*` collection.
    Public,
}

/// Why a subject was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SubjectError {
    /// Not a DID.
    #[error("invalid DID")]
    InvalidDid,
    /// Not a usable record AT-URI.
    #[error("invalid record URI: {0}")]
    InvalidUri(&'static str),
    /// A collection outside the moderable collections.
    #[error("unknown collection")]
    UnknownCollection,
}

impl From<SubjectError> for XrpcError {
    fn from(e: SubjectError) -> Self {
        match e {
            SubjectError::UnknownCollection => {
                XrpcError::bad_request("UnknownCollection", "this collection is not moderated here")
            }
            other => XrpcError::invalid_request(other.to_string()),
        }
    }
}

/// Classify a collection NSID against the moderable collections.
///
/// # Errors
///
/// [`SubjectError::UnknownCollection`] for anything not moderable.
pub fn moderable_collection(nsid: &str) -> Result<CollectionTier, SubjectError> {
    if nsid == POST_PRIVATE {
        // Guard: the substrate's registry must agree the collection is
        // private-tier.
        let parsed = Nsid::new(nsid).map_err(|_| SubjectError::UnknownCollection)?;
        return match Tier::from_nsid(&parsed) {
            Ok(Tier::Private) => Ok(CollectionTier::Private),
            _ => Err(SubjectError::UnknownCollection),
        };
    }
    if nsid.starts_with(PUBLIC_PREFIX) && Nsid::new(nsid).is_ok() {
        Ok(CollectionTier::Public)
    } else {
        Err(SubjectError::UnknownCollection)
    }
}

/// The longest DID [`did_in_subject_bound`] admits: `did:web:`, a 253-byte
/// host name, `%3A` and a 5-digit port.
pub const SUBJECT_DID_MAX: usize = 269;

/// Whether `did` is one atproto resolves, so a key holding it is sized for
/// it: `did:plc:` and 24 characters of `[a-z2-7]`, or `did:web:` and a
/// host name of at most 253 bytes (`.`-separated labels of 1 to 63
/// characters of `[A-Za-z0-9-]`), optionally followed by `%3A` and 1 to 5
/// digits, with no other `%` and no further `:`.
pub fn did_in_subject_bound(did: &str) -> bool {
    if did.len() > SUBJECT_DID_MAX {
        return false;
    }
    if let Some(id) = did.strip_prefix("did:plc:") {
        return id.len() == 24 && id.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'));
    }
    let Some(rest) = did.strip_prefix("did:web:") else {
        return false;
    };
    let (host, port) = match rest.split_once("%3A") {
        Some((h, p)) => (h, Some(p)),
        None => (rest, None),
    };
    let label_ok = |l: &str| {
        (1..=63).contains(&l.len()) && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    let port_ok =
        port.is_none_or(|p| (1..=5).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()));
    !host.is_empty() && host.len() <= 253 && host.split('.').all(label_ok) && port_ok
}

/// A record subject's collection and key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RecordPath {
    collection: String,
    rkey: String,
    tier: CollectionTier,
}

impl RecordPath {
    /// The collection NSID.
    pub fn collection(&self) -> &str {
        &self.collection
    }

    /// The record key.
    pub fn rkey(&self) -> &str {
        &self.rkey
    }

    /// The collection's tier.
    pub fn tier(&self) -> CollectionTier {
        self.tier
    }
}

/// A moderation subject.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Subject {
    did: String,
    record: Option<RecordPath>,
}

impl Subject {
    /// An account subject (`com.atproto.admin.defs#repoRef`).
    ///
    /// # Errors
    ///
    /// `did` is not a DID.
    pub fn account(did: &str) -> Result<Self, SubjectError> {
        let did = Did::new(did).map_err(|_| SubjectError::InvalidDid)?;
        Ok(Self {
            did: did.as_str().to_owned(),
            record: None,
        })
    }

    /// A record subject from its AT-URI (`com.atproto.repo.strongRef.uri`).
    /// The authority must be a DID, and the collection moderable.
    ///
    /// # Errors
    ///
    /// Not a record AT-URI with a DID authority, or
    /// [`SubjectError::UnknownCollection`].
    pub fn record(uri: &str) -> Result<Self, SubjectError> {
        let parsed = AtUri::new(uri).map_err(|_| SubjectError::InvalidUri("not an AT-URI"))?;
        if parsed.fragment().is_some() {
            return Err(SubjectError::InvalidUri("the URI has a fragment"));
        }
        let did = Did::new(parsed.authority())
            .map_err(|_| SubjectError::InvalidUri("the authority is not a DID"))?;
        let (Some(collection), Some(rkey)) = (parsed.collection(), parsed.rkey()) else {
            return Err(SubjectError::InvalidUri("not a record URI"));
        };
        let tier = moderable_collection(collection)?;
        Ok(Self {
            did: did.as_str().to_owned(),
            record: Some(RecordPath {
                collection: collection.to_owned(),
                rkey: rkey.to_owned(),
                tier,
            }),
        })
    }

    /// The subject's DID (the account, or the record's author).
    pub fn did(&self) -> &str {
        &self.did
    }

    /// The record part, for a record subject.
    pub fn record_path(&self) -> Option<&RecordPath> {
        self.record.as_ref()
    }

    /// Whether this is a record subject.
    pub fn is_record(&self) -> bool {
        self.record.is_some()
    }

    /// The status key's second part: `''` for an account, else
    /// `collection/rkey`.
    pub fn status_path(&self) -> String {
        self.record
            .as_ref()
            .map_or_else(String::new, |r| format!("{}/{}", r.collection, r.rkey))
    }

    /// The record's AT-URI, for a record subject.
    pub fn uri(&self) -> Option<String> {
        self.record
            .as_ref()
            .map(|r| format!("at://{}/{}/{}", self.did, r.collection, r.rkey))
    }

    /// The label subject: the record URI, else the DID.
    pub fn label_uri(&self) -> String {
        self.uri().unwrap_or_else(|| self.did.clone())
    }

    /// Whether this is a `tools.kryphocron.feed.postPrivate` record.
    pub fn is_private_post(&self) -> bool {
        self.record
            .as_ref()
            .is_some_and(|r| r.tier == CollectionTier::Private)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DID: &str = "did:plc:examplerecordsaaaaaaaaaa";

    #[test]
    fn the_subject_did_bound_is_what_atproto_resolves() {
        let host = format!("{}.example", "a".repeat(63));
        for ok in [
            DID,
            "did:web:pds.example",
            "did:web:PDS.Example",
            "did:web:localhost%3A8443",
            &format!("did:web:{host}"),
        ] {
            assert!(did_in_subject_bound(ok), "{ok}");
        }
        let long_label = format!("did:web:{}.example", "a".repeat(64));
        let long_host = format!("did:web:{}", vec!["a".repeat(63); 5].join("."));
        for bad in [
            "did:plc:short",
            "did:plc:Z72I7HDYNMK6R22Z27H6TVUR",
            "did:plc:z72i7hdynmk6r22z27h6tvu1",
            "did:web:ex%61mple.com",
            "did:web:pds.example%2Fpath",
            "did:web:pds.example:path",
            "did:web:pds_x.example",
            "did:web:pds.example%3A123456",
            "did:web:",
            "did:web:a..example",
            "did:key:zQ3sh",
            "did:example:123",
            long_label.as_str(),
            long_host.as_str(),
        ] {
            assert!(!did_in_subject_bound(bad), "{bad}");
        }
    }

    #[test]
    fn account_subject() {
        let s = Subject::account(DID).unwrap();
        assert!(!s.is_record());
        assert_eq!(s.status_path(), "");
        assert_eq!(s.uri(), None);
        assert_eq!(s.label_uri(), DID);
        assert_eq!(Subject::account("bsky.app"), Err(SubjectError::InvalidDid));
    }

    #[test]
    fn moderable_record_subjects() {
        let s = Subject::record(&format!("at://{DID}/{POST_PRIVATE}/3kabc")).unwrap();
        assert!(s.is_private_post());
        assert_eq!(s.did(), DID);
        assert_eq!(s.status_path(), format!("{POST_PRIVATE}/3kabc"));
        assert_eq!(s.uri().unwrap(), format!("at://{DID}/{POST_PRIVATE}/3kabc"));
        // Every `app.bsky.*` collection is moderable.
        for collection in PUBLIC_MODERABLE.into_iter().chain([
            "app.bsky.feed.like",
            "app.bsky.feed.repost",
            "app.bsky.graph.follow",
            "app.bsky.graph.block",
            "app.bsky.graph.listitem",
            "app.bsky.feed.threadgate",
            "app.bsky.labeler.service",
        ]) {
            let s = Subject::record(&format!("at://{DID}/{collection}/self")).unwrap();
            assert_eq!(s.record_path().unwrap().tier(), CollectionTier::Public);
            assert!(!s.is_private_post());
        }
    }

    #[test]
    fn non_moderable_collections_are_unknown_collection() {
        for nsid in [
            "tools.kryphocron.feed.postPublic",
            "tools.kryphocron.feed.like",
            "tools.kryphocron.feed.repost",
            "tools.kryphocron.feed.threadgate",
            "tools.kryphocron.graph.block",
            "tools.kryphocron.graph.mute",
            "tools.kryphocron.policy.audience",
            "app.nearhorizon.feed.post",
            "app.nearhorizon.actor.profile",
            "chat.bsky.convo.message",
            "app.bskyx.feed.post",
            "com.example.thing",
        ] {
            assert_eq!(
                moderable_collection(nsid),
                Err(SubjectError::UnknownCollection),
                "{nsid}"
            );
            assert_eq!(
                Subject::record(&format!("at://{DID}/{nsid}/3kabc")),
                Err(SubjectError::UnknownCollection),
                "{nsid}"
            );
        }
        let e: XrpcError = SubjectError::UnknownCollection.into();
        assert_eq!(e.status().as_u16(), 400);
        assert_eq!(e.body().error, "UnknownCollection");
    }

    #[test]
    fn the_tier_guard_agrees_with_the_registry() {
        // The guard is live: the substrate classifies postPrivate as
        // private and postPublic as public.
        let private = Nsid::new(POST_PRIVATE).unwrap();
        assert!(matches!(Tier::from_nsid(&private), Ok(Tier::Private)));
        let public = Nsid::new("tools.kryphocron.feed.postPublic").unwrap();
        assert!(matches!(Tier::from_nsid(&public), Ok(Tier::Public)));
    }

    #[test]
    fn malformed_uris_are_invalid_request() {
        for uri in [
            "https://bsky.app/profile/x",
            &format!("at://{DID}"),
            &format!("at://{DID}/app.bsky.feed.post"),
            "at://bsky.app/app.bsky.feed.post/3kabc",
            &format!("at://{DID}/app.bsky.feed.post/3kabc#/frag"),
        ] {
            let e = Subject::record(uri).unwrap_err();
            assert!(matches!(e, SubjectError::InvalidUri(_)), "{uri}: {e:?}");
            let x: XrpcError = e.into();
            assert_eq!(x.body().error, "InvalidRequest");
        }
    }
}
