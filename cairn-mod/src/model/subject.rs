//! Subjects: accounts, records, chat messages and conversations.
//!
//! A [`Subject`] carries a DID and a closed [`SubjectKind`]:
//!
//! | Kind | Input | Status key `(did, record_path, convo_id)` | Stored `subject_type` |
//! |---|---|---|---|
//! | Account | `com.atproto.admin.defs#repoRef` | `(did, '', '')` | `account` |
//! | Record | `com.atproto.repo.strongRef` | `(did, collection/rkey, '')` | `record` |
//! | Message | `chat.bsky.convo.defs#messageRef` | `(did, chat.bsky.convo.message/<id>, convoId)` | `message` |
//! | Conversation | `chat.bsky.convo.defs#convoRef` | `(did, '', convoId)` | `convo` |
//!
//! These are Ozone's keys. A message reported with an empty message id
//! and no convo id is checked as the message it is, and stored as the
//! account's (Ozone's readers all take it so).
//!
//! No accessor answers "no record": code that needs the kind matches on
//! [`Subject::kind`], and SQL takes the keys of [`keys`] and the helpers
//! of [`sql`], each of which states the prefix and digest of the lookup
//! keys it reads.
//!
//! **Live bounds.** The live constructors ([`Subject::account`],
//! [`Subject::record`], [`Subject::message`], [`Subject::convo`],
//! [`Subject::parse_live`]) admit only a DID atproto resolves
//! ([`did_in_subject_bound`]), a valid NSID and a valid record key, so
//! every key a live subject writes fits. Stored subjects are read with
//! [`Subject::from_stored`] and read-side parameters with
//! [`Subject::parse_stored`], neither of which applies a bound.
//!
//! **Record collections.** Any valid NSID but `tools.kryphocron.*` other
//! than `tools.kryphocron.feed.postPrivate`, `app.nearhorizon.*`, and
//! Ozone's two synthetic chat collections `chat.bsky.convo` and
//! `chat.bsky.convo.message`, compared exactly. `postPrivate` is the one
//! private-tier collection; every other record is public.

#![deny(clippy::wildcard_enum_match_arm)]

pub mod keys;
pub mod sql;

#[cfg(test)]
mod lint_tests;

use std::fmt;

use kryphocron_lexicons::Tier;
use proto_blue::syntax::{AtUri, Did, Nsid};
use sha2::{Digest, Sha256};

use crate::error::XrpcError;

pub use self::keys::{EventKey, EventMatch, Pred, ReportKey, StatusKey, SubjectType};

/// The one moderable kryphocron collection.
pub const POST_PRIVATE: &str = "tools.kryphocron.feed.postPrivate";

/// The prefix of the public collections apps report on.
pub const PUBLIC_PREFIX: &str = "app.bsky.";

/// The public collections apps offer reports on: the queue picker's
/// choices, and the list a labeler without a twin declares. Every other
/// collection but the excluded ones is moderable too
/// ([`moderable_collection`]).
pub const PUBLIC_MODERABLE: [&str; 5] = [
    "app.bsky.feed.post",
    "app.bsky.actor.profile",
    "app.bsky.feed.generator",
    "app.bsky.graph.list",
    "app.bsky.graph.starterpack",
];

/// Ozone's synthetic collection of a conversation's URI.
pub const CHAT_CONVO_COLLECTION: &str = "chat.bsky.convo";

/// Ozone's synthetic collection of a message's URI.
pub const CHAT_MESSAGE_COLLECTION: &str = "chat.bsky.convo.message";

/// The record-path prefix of a message status, `chat.bsky.convo.message/`.
pub const MESSAGE_PATH_PREFIX: &str = "chat.bsky.convo.message/";

/// The tier of a moderable collection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CollectionTier {
    /// `tools.kryphocron.feed.postPrivate`.
    Private,
    /// Every other moderable collection.
    Public,
}

/// Why a subject was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SubjectError {
    /// Not a DID.
    #[error("invalid DID")]
    InvalidDid,
    /// A DID of a method or form atproto does not resolve.
    #[error("unsupported DID method")]
    UnsupportedDid,
    /// Not a usable record AT-URI.
    #[error("invalid record URI: {0}")]
    InvalidUri(&'static str),
    /// A collection outside the moderable collections.
    #[error("unknown collection")]
    UnknownCollection,
    /// A message reference with an empty message id and a convo id.
    #[error("messageId must not be empty")]
    EmptyMessageId,
}

impl From<SubjectError> for XrpcError {
    fn from(e: SubjectError) -> Self {
        match e {
            SubjectError::UnknownCollection => {
                XrpcError::bad_request("UnknownCollection", "this collection is not moderated here")
            }
            other @ (SubjectError::InvalidDid
            | SubjectError::UnsupportedDid
            | SubjectError::InvalidUri(_)
            | SubjectError::EmptyMessageId) => XrpcError::invalid_request(other.to_string()),
        }
    }
}

/// Classify a collection NSID against the moderable collections.
///
/// # Errors
///
/// [`SubjectError::UnknownCollection`] for an invalid NSID or an excluded
/// collection.
pub fn moderable_collection(nsid: &str) -> Result<CollectionTier, SubjectError> {
    let parsed = Nsid::new(nsid).map_err(|_| SubjectError::UnknownCollection)?;
    if nsid == POST_PRIVATE {
        // Guard: the substrate's registry must agree the collection is
        // private-tier.
        return match Tier::from_nsid(&parsed) {
            Ok(Tier::Private) => Ok(CollectionTier::Private),
            _ => Err(SubjectError::UnknownCollection),
        };
    }
    if nsid.starts_with("tools.kryphocron.")
        || nsid.starts_with("app.nearhorizon.")
        || nsid == CHAT_CONVO_COLLECTION
        || nsid == CHAT_MESSAGE_COLLECTION
    {
        return Err(SubjectError::UnknownCollection);
    }
    Ok(CollectionTier::Public)
}

/// The tier of a stored record's collection, whatever the allowlist says
/// today.
fn stored_tier(collection: &str) -> CollectionTier {
    if collection == POST_PRIVATE {
        CollectionTier::Private
    } else {
        CollectionTier::Public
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

/// A live subject DID: a DID, and within [`did_in_subject_bound`].
fn live_did(did: &str) -> Result<String, SubjectError> {
    let parsed = Did::new(did).map_err(|_| SubjectError::InvalidDid)?;
    if !did_in_subject_bound(parsed.as_str()) {
        return Err(SubjectError::UnsupportedDid);
    }
    Ok(parsed.as_str().to_owned())
}

/// A record's path from its stored URI, `collection/rkey`, without any
/// check: the authority, collection and key as the URI spells them. A URI
/// with no collection gives `''`; one with no key gives `collection/`.
pub fn stored_record_path(uri: &str) -> String {
    let rest = uri.strip_prefix("at://").unwrap_or(uri);
    let mut parts = rest.splitn(3, '/');
    let _authority = parts.next();
    match (parts.next(), parts.next()) {
        (Some(c), Some(r)) if !c.is_empty() => format!("{c}/{r}"),
        (Some(c), None) if !c.is_empty() => format!("{c}/"),
        _ => String::new(),
    }
}

/// The SHA-256 of `s`'s UTF-8 bytes: what the database's
/// `cairn_key_digest(s)` computes.
pub fn key_digest(s: &str) -> Vec<u8> {
    Sha256::digest(s.as_bytes()).to_vec()
}

/// The first `n` characters of `s`, as PostgreSQL's `left(s, n)` counts
/// them in a UTF-8 database (code points, not bytes).
pub fn cut(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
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

    /// `collection/rkey`.
    pub fn path(&self) -> String {
        format!("{}/{}", self.collection, self.rkey)
    }

    /// A stored path, split at its first `/`, never refused.
    fn from_stored(path: &str) -> Self {
        let (collection, rkey) = path.split_once('/').unwrap_or((path, ""));
        Self {
            tier: stored_tier(collection),
            collection: collection.to_owned(),
            rkey: rkey.to_owned(),
        }
    }
}

/// What a subject is.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SubjectKind {
    /// An account (`repoRef`).
    Account,
    /// A record (`strongRef`).
    Record(RecordPath),
    /// A chat message (`messageRef`). `convo_id` may be `''`.
    Message {
        /// The conversation the message was reported in, or `''`.
        convo_id: String,
        /// The message id.
        message_id: String,
    },
    /// A conversation (`convoRef`). `convo_id` may be `''`.
    Convo {
        /// The conversation id.
        convo_id: String,
    },
}

/// A moderation subject.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Subject {
    did: String,
    kind: SubjectKind,
}

/// A subject's stored columns: what an event row holds for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredSubject {
    /// `subject_type`.
    pub subject_type: SubjectType,
    /// `subject_did`.
    pub did: String,
    /// `subject_record_path`.
    pub record_path: String,
    /// `subject_uri`: set for a record only.
    pub uri: Option<String>,
    /// `subject_convo_id`: set for a message or a conversation.
    pub convo_id: Option<String>,
    /// `subject_message_id`: set for a message.
    pub message_id: Option<String>,
}

impl Subject {
    /// An account subject (`com.atproto.admin.defs#repoRef`).
    ///
    /// # Errors
    ///
    /// `did` is not a DID ([`SubjectError::InvalidDid`]) or outside the
    /// live bound ([`SubjectError::UnsupportedDid`]).
    pub fn account(did: &str) -> Result<Self, SubjectError> {
        Ok(Self {
            did: live_did(did)?,
            kind: SubjectKind::Account,
        })
    }

    /// A record subject from its AT-URI (`com.atproto.repo.strongRef.uri`).
    /// The authority must be a DID within the live bound, the collection
    /// moderable and the key a valid record key.
    ///
    /// # Errors
    ///
    /// Not a record AT-URI with a DID authority, an unsupported DID, or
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
        if !did_in_subject_bound(did.as_str()) {
            return Err(SubjectError::UnsupportedDid);
        }
        let tier = moderable_collection(collection)?;
        Ok(Self {
            did: did.as_str().to_owned(),
            kind: SubjectKind::Record(RecordPath {
                collection: collection.to_owned(),
                rkey: rkey.to_owned(),
                tier,
            }),
        })
    }

    /// A message subject (`chat.bsky.convo.defs#messageRef`). Either id may
    /// be `''`, but not the message id alone: an empty message id with a
    /// convo id is refused (Ozone's readers disagree on what such a row
    /// is). An empty message id with an empty convo id is checked as a
    /// message and stored as the account.
    ///
    /// # Errors
    ///
    /// The DID's errors, as [`Subject::account`];
    /// [`SubjectError::EmptyMessageId`].
    pub fn message(did: &str, convo_id: &str, message_id: &str) -> Result<Self, SubjectError> {
        let did = live_did(did)?;
        if message_id.is_empty() && !convo_id.is_empty() {
            return Err(SubjectError::EmptyMessageId);
        }
        Ok(Self {
            did,
            kind: SubjectKind::Message {
                convo_id: convo_id.to_owned(),
                message_id: message_id.to_owned(),
            },
        })
    }

    /// A conversation subject (`chat.bsky.convo.defs#convoRef`); the convo
    /// id may be `''`, whose status is the account's.
    ///
    /// # Errors
    ///
    /// The DID's errors, as [`Subject::account`].
    pub fn convo(did: &str, convo_id: &str) -> Result<Self, SubjectError> {
        Ok(Self {
            did: live_did(did)?,
            kind: SubjectKind::Convo {
                convo_id: convo_id.to_owned(),
            },
        })
    }

    /// A subject string with the live bounds: a DID, a record URI or one of
    /// Ozone's synthetic chat URIs (`at://<did>/chat.bsky.convo/<c>`,
    /// `at://<did>/chat.bsky.convo.message/<m>`), with `convo` the
    /// message's convo id (from a form's separate field; `''` when absent).
    /// [`Subject::to_param`] and [`Subject::convo_param`] give it back.
    ///
    /// # Errors
    ///
    /// The constructors' errors.
    pub fn parse_live(s: &str, convo: Option<&str>) -> Result<Self, SubjectError> {
        if !s.starts_with("at://") {
            return Self::account(s);
        }
        match synthetic_chat(s) {
            Some((did, Synthetic::Convo(c))) => Self::convo(did, c),
            Some((did, Synthetic::Message(m))) => Self::message(did, convo.unwrap_or(""), m),
            None => Self::record(s),
        }
    }

    /// A subject string with no live bound and no collection allowlist: a
    /// DID, a record AT-URI or a synthetic chat URI, as the live syntax
    /// spells them. For read-side parameters, so a stored subject a bound
    /// would refuse is still found by its own string. A message URI gives a
    /// message with convo id `''` (the URI carries none).
    ///
    /// # Errors
    ///
    /// Not a DID or an AT-URI with a DID authority, collection and key.
    pub fn parse_stored(s: &str) -> Result<Self, SubjectError> {
        if !s.starts_with("at://") {
            let did = Did::new(s).map_err(|_| SubjectError::InvalidDid)?;
            return Ok(Self {
                did: did.as_str().to_owned(),
                kind: SubjectKind::Account,
            });
        }
        let parsed = AtUri::new(s).map_err(|_| SubjectError::InvalidUri("not an AT-URI"))?;
        if parsed.fragment().is_some() {
            return Err(SubjectError::InvalidUri("the URI has a fragment"));
        }
        let did = Did::new(parsed.authority())
            .map_err(|_| SubjectError::InvalidUri("the authority is not a DID"))?;
        let (Some(collection), Some(rkey)) = (parsed.collection(), parsed.rkey()) else {
            return Err(SubjectError::InvalidUri("not a record URI"));
        };
        let did = did.as_str().to_owned();
        let kind = if collection == CHAT_CONVO_COLLECTION {
            SubjectKind::Convo {
                convo_id: rkey.to_owned(),
            }
        } else if collection == CHAT_MESSAGE_COLLECTION {
            SubjectKind::Message {
                convo_id: String::new(),
                message_id: rkey.to_owned(),
            }
        } else {
            SubjectKind::Record(RecordPath {
                collection: collection.to_owned(),
                rkey: rkey.to_owned(),
                tier: stored_tier(collection),
            })
        };
        Ok(Self { did, kind })
    }

    /// A subject from its stored columns, never refused: no live bound and
    /// no collection allowlist. A record's path is `record_path`, or taken
    /// from `uri` ([`stored_record_path`]) when the path is empty; a
    /// message's id is `message_id`, or the path's part after
    /// [`MESSAGE_PATH_PREFIX`].
    pub fn from_stored(
        subject_type: SubjectType,
        did: &str,
        record_path: &str,
        uri: Option<&str>,
        convo_id: Option<&str>,
        message_id: Option<&str>,
    ) -> Self {
        let kind = match subject_type {
            SubjectType::Account => SubjectKind::Account,
            SubjectType::Record => {
                let path = match (record_path.is_empty(), uri) {
                    (true, Some(u)) => stored_record_path(u),
                    _ => record_path.to_owned(),
                };
                SubjectKind::Record(RecordPath::from_stored(&path))
            }
            SubjectType::Message => SubjectKind::Message {
                convo_id: convo_id.unwrap_or_default().to_owned(),
                message_id: message_id.map_or_else(
                    || {
                        record_path
                            .strip_prefix(MESSAGE_PATH_PREFIX)
                            .unwrap_or_default()
                            .to_owned()
                    },
                    str::to_owned,
                ),
            },
            SubjectType::Convo => SubjectKind::Convo {
                convo_id: convo_id.unwrap_or_default().to_owned(),
            },
        };
        Self {
            did: did.to_owned(),
            kind,
        }
    }

    /// The subject's DID (the account, the record's author, the message's
    /// sender or the conversation's member).
    pub fn did(&self) -> &str {
        &self.did
    }

    /// What the subject is.
    pub fn kind(&self) -> &SubjectKind {
        &self.kind
    }

    /// Whether the subject is a message with an empty message id and an
    /// empty convo id: checked as a message, stored as the account.
    fn stored_as_account(&self) -> bool {
        match &self.kind {
            SubjectKind::Message {
                convo_id,
                message_id,
            } => message_id.is_empty() && convo_id.is_empty(),
            SubjectKind::Account | SubjectKind::Record(_) | SubjectKind::Convo { .. } => false,
        }
    }

    /// The status key: Ozone's `(did, record_path, convo_id)`.
    pub fn status_key(&self) -> StatusKey {
        if self.stored_as_account() {
            return StatusKey::new(&self.did, "", "");
        }
        let (path, convo) = match &self.kind {
            SubjectKind::Account => (String::new(), String::new()),
            SubjectKind::Record(r) => (r.path(), String::new()),
            SubjectKind::Message {
                convo_id,
                message_id,
            } => (
                format!("{MESSAGE_PATH_PREFIX}{message_id}"),
                convo_id.clone(),
            ),
            SubjectKind::Convo { convo_id } => (String::new(), convo_id.clone()),
        };
        StatusKey::new(&self.did, &path, &convo)
    }

    /// The report key: the reports of this subject by Ozone's kind rule.
    pub fn report_key(&self) -> ReportKey {
        if self.stored_as_account() {
            return ReportKey::account(&self.did);
        }
        match &self.kind {
            SubjectKind::Account => ReportKey::account(&self.did),
            SubjectKind::Record(r) => ReportKey::record(&self.did, &r.path()),
            SubjectKind::Message {
                convo_id,
                message_id,
            } => ReportKey::message(&self.did, message_id, Some(convo_id)),
            SubjectKind::Convo { convo_id } => ReportKey::convo(&self.did, convo_id),
        }
    }

    /// The event key: this subject's events (`event_subject_sql`).
    pub fn event_key(&self) -> EventMatch {
        let s = self.storage();
        EventMatch::new(
            &s.did,
            s.subject_type,
            &s.record_path,
            s.convo_id.as_deref().unwrap_or_default(),
        )
    }

    /// The columns an event about this subject stores.
    pub fn storage(&self) -> StoredSubject {
        let did = self.did.clone();
        if self.stored_as_account() {
            return StoredSubject {
                subject_type: SubjectType::Account,
                did,
                record_path: String::new(),
                uri: None,
                convo_id: None,
                message_id: None,
            };
        }
        match &self.kind {
            SubjectKind::Account => StoredSubject {
                subject_type: SubjectType::Account,
                did,
                record_path: String::new(),
                uri: None,
                convo_id: None,
                message_id: None,
            },
            SubjectKind::Record(r) => StoredSubject {
                subject_type: SubjectType::Record,
                uri: Some(format!("at://{did}/{}", r.path())),
                did,
                record_path: r.path(),
                convo_id: None,
                message_id: None,
            },
            SubjectKind::Message {
                convo_id,
                message_id,
            } => StoredSubject {
                subject_type: SubjectType::Message,
                did,
                record_path: format!("{MESSAGE_PATH_PREFIX}{message_id}"),
                uri: None,
                convo_id: Some(convo_id.clone()),
                message_id: Some(message_id.clone()),
            },
            SubjectKind::Convo { convo_id } => StoredSubject {
                subject_type: SubjectType::Convo,
                did,
                record_path: String::new(),
                uri: None,
                convo_id: Some(convo_id.clone()),
                message_id: None,
            },
        }
    }

    /// The URI a label on this subject is written on: the record's URI, the
    /// DID for an account or a conversation (Ozone's `subjectUri ??
    /// subjectDid`), and none for a message, whose label events are refused.
    pub fn label_target(&self) -> Option<String> {
        match &self.kind {
            SubjectKind::Account | SubjectKind::Convo { .. } => Some(self.did.clone()),
            SubjectKind::Record(r) => Some(format!("at://{}/{}", self.did, r.path())),
            SubjectKind::Message { .. } => None,
        }
    }

    /// The enforcement subject: the account or the record; `None` for a
    /// message or a conversation, which cairn never enforces at a PDS.
    pub fn enforceable(&self) -> Option<Enforceable> {
        match &self.kind {
            SubjectKind::Account => Some(Enforceable::Account {
                did: self.did.clone(),
            }),
            SubjectKind::Record(r) => Some(Enforceable::Record {
                did: self.did.clone(),
                uri: format!("at://{}/{}", self.did, r.path()),
                path: r.path(),
            }),
            SubjectKind::Message { .. } | SubjectKind::Convo { .. } => None,
        }
    }

    /// The subject as one string, for forms and links: the DID, the record
    /// URI, or Ozone's synthetic chat URI. A message's convo id is not in
    /// it ([`Subject::convo_param`]); [`Subject::parse_live`] reads both
    /// back.
    pub fn to_param(&self) -> String {
        match &self.kind {
            SubjectKind::Account => self.did.clone(),
            SubjectKind::Record(r) => format!("at://{}/{}", self.did, r.path()),
            SubjectKind::Message { message_id, .. } => {
                format!("at://{}/{CHAT_MESSAGE_COLLECTION}/{message_id}", self.did)
            }
            SubjectKind::Convo { convo_id } => {
                format!("at://{}/{CHAT_CONVO_COLLECTION}/{convo_id}", self.did)
            }
        }
    }

    /// A message's convo id when it is not `''`: the form field beside
    /// [`Subject::to_param`].
    pub fn convo_param(&self) -> Option<&str> {
        match &self.kind {
            SubjectKind::Message { convo_id, .. } if !convo_id.is_empty() => Some(convo_id),
            SubjectKind::Message { .. }
            | SubjectKind::Account
            | SubjectKind::Record(_)
            | SubjectKind::Convo { .. } => None,
        }
    }

    /// Whether this is a `tools.kryphocron.feed.postPrivate` record.
    pub fn is_private_post(&self) -> bool {
        match &self.kind {
            SubjectKind::Record(r) => r.tier == CollectionTier::Private,
            SubjectKind::Account | SubjectKind::Message { .. } | SubjectKind::Convo { .. } => false,
        }
    }
}

impl fmt::Display for Subject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_param())
    }
}

/// A synthetic chat URI's id.
enum Synthetic<'a> {
    Convo(&'a str),
    Message(&'a str),
}

/// `at://<did>/chat.bsky.convo/<c>` or `at://<did>/chat.bsky.convo.message/<m>`,
/// compared exactly by collection.
fn synthetic_chat(s: &str) -> Option<(&str, Synthetic<'_>)> {
    let rest = s.strip_prefix("at://")?;
    let (did, rest) = rest.split_once('/')?;
    let (collection, id) = rest.split_once('/')?;
    if id.contains('/') || id.contains('#') {
        return None;
    }
    match collection {
        CHAT_CONVO_COLLECTION => Some((did, Synthetic::Convo(id))),
        CHAT_MESSAGE_COLLECTION => Some((did, Synthetic::Message(id))),
        _ => None,
    }
}

/// A subject cairn enforces: an account or a record. Every function that
/// writes or reads enforcement state (push rows, `!takedown` labels,
/// re-index checks and notes) takes one, so a chat subject cannot reach an
/// account path by falling through.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Enforceable {
    /// An account.
    Account {
        /// The DID.
        did: String,
    },
    /// A record.
    Record {
        /// The author's DID.
        did: String,
        /// The record's URI.
        uri: String,
        /// `collection/rkey`.
        path: String,
    },
}

impl Enforceable {
    /// A row read back from a table only an [`Enforceable`] writes
    /// (`enforcement_outbox`, `label_negation_pending`,
    /// `prism_reindex_check`, `prism_reindex_note`, `outbox_note`), where a
    /// null URI does mean the account. Never refused: no live bound, no
    /// allowlist; a record's path is taken from its URI.
    pub fn from_enforcement_row(did: &str, uri: Option<&str>) -> Self {
        match uri {
            Some(u) => Self::Record {
                did: did.to_owned(),
                uri: u.to_owned(),
                path: stored_record_path(u),
            },
            None => Self::Account {
                did: did.to_owned(),
            },
        }
    }

    /// The DID.
    pub fn did(&self) -> &str {
        match self {
            Self::Account { did } | Self::Record { did, .. } => did,
        }
    }

    /// The record's URI; `None` for the account.
    pub fn uri(&self) -> Option<&str> {
        match self {
            Self::Account { .. } => None,
            Self::Record { uri, .. } => Some(uri),
        }
    }

    /// The label subject: the record's URI, else the DID.
    pub fn label_uri(&self) -> &str {
        match self {
            Self::Account { did } => did,
            Self::Record { uri, .. } => uri,
        }
    }

    /// The subject this enforces, rebuilt without a check.
    pub fn to_subject(&self) -> Subject {
        match self {
            Self::Account { did } => {
                Subject::from_stored(SubjectType::Account, did, "", None, None, None)
            }
            Self::Record { did, uri, path } => {
                Subject::from_stored(SubjectType::Record, did, path, Some(uri), None, None)
            }
        }
    }
}

/// Test-only shorthands over [`Subject::storage`] and
/// [`Subject::label_target`], for fixtures that build rows by hand. Non-test
/// code has no accessor that answers "no record"; it matches on the kind.
#[cfg(test)]
impl Subject {
    /// The record part, for a record subject.
    pub fn record_path(&self) -> Option<&RecordPath> {
        match &self.kind {
            SubjectKind::Record(r) => Some(r),
            SubjectKind::Account | SubjectKind::Message { .. } | SubjectKind::Convo { .. } => None,
        }
    }

    /// Whether this is a record subject.
    pub fn is_record(&self) -> bool {
        self.record_path().is_some()
    }

    /// The stored `subject_record_path`.
    pub fn status_path(&self) -> String {
        self.storage().record_path
    }

    /// The stored `subject_uri`.
    pub fn uri(&self) -> Option<String> {
        self.storage().uri
    }

    /// The label target, else the DID.
    pub fn label_uri(&self) -> String {
        self.label_target().unwrap_or_else(|| self.did.clone())
    }
}

#[cfg(test)]
mod tests;
