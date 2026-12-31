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
//! | Umbrae | an Umbrae post's URI | `(author, <the full URI>, '')` | `record` |
//!
//! These are Ozone's keys, and an Umbrae post's (below).
//!
//! **Umbrae posts.** An Umbrae post,
//! `at:space/<owner>/tools.umbrae.space/<key>/<author>/tools.umbrae.post/<rkey>`,
//! or an Umbrae repost (the same with `tools.umbrae.repost`), is
//! [`SubjectKind::Umbrae`]. Every other Umbrae record (a like, a list, a
//! profile, a follow, a gate, and any kind a later Umbrae adds) is no
//! subject at all. An Umbrae post's status key is its author's DID with the
//! full URI as the path, so every account-scoped rule reads the author. It
//! is read only from prism ([`read_tier`] answers [`ReadTier::Umbrae`] for
//! it, well formed or not), is never enforced at a PDS
//! ([`Subject::enforceable`] is `None`), and its URI is held as a
//! [`UmbraeUri`], which no `%` or `?` formatting prints. Only a build with
//! the `umbrae` feature acts on one; in any other build every Umbrae subject
//! is closed ([`UmbraeUri::is_open`]) and every action refuses it.
//!
//! **One identity per Umbrae post.** Its URIs are parsed and written by
//! [`umbrae_uri`] alone, and only in the `at:space/` form. The old
//! spelling, `at://<owner>/space/…`, names the same post: one that comes in
//! is taken in its new form ([`umbrae_uri::accept_legacy_input`]), and every
//! key, report, status, label and link holds the new form. Migration 0035
//! rewrote cairn's stored rows to it, except the ones a signature or the
//! audit chain covers, which keep the text they were written with and are
//! matched by their new form on read:
//!
//! - **rewritten:** `moderation_subject_status.record_path`,
//!   `report.record_path`, `expiring_tag.record_path`, `report_snapshot.uri`,
//!   `subject_snapshot.uri`, `subject_record_state.uri`, `umbrae_evidence.uri`,
//!   `ui_workspace_item.subject`, `label_holding.subject_uri` and
//!   `outside_call_intent.subject_uri`. `opened_post` (0043) holds the new
//!   form alone, by its CHECKs;
//! - **read-normalised:** `moderation_event` (an event lookup matches both
//!   spellings, [`EventMatch`]; an event row's key is read in the new form,
//!   [`EventKey`]; the fold's joins read either, [`sql::status_event_join`]),
//!   `kryphocron_view`, `label_action` and `config_change` (chained), and `label`
//!   (signed; it holds no Umbrae post, which no labeler identity signs for);
//! - **issued again:** an Umbrae label record (`umbrae_record`) on the old
//!   spelling is kept but no longer read, and each one still in force was
//!   issued again in the new form
//!   (`crate::umbrae_labeler::store::reissue_legacy_labels`).
//!
//! A message reported with an empty message id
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
//! kryphocron-tier collection; every other record is public.

#![deny(clippy::wildcard_enum_match_arm)]

pub mod keys;
pub mod sql;
pub mod umbrae_uri;

#[cfg(test)]
mod lint_tests;
#[cfg(test)]
mod uri_scheme_tests;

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
    Kryphocron,
    /// Every other moderable collection.
    Public,
}

/// The source tier a read of a URI takes. Every read site asks
/// [`read_tier`], and nothing else, which sources it may read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReadTier {
    /// A public record: `[snapshot] public_sources`.
    Public,
    /// A `tools.kryphocron.feed.postPrivate`: E5, then the author's PDS.
    Kryphocron,
    /// An Umbrae post: E5 alone, by `POST`, only while `[prism]
    /// umbrae_posts = "read"`. Never a PDS, record cache, AppView or media
    /// host.
    Umbrae,
}

/// The old URI-family marker of an Umbrae URI: the first path segment.
const UMBRAE_MARKER: &str = "space";

/// Whether `uri` is in the Umbrae URI family: `at:space` in any case, or the
/// old `at://<authority>/space` shape ([`umbrae_uri::is_umbrae_uri`]). Says
/// nothing about validity, so a malformed Umbrae URI is still one (fail
/// closed). The same test as Umbrae's own (`umbrae_core::uri::is_space_uri`),
/// and as [`UMBRAE_URI_SQL`].
pub fn is_umbrae_uri(uri: &str) -> bool {
    let native = umbrae_uri::is_umbrae_uri(uri);
    #[cfg(feature = "umbrae")]
    {
        native || umbrae_core::uri::is_space_uri(uri)
    }
    #[cfg(not(feature = "umbrae"))]
    {
        native
    }
}

/// The tier a read of `uri` takes: [`ReadTier::Umbrae`] for any URI in the
/// Umbrae family ([`is_umbrae_uri`]), [`ReadTier::Kryphocron`] for a record
/// of [`POST_PRIVATE`], else [`ReadTier::Public`].
pub fn read_tier(uri: &str) -> ReadTier {
    if is_umbrae_uri(uri) {
        return ReadTier::Umbrae;
    }
    let collection = uri.strip_prefix("at://").and_then(|r| r.split('/').nth(1));
    if collection == Some(POST_PRIVATE) {
        ReadTier::Kryphocron
    } else {
        ReadTier::Public
    }
}

/// [`is_umbrae_uri`] in SQL, on a column named `uri`. [`umbrae_uri_sql`]
/// states it for another column.
pub const UMBRAE_URI_SQL: &str = "(uri ~ '^[Aa][Tt]:[Ss][Pp][Aa][Cc][Ee]($|[^A-Za-z0-9_.-]|[.]($|[^A-Za-z0-9_-]))' \
     OR (uri LIKE 'at://%' AND split_part(uri, '/', 4) = 'space'))";

/// [`UMBRAE_URI_SQL`] on `column` (a column name or `alias.column`).
pub fn umbrae_uri_sql(column: &str) -> String {
    umbrae_uri::family_sql(column)
}

/// The Umbrae collection of an Umbrae post, and its group type.
pub const UMBRAE_POST_COLLECTION: &str = "tools.umbrae.post";

/// The Umbrae collection of an Umbrae repost (in the reposted post's own
/// Umbrae, or in a community, in the reposter's own Umbrae for it).
pub const UMBRAE_REPOST_COLLECTION: &str = "tools.umbrae.repost";

/// The group type a moderable Umbrae post lives in.
pub const UMBRAE_GROUP_TYPE: &str = "tools.umbrae.space";

/// What a moderable Umbrae record is: the two Umbrae collections cairn
/// takes as subjects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UmbraeKind {
    /// A `tools.umbrae.post`.
    Post,
    /// A `tools.umbrae.repost`.
    Repost,
}

impl UmbraeKind {
    /// The kind of an Umbrae collection, or `None` for any other.
    pub fn of_collection(collection: &str) -> Option<Self> {
        match collection {
            UMBRAE_POST_COLLECTION => Some(Self::Post),
            UMBRAE_REPOST_COLLECTION => Some(Self::Repost),
            _ => None,
        }
    }

    /// Its Umbrae collection.
    pub fn collection(self) -> &'static str {
        match self {
            Self::Post => UMBRAE_POST_COLLECTION,
            Self::Repost => UMBRAE_REPOST_COLLECTION,
        }
    }
}

/// The longest Umbrae-post URI cairn takes (what `umbrae_evidence.uri`
/// holds).
pub const UMBRAE_URI_MAX: usize = 2048;

/// An Umbrae post's or Umbrae repost's URI.
///
/// An **open** one was parsed by [`umbrae_uri`] (and, in a build with the
/// feature, by Umbrae's own parser too), is a `tools.umbrae.post` or a
/// `tools.umbrae.repost` in a `tools.umbrae.space` group, and is held in its
/// canonical `at:space/` text with its author and kind. A **closed** one is a
/// stored path this build cannot parse (a build without the `umbrae`
/// feature parses none): it keeps its stored text so the rows about it are
/// still found, and every action refuses it.
///
/// It has no `Display`, `Deref`, `AsRef<str>` or `tracing::Value`, and its
/// `Debug` prints `UmbraeUri(…)`, so no `%` or `?` formatting puts the URI
/// in a log line. Its text leaves through [`serde::Serialize`] (wire
/// bodies) and the named accessors only.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct UmbraeUri {
    text: String,
    author: Option<String>,
    kind: Option<UmbraeKind>,
}

impl fmt::Debug for UmbraeUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UmbraeUri(…)")
    }
}

impl serde::Serialize for UmbraeUri {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.text)
    }
}

impl UmbraeUri {
    /// Parse a moderable Umbrae record's URI as it arrives from outside
    /// cairn (a report, a prism answer, a form): well formed by Umbrae's
    /// rules, a `tools.umbrae.post` or `tools.umbrae.repost` in a
    /// `tools.umbrae.space` group, at most [`UMBRAE_URI_MAX`] bytes. An
    /// old-form URI is taken as its new form while the old form is still in
    /// use ([`umbrae_uri::accept_legacy_input`]). `None` for anything else,
    /// and always in a build without the `umbrae` feature.
    pub fn parse(uri: &str) -> Option<Self> {
        if uri.len() > UMBRAE_URI_MAX {
            return None;
        }
        Self::parse_canonical(&umbrae_uri::accept_legacy_input(uri))
    }

    /// The strict parse of the `at:space/` form, with Umbrae's own parser
    /// agreeing in a build with the feature.
    #[cfg(feature = "umbrae")]
    fn parse_canonical(uri: &str) -> Option<Self> {
        if uri.len() > UMBRAE_URI_MAX {
            return None;
        }
        let r = umbrae_uri::UmbraeRecordUri::parse(uri).ok()?;
        umbrae_core::uri::SpaceRecordUri::parse(uri).ok()?;
        if r.group().group_type() != UMBRAE_GROUP_TYPE {
            return None;
        }
        let kind = UmbraeKind::of_collection(r.collection())?;
        Some(Self {
            text: r.to_string(),
            author: Some(r.author().to_owned()),
            kind: Some(kind),
        })
    }

    /// Always `None` in a build without the `umbrae` feature, which acts on
    /// no Umbrae post.
    #[cfg(not(feature = "umbrae"))]
    fn parse_canonical(_uri: &str) -> Option<Self> {
        None
    }

    /// [`UmbraeUri::parse`], for an Umbrae post only (a reply's parent, a
    /// quote, a listing's item: never a repost).
    pub fn parse_post(uri: &str) -> Option<Self> {
        Self::parse(uri).filter(Self::is_post)
    }

    /// A stored Umbrae path, in its new form when it is a valid old-form
    /// one ([`umbrae_uri::normalize_stored`]): open when it parses and its
    /// author is `did`, else closed.
    fn from_stored(text: &str, did: &str) -> Self {
        let text = umbrae_uri::normalize_stored(text);
        match Self::parse_canonical(&text) {
            Some(h) if h.author.as_deref() == Some(did) => h,
            _ => Self {
                text: text.into_owned(),
                author: None,
                kind: None,
            },
        }
    }

    /// Whether this build parsed it, so it may be acted on.
    pub fn is_open(&self) -> bool {
        self.author.is_some()
    }

    /// What it is, for an open URI.
    pub fn kind(&self) -> Option<UmbraeKind> {
        self.kind
    }

    /// Whether it is an open Umbrae post's URI (not a repost's).
    pub fn is_post(&self) -> bool {
        self.kind == Some(UmbraeKind::Post)
    }

    /// Its Umbrae collection, for the queues' collection test: a closed one
    /// counts as a post, as every Umbrae subject did before reposts.
    pub fn collection(&self) -> &'static str {
        self.kind.unwrap_or(UmbraeKind::Post).collection()
    }

    /// The author's DID (the `<author>` segment), for an open URI.
    pub fn author(&self) -> Option<&str> {
        self.author.as_deref()
    }

    /// The text as a SQL bind, a lock key or a tracked-set entry.
    pub(crate) fn as_bind(&self) -> &str {
        &self.text
    }

    /// The URI a label is written on: the parsed URI itself, never rebuilt
    /// from the status key. `None` for a closed one.
    pub(crate) fn label_uri(&self) -> Option<&str> {
        self.author.as_ref().map(|_| self.text.as_str())
    }

    /// The text for one of cairn's own UI links (the caller encodes it).
    pub(crate) fn ui_href(&self) -> &str {
        &self.text
    }
}

/// The six record segments `[owner, type, key, author, collection, rkey]`
/// of a URI shaped as an Umbrae record's, in either form
/// (`at:space/<owner>/<type>/<key>/<author>/<collection>/<rkey>`, or the
/// old `at://<owner>/space/…`), with no other check.
fn umbrae_segments(uri: &str) -> Option<[&str; 6]> {
    if let Some(rest) = uri.strip_prefix(umbrae_uri::PREFIX) {
        let segs: Vec<&str> = rest.split('/').collect();
        return <[&str; 6]>::try_from(segs.as_slice()).ok();
    }
    let rest = uri.strip_prefix("at://")?;
    let segs: Vec<&str> = rest.split('/').collect();
    match segs.as_slice() {
        [o, marker, t, k, a, c, r] if *marker == UMBRAE_MARKER => Some([*o, *t, *k, *a, *c, *r]),
        _ => None,
    }
}

/// The `<author>` segment of a URI shaped as an Umbrae post's, in either
/// form, with no other check: for reads only, never to act on.
pub fn umbrae_author_segment(uri: &str) -> Option<&str> {
    umbrae_segments(uri).map(|s| s[3]).filter(|a| !a.is_empty())
}

/// The `<collection>` segment of a URI shaped as an Umbrae record's, in
/// either form, with no other check: for reads only, never to act on.
pub fn umbrae_collection_segment(uri: &str) -> Option<&str> {
    umbrae_segments(uri).map(|s| s[4])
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
        // Guard: the `kryphocron_lexicons` registry must agree the
        // collection is kryphocron-tier.
        return match Tier::from_nsid(&parsed) {
            Ok(Tier::Private) => Ok(CollectionTier::Kryphocron),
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

/// The tier of a stored record's collection, whatever the allowlist says.
fn stored_tier(collection: &str) -> CollectionTier {
    if collection == POST_PRIVATE {
        CollectionTier::Kryphocron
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
    /// An Umbrae post (module docs). The subject's DID is its
    /// author.
    Umbrae(UmbraeUri),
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
        // An Umbrae post is never a record: it fails atproto's AT-URI syntax,
        // and is refused here before any parse in case a parser takes it.
        if is_umbrae_uri(uri) {
            return Err(SubjectError::UnknownCollection);
        }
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

    /// An Umbrae-post subject from its URI, with the live bounds: a
    /// `tools.umbrae.post` or `tools.umbrae.repost` in a
    /// `tools.umbrae.space` group, parsed by Umbrae's rules
    /// ([`UmbraeUri::parse`]), whose author is a DID within
    /// [`did_in_subject_bound`]. The subject's DID is the author.
    ///
    /// # Errors
    ///
    /// [`SubjectError::UnknownCollection`] for any other Umbrae URI (a
    /// like, a list, a profile, a follow, a gate, a kind a later Umbrae
    /// adds), a
    /// malformed one, and every one in a build without the `umbrae`
    /// feature; [`SubjectError::UnsupportedDid`] for an author outside the
    /// bound.
    pub fn umbrae(uri: &str) -> Result<Self, SubjectError> {
        let h = UmbraeUri::parse(uri).ok_or(SubjectError::UnknownCollection)?;
        let author = h.author().unwrap_or_default().to_owned();
        if !did_in_subject_bound(&author) {
            return Err(SubjectError::UnsupportedDid);
        }
        Ok(Self {
            did: author,
            kind: SubjectKind::Umbrae(h),
        })
    }

    /// An Umbrae-post subject as cairn's own UI names it, with no live
    /// bound: open when it parses, else closed (every action refuses it),
    /// with the `<author>` segment as its DID. `None` when `uri` is not
    /// shaped as an Umbrae post's.
    pub fn umbrae_screen(uri: &str) -> Option<Self> {
        let did = umbrae_author_segment(uri)?.to_owned();
        Some(Self {
            kind: SubjectKind::Umbrae(UmbraeUri::from_stored(uri, &did)),
            did,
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
        // First: an `at:space/` URI does not start with `at://`, and must
        // never be read as a DID.
        if is_umbrae_uri(s) {
            return Self::umbrae(s);
        }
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
        // Not an Umbrae post: those fail the AT-URI syntax every read-side
        // parameter takes ([`Subject::umbrae_screen`] reads cairn's own UI's).
        if is_umbrae_uri(s) {
            return Err(SubjectError::InvalidUri("not an AT-URI"));
        }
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
            // A path that is a whole URI is an Umbrae post's (its author is
            // `did`); one that does not parse here is closed.
            SubjectType::Record if record_path.starts_with("at:") => {
                SubjectKind::Umbrae(UmbraeUri::from_stored(record_path, did))
            }
            SubjectType::Record => match (record_path.is_empty(), uri) {
                (true, Some(u)) if is_umbrae_uri(u) => {
                    SubjectKind::Umbrae(UmbraeUri::from_stored(u, did))
                }
                (true, Some(u)) => {
                    SubjectKind::Record(RecordPath::from_stored(&stored_record_path(u)))
                }
                _ => SubjectKind::Record(RecordPath::from_stored(record_path)),
            },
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
            SubjectKind::Account
            | SubjectKind::Record(_)
            | SubjectKind::Convo { .. }
            | SubjectKind::Umbrae(_) => false,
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
            SubjectKind::Umbrae(h) => (h.as_bind().to_owned(), String::new()),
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
            SubjectKind::Umbrae(h) => ReportKey::record(&self.did, h.as_bind()),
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
            // A record row whose path and URI are both the full URI
            // (migration 0030's CHECKs for a non-empty path).
            SubjectKind::Umbrae(h) => StoredSubject {
                subject_type: SubjectType::Record,
                did,
                record_path: h.as_bind().to_owned(),
                uri: Some(h.as_bind().to_owned()),
                convo_id: None,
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
            SubjectKind::Umbrae(h) => h.label_uri().map(str::to_owned),
        }
    }

    /// The enforcement subject: the account or the record; `None` for a
    /// message, a conversation or an Umbrae post, which cairn never enforces
    /// at a PDS, AppView or CDN.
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
            SubjectKind::Message { .. } | SubjectKind::Convo { .. } | SubjectKind::Umbrae(_) => {
                None
            }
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
            SubjectKind::Umbrae(h) => h.ui_href().to_owned(),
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
            | SubjectKind::Convo { .. }
            | SubjectKind::Umbrae(_) => None,
        }
    }

    /// Whether this is a `tools.kryphocron.feed.postPrivate` record.
    pub fn is_kryphocron_post(&self) -> bool {
        match &self.kind {
            SubjectKind::Record(r) => r.tier == CollectionTier::Kryphocron,
            SubjectKind::Account
            | SubjectKind::Message { .. }
            | SubjectKind::Convo { .. }
            | SubjectKind::Umbrae(_) => false,
        }
    }

    /// The Umbrae post's URI, for an Umbrae subject (open or closed).
    pub fn umbrae_uri(&self) -> Option<&UmbraeUri> {
        match &self.kind {
            SubjectKind::Umbrae(h) => Some(h),
            SubjectKind::Account
            | SubjectKind::Record(_)
            | SubjectKind::Message { .. }
            | SubjectKind::Convo { .. } => None,
        }
    }

    /// The tier a read of this subject takes: a record's or an Umbrae
    /// post's by [`read_tier`]; an account (its profile) is public.
    pub fn read_tier(&self) -> ReadTier {
        match &self.kind {
            SubjectKind::Umbrae(_) => ReadTier::Umbrae,
            SubjectKind::Record(r) => match r.tier {
                CollectionTier::Kryphocron => ReadTier::Kryphocron,
                CollectionTier::Public => ReadTier::Public,
            },
            SubjectKind::Account | SubjectKind::Message { .. } | SubjectKind::Convo { .. } => {
                ReadTier::Public
            }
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
            SubjectKind::Account
            | SubjectKind::Message { .. }
            | SubjectKind::Convo { .. }
            | SubjectKind::Umbrae(_) => None,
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
