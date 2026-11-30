//! Umbrae's own reading of an Umbrae record cairn reads from prism.
//!
//! Every version E5 serves for an Umbrae subject is checked here with
//! Umbrae's record rules (`umbrae_lexicons::validate_record`) before cairn
//! keeps it, and the subject screen takes an Umbrae post's quote, or a
//! repost's post, from the same reading, as the Post card takes an Umbrae
//! post's text ([`read`]). Only a post and a repost are
//! moderable; every other Umbrae record (a like, a list, a profile, a
//! follow, a gate, a community feed, a list subscription) and any type a
//! later Umbrae adds is refused.
//!
//! In a community, each member writes in their own Umbrae for it, so a
//! post's quote, or a repost's post, may be in another member's Umbrae of
//! the same community: Umbrae's rules take it there, and nowhere else.

use umbrae_core::drisl::Value;
use umbrae_core::uri::SpaceRecordUri;
use umbrae_lexicons::{Record, StrongRef, validate_record};

use super::lex::to_drisl;

/// An Umbrae post another Umbrae record names: its URI and CID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HiddenRef {
    /// The post's URI.
    pub uri: String,
    /// The CID named.
    pub cid: String,
}

/// A moderable Umbrae record, as Umbrae's rules read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HiddenRecord {
    /// An Umbrae post, and the Umbrae post it quotes, if any (one in its own
    /// Umbrae, or in a community, in the same community: Umbrae refuses any
    /// other).
    Post {
        /// The quoted Umbrae post. A quote of a public record is `None`.
        quote: Option<HiddenRef>,
    },
    /// An Umbrae repost, and the post it reposts (in its own Umbrae, or in a
    /// community, in the same community).
    Repost {
        /// The reposted post.
        subject: HiddenRef,
    },
}

fn hidden_ref(r: &StrongRef) -> Option<HiddenRef> {
    r.target.hidden().map(|u| HiddenRef {
        uri: u.to_string(),
        cid: r.cid.to_string(),
    })
}

/// `uri` and `value` as Umbrae's rules read them: the URI in its new form
/// and the value with its old-form Umbrae URIs in theirs. A PDS keeps a
/// record value as it was written, so a record written before the
/// `at:space/` form names other Umbrae records in the old one
/// (`umbrae_lexicons::upgrade_space_uris`); a stored URI may be old too.
fn upgraded(
    uri: &str,
    value: &serde_json::Value,
) -> Option<(SpaceRecordUri, std::collections::BTreeMap<String, Value>)> {
    let uri = crate::model::subject::umbrae_uri::normalize_stored(uri);
    let uri = SpaceRecordUri::parse(&uri).ok()?;
    let Ok(mut v) = to_drisl(value) else {
        return None;
    };
    umbrae_lexicons::upgrade_space_uris(&mut v);
    match v {
        Value::Map(map) => Some((uri, map)),
        _ => None,
    }
}

/// The record `value` at the Umbrae URI `uri`, as Umbrae's rules read it:
/// `None` for a URI or value they refuse, and for any record but a post or
/// a repost. The URIs it names are in the new form.
pub fn classify(uri: &str, value: &serde_json::Value) -> Option<HiddenRecord> {
    let (uri, map) = upgraded(uri, value)?;
    match validate_record(&uri, &map) {
        Ok(Some(Record::Post(p))) => Some(HiddenRecord::Post {
            quote: p.quote.as_ref().and_then(hidden_ref),
        }),
        Ok(Some(Record::Repost(r))) => {
            hidden_ref(&r.subject).map(|subject| HiddenRecord::Repost { subject })
        }
        // Not moderable here: a like, a group, a bookmark, a list or its
        // entry, an exemption, a profile, a follow, a gate, a community
        // feed, a list subscription; and the kinds Umbrae added (a
        // hidden block, status, verification, feed generator, starter pack
        // and list opt-out), which Umbrae's label rule takes no label on.
        Ok(Some(
            Record::Like(_)
            | Record::Group(_)
            | Record::Bookmark(_)
            | Record::List(_)
            | Record::ListItem(_)
            | Record::Exemption(_)
            | Record::Profile(_)
            | Record::Follow(_)
            | Record::Threadgate(_)
            | Record::Postgate(_)
            | Record::Feed(_)
            | Record::ListSubscription(_)
            | Record::Block(_)
            | Record::Status(_)
            | Record::Verification(_)
            | Record::FeedGenerator(_)
            | Record::Starterpack(_)
            | Record::ListOptOut(_),
        )) => None,
        // Another writer's in-space label (or one of cairn's own, read
        // back): never moderable, and never read as cairn's label. cairn
        // knows what it wrote from its own outbox.
        Ok(Some(Record::SpaceLabel(_))) => None,
        // A record type a later Umbrae adds: refused until cairn knows it.
        Ok(Some(_)) => None,
        Ok(None) | Err(_) => None,
    }
}

/// An Umbrae post's own fields, as Umbrae's rules read them: what the Post
/// card shows of it besides its facets and embed (which the same rules
/// checked).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HiddenPost {
    /// The text.
    pub text: String,
    /// `createdAt`.
    pub created_at: String,
    /// The languages.
    pub langs: Vec<String>,
}

/// What one stored version of an Umbrae record is, for the Post card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HiddenRead {
    /// A post Umbrae's rules accept.
    Post(HiddenPost),
    /// A repost Umbrae's rules accept.
    Repost,
    /// Anything Umbrae's rules refuse, or no post or repost.
    Refused,
}

/// The version `value` of the Umbrae record `uri`, as Umbrae's rules read
/// it for the Post card.
pub fn read(uri: &str, value: &serde_json::Value) -> HiddenRead {
    let Some((parsed, map)) = upgraded(uri, value) else {
        return HiddenRead::Refused;
    };
    match validate_record(&parsed, &map) {
        Ok(Some(Record::Post(p))) => HiddenRead::Post(HiddenPost {
            text: p.text,
            created_at: p.created_at,
            langs: p.langs,
        }),
        Ok(Some(Record::Repost(r))) if hidden_ref(&r.subject).is_some() => HiddenRead::Repost,
        _ => HiddenRead::Refused,
    }
}

/// The post the Umbrae repost `repost` reposts, from the versions of it
/// cairn holds (`subject_snapshot`), each read by Umbrae's rules
/// ([`classify`]). `None` when cairn holds no version Umbrae reads as a
/// repost, or when the versions it holds name different posts: either way
/// the reposted post can't be named (fail closed).
///
/// # Errors
///
/// A database error.
pub async fn reposted_post(
    conn: &mut sqlx::PgConnection,
    repost: &str,
) -> Result<Option<String>, sqlx::Error> {
    let blocks: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT value_cbor FROM subject_snapshot WHERE uri = $1")
            .bind(repost)
            .fetch_all(conn)
            .await?;
    let mut named: Option<String> = None;
    for block in blocks {
        let Ok(value) = crate::model::record::decode_block(&block) else {
            continue;
        };
        let json = crate::model::record::value_to_json(&value);
        let Some(HiddenRecord::Repost { subject }) = classify(repost, &json) else {
            continue;
        };
        match &named {
            Some(n) if *n != subject.uri => return Ok(None),
            Some(_) => {}
            None => named = Some(subject.uri),
        }
    }
    Ok(named)
}
