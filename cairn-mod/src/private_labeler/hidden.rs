//! Umbrae's own reading of a hidden record cairn reads from prism.
//!
//! Every version E5 serves for a hidden subject is checked here with
//! Umbrae's record rules (`umbrae_lexicons::validate_record`) before cairn
//! keeps it, and the subject screen takes a hidden post's quote, or a
//! repost's post, from the same reading. Only a post and a repost are
//! moderable; every other Umbrae record (a like, a list, a profile, a
//! follow, a gate) and any type a later Umbrae adds is refused.

use umbrae_core::drisl::Value;
use umbrae_core::uri::SpaceRecordUri;
use umbrae_lexicons::{Record, StrongRef, validate_record};

use super::lex::to_drisl;

/// A hidden post another hidden record names: its URI and CID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HiddenRef {
    /// The post's URI.
    pub uri: String,
    /// The CID named.
    pub cid: String,
}

/// A moderable hidden record, as Umbrae's rules read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HiddenRecord {
    /// A hidden post, and the hidden post it quotes, if any (always one in
    /// its own Umbrae: Umbrae refuses any other).
    Post {
        /// The quoted hidden post. A quote of a public record is `None`.
        quote: Option<HiddenRef>,
    },
    /// A hidden repost, and the post it reposts (always one in its own
    /// Umbrae).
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

/// The record `value` at the hidden URI `uri`, as Umbrae's rules read it:
/// `None` for a URI or value they refuse, and for any record but a post or
/// a repost.
pub fn classify(uri: &str, value: &serde_json::Value) -> Option<HiddenRecord> {
    let uri = SpaceRecordUri::parse(uri).ok()?;
    let Ok(Value::Map(map)) = to_drisl(value) else {
        return None;
    };
    match validate_record(&uri, &map) {
        Ok(Some(Record::Post(p))) => Some(HiddenRecord::Post {
            quote: p.quote.as_ref().and_then(hidden_ref),
        }),
        Ok(Some(Record::Repost(r))) => {
            hidden_ref(&r.subject).map(|subject| HiddenRecord::Repost { subject })
        }
        // Not moderable here: a like, a group, a bookmark, a list or its
        // entry, an exemption, a profile, a follow, a gate.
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
            | Record::Postgate(_),
        )) => None,
        // A record type a later Umbrae adds: refused until cairn knows it.
        Ok(Some(_)) => None,
        Ok(None) | Err(_) => None,
    }
}
