//! The records cairn keeps for an Umbrae labeler, built as lexicon JSON (the
//! value `umbrae_record.value` stores).
//!
//! | Collection | rkey | Built by |
//! |---|---|---|
//! | `tools.umbrae.labelerProfile` | `self` | [`profile`] |
//! | `tools.umbrae.labelerPolicies` | `self` | [`policies`] |
//! | `tools.umbrae.labelerReasons` | `self` | [`reasons`] |
//! | `tools.umbrae.labelerAudience` | TID ([`tid`]) | [`audience`] |
//! | `tools.umbrae.label` | TID ([`tid`]) | [`label`] |
//!
//! Every builder's output goes through [`super::check::check`] before it is
//! stored. A builder never truncates: a name past Umbrae's bounds fails
//! the check, and the save that asked for it is refused.

use std::collections::BTreeSet;

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{Value, json};

use crate::model::label_values::LabelValues;
use crate::model::labeler::registry::Kind;
use crate::model::reasons::{Locale, ReasonList, well_formed_token};
use crate::model::subject::PUBLIC_MODERABLE;

/// The rkey of the profile, policies and reasons records.
pub const SELF_RKEY: &str = umbrae_lexicons::SELF_RKEY;

/// The collections cairn writes, as `umbrae_record.collection` holds them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Collection {
    /// `tools.umbrae.label`.
    Label,
    /// `tools.umbrae.labelerProfile`.
    Profile,
    /// `tools.umbrae.labelerPolicies`.
    Policies,
    /// `tools.umbrae.labelerReasons`.
    Reasons,
    /// `tools.umbrae.labelerAudience`.
    Audience,
}

impl Collection {
    /// Every collection.
    pub const ALL: [Self; 5] = [
        Self::Label,
        Self::Profile,
        Self::Policies,
        Self::Reasons,
        Self::Audience,
    ];

    /// Its NSID.
    pub fn nsid(self) -> &'static str {
        match self {
            Self::Label => umbrae_lexicons::LABEL,
            Self::Profile => umbrae_lexicons::LABELER_PROFILE,
            Self::Policies => umbrae_lexicons::LABELER_POLICIES,
            Self::Reasons => umbrae_lexicons::LABELER_REASONS,
            Self::Audience => umbrae_lexicons::LABELER_AUDIENCE,
        }
    }

    /// The collection whose NSID is `nsid`, if cairn writes it.
    pub fn parse(nsid: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.nsid() == nsid)
    }
}

/// A datetime as Umbrae records carry it: RFC 3339, UTC, microseconds.
pub fn datetime(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Micros, true)
}

/// The TID sortable base32 alphabet.
const S32: &[u8; 32] = b"234567abcdefghijklmnopqrstuvwxyz";

/// The TID for `t` with clock id `seq mod 1024`: the rkey of a label or an
/// audience, from its `cts` (or save time) and its row's `seq`. No two
/// rows share a `seq`, so no two rows' TIDs collide.
pub fn tid(t: DateTime<Utc>, seq: i64) -> String {
    let micros = u64::try_from(t.timestamp_micros()).unwrap_or(0) & ((1 << 53) - 1);
    let clock = u64::try_from(seq.rem_euclid(1024)).unwrap_or(0);
    let mut v = (micros << 10) | clock;
    let mut out = [0u8; 13];
    for slot in out.iter_mut().rev() {
        *slot = S32[usize::try_from(v & 31).unwrap_or(0)];
        v >>= 5;
    }
    out.iter().map(|&b| char::from(b)).collect()
}

/// A profile image as the profile record refers to it: its CID in
/// `umbrae_image`, its type and its size in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Image<'a> {
    /// The image's CID.
    pub cid: &'a str,
    /// `image/png` or `image/jpeg`.
    pub mime: &'a str,
    /// Its size in bytes.
    pub size: i64,
}

fn blob(i: Image<'_>) -> Value {
    json!({
        "$type": "blob",
        "ref": { "$link": i.cid },
        "mimeType": i.mime,
        "size": i.size,
    })
}

/// What the profile record holds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Profile<'a> {
    /// The display name.
    pub display_name: Option<&'a str>,
    /// The description.
    pub description: Option<&'a str>,
    /// The avatar.
    pub avatar: Option<Image<'a>>,
    /// The banner.
    pub banner: Option<Image<'a>>,
}

/// The `tools.umbrae.labelerProfile` record, with its first save's
/// `created_at`.
pub fn profile(p: &Profile<'_>, created_at: &str) -> Value {
    let mut r = json!({
        "$type": umbrae_lexicons::LABELER_PROFILE,
        "createdAt": created_at,
    });
    if let Some(n) = p.display_name {
        r["displayName"] = json!(n);
    }
    if let Some(d) = p.description {
        r["description"] = json!(d);
    }
    if let Some(i) = p.avatar {
        r["avatar"] = blob(i);
    }
    if let Some(i) = p.banner {
        r["banner"] = blob(i);
    }
    r
}

/// The `tools.umbrae.labelerPolicies` record: the label values and their
/// definitions, as the public service record carries them, and the report
/// lists. A moderation labeler takes reports on accounts and records, on
/// the public collections apps report and on Umbrae posts and reposts; a labels-only
/// labeler's three lists are present and empty. An Umbrae twin
/// (`umbrae_only`) takes reports on Umbrae posts and reposts only. No
/// `labelKey`: Umbrae labels carry no signature.
pub fn policies(
    kind: Kind,
    umbrae_only: bool,
    reasons: &ReasonList,
    labels: &LabelValues,
    created_at: &str,
) -> Value {
    let (reason_types, subject_types, collections): (Vec<&str>, Vec<&str>, Vec<&str>) = match kind {
        Kind::Moderation if umbrae_only => (
            reasons.tokens(),
            vec!["record"],
            vec![umbrae_lexicons::POST, umbrae_lexicons::REPOST],
        ),
        Kind::Moderation => (
            reasons.tokens(),
            vec!["account", "record"],
            PUBLIC_MODERABLE
                .into_iter()
                .chain([umbrae_lexicons::POST, umbrae_lexicons::REPOST])
                .collect(),
        ),
        Kind::LabelsOnly => (Vec::new(), Vec::new(), Vec::new()),
    };
    json!({
        "$type": umbrae_lexicons::LABELER_POLICIES,
        "policies": {
            "labelValues": labels.identifiers(),
            "labelValueDefinitions": labels.service_record_definitions(),
        },
        "reasonTypes": reason_types,
        "subjectTypes": subject_types,
        "subjectCollections": collections,
        "createdAt": created_at,
    })
}

/// Umbrae's localized strings from cairn's: `name` is the title, and a
/// missing description is `""`, as the service record's definitions have it.
fn locales(l: &[Locale]) -> Vec<Value> {
    l.iter()
        .map(|l| {
            json!({
                "lang": l.lang,
                "title": l.name,
                "description": l.description.clone().unwrap_or_default(),
            })
        })
        .collect()
}

/// The `tools.umbrae.labelerReasons` record from cairn's nested reason set,
/// flattened: the groups in their order (a group id listed twice keeps its
/// first entry), then each accepted reason in its order, naming its group
/// only when that group is listed.
pub fn reasons(list: &ReasonList, created_at: &str) -> Value {
    let mut ids = BTreeSet::new();
    let groups: Vec<Value> = list
        .groups
        .iter()
        .filter(|g| ids.insert(g.id.as_str()))
        .map(|g| json!({ "id": g.id, "locales": locales(&g.locales) }))
        .collect();
    let mut seen = BTreeSet::new();
    let reasons: Vec<Value> = list
        .reasons
        .iter()
        .filter(|r| well_formed_token(&r.token) && seen.insert(r.token.as_str()))
        .map(|r| {
            let mut v = json!({ "type": r.token, "locales": locales(&r.locales) });
            if ids.contains(r.group.as_str()) {
                v["group"] = json!(r.group);
            }
            v
        })
        .collect();
    json!({
        "$type": umbrae_lexicons::LABELER_REASONS,
        "reasons": reasons,
        "groups": groups,
        "createdAt": created_at,
    })
}

/// The `tools.umbrae.labelerAudience` record: a permitted list of accounts
/// for restricted labels. Its id is its rkey.
pub fn audience(name: Option<&str>, members: &BTreeSet<String>, created_at: &str) -> Value {
    let mut r = json!({
        "$type": umbrae_lexicons::LABELER_AUDIENCE,
        "members": members,
        "createdAt": created_at,
    });
    if let Some(n) = name {
        r["name"] = json!(n);
    }
    r
}

/// One label as [`label`] builds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Label<'a> {
    /// The labeler's Umbrae id.
    pub src: &'a str,
    /// The subject: a DID, a public record's URI or an Umbrae post's.
    pub uri: &'a str,
    /// The value.
    pub val: &'a str,
    /// Whether it negates the value.
    pub neg: bool,
    /// When it was made: the event clock, read after the chain-tip lock.
    pub cts: DateTime<Utc>,
    /// When it expires.
    pub exp: Option<DateTime<Utc>>,
    /// The audience (an audience record's rkey) that alone may see it.
    pub audience: Option<&'a str>,
}

/// A `tools.umbrae.label` record. It carries no `cid`, so it applies to the
/// subject whatever its version, and no `sig`. `cts` and `exp` are written
/// with microseconds.
pub fn label(l: &Label<'_>) -> Value {
    let mut r = json!({
        "$type": umbrae_lexicons::LABEL,
        "ver": 1,
        "src": l.src,
        "uri": l.uri,
        "val": l.val,
        "cts": datetime(l.cts),
    });
    if l.neg {
        r["neg"] = json!(true);
    }
    if let Some(e) = l.exp {
        r["exp"] = json!(datetime(e));
    }
    if let Some(a) = l.audience {
        r["audience"] = json!(a);
    }
    r
}
