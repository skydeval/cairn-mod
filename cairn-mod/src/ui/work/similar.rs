//! Select similar: the Media wall's way to tick, on the server, every case
//! on the wall that shares a key with a chosen one.
//!
//! **The keys** ([`Key`]):
//!
//! - **a shared image:** a media CID the two cases both carry, whichever
//!   accounts posted them: the CIDs of the post's own media (the wall's
//!   thumbnails), with the subject status's `blob_cids`; or the same bytes
//!   under another CID, by the `sha256` cairn stored when it fetched them
//!   (`subject_blob`);
//! - **a shared link:** a web link both posts carry, by a link facet or an
//!   external link card ([`preview::links_of`]);
//! - **the account's age:** both accounts' profiles say they were created
//!   under a day, a week or a month ago, in the same bucket ([`Age`]).
//!   The age is read from the profile record cairn captured; with none it
//!   is unknown, matches nothing, and is never fetched on render.
//!
//! Everything is read from stored rows; nothing here fetches over the
//! network. A kryphocron or Umbrae post the member may not read
//! ([`crate::model::opened`]) has no image and no link key.

#![deny(clippy::wildcard_enum_match_arm)]

use std::collections::HashSet;

use chrono::{DateTime, Duration, Utc};
use sqlx::PgPool;

use crate::error::Error;
use crate::model::opened::{self, Reader};
use crate::model::subject::{Subject, SubjectKind};
use crate::ui::case::CaseSummary;
use crate::ui::preview::{self, Viewing};
use crate::ui::subject::parse_shown;

/// What two cases may share.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Key {
    /// An image (or video): the same CID or the same bytes.
    Image,
    /// A web link.
    Link,
    /// Accounts of the same young age.
    Age,
}

impl Key {
    /// Every key, in the order shown.
    pub const ALL: [Self; 3] = [Self::Image, Self::Link, Self::Age];

    /// Its name in a link (`by=`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Image => "image",
            Self::Link => "link",
            Self::Age => "age",
        }
    }

    /// The key `by=` names, or `None` (any key).
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == s.trim())
    }

    /// What a link narrowing to it says.
    #[must_use]
    pub fn only(self) -> &'static str {
        match self {
            Self::Image => "the same image only",
            Self::Link => "a shared link only",
            Self::Age => "the account's age only",
        }
    }
}

/// How long ago an account says it was created.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Age {
    /// Under a day.
    Day,
    /// Under a week.
    Week,
    /// Under 30 days.
    Month,
    /// 30 days or more.
    Older,
    /// No profile captured, no `createdAt`, or one that does not read as a
    /// time (or lies in the future).
    Unknown,
}

impl Age {
    /// The bucket of `created` (a profile's `createdAt`) at `now`.
    #[must_use]
    pub fn of(created: &str, now: DateTime<Utc>) -> Self {
        let Ok(t) = DateTime::parse_from_rfc3339(created.trim()) else {
            return Self::Unknown;
        };
        let age = now - t.with_timezone(&Utc);
        if age < Duration::zero() {
            Self::Unknown
        } else if age < Duration::days(1) {
            Self::Day
        } else if age < Duration::days(7) {
            Self::Week
        } else if age < Duration::days(30) {
            Self::Month
        } else {
            Self::Older
        }
    }

    /// A young account's bucket: the only ones that match.
    #[must_use]
    pub fn is_young(self) -> bool {
        matches!(self, Self::Day | Self::Week | Self::Month)
    }

    /// The bucket in words, for a young account.
    #[must_use]
    pub fn words(self) -> &'static str {
        match self {
            Self::Day => "Account under a day old",
            Self::Week => "Account under a week old",
            Self::Month => "Account under a month old",
            Self::Older | Self::Unknown => "",
        }
    }
}

/// One case's keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keys {
    /// Its media CIDs.
    pub cids: HashSet<String>,
    /// The sha256 of its media cairn fetched.
    pub hashes: HashSet<Vec<u8>>,
    /// Its web links.
    pub links: HashSet<String>,
    /// Its account's age.
    pub age: Age,
}

impl Default for Keys {
    fn default() -> Self {
        Self {
            cids: HashSet::new(),
            hashes: HashSet::new(),
            links: HashSet::new(),
            age: Age::Unknown,
        }
    }
}

/// The keys `a` and `b` share, of `by` (any key for `None`), in
/// [`Key::ALL`]'s order.
#[must_use]
pub fn shared(a: &Keys, b: &Keys, by: Option<Key>) -> Vec<Key> {
    Key::ALL
        .into_iter()
        .filter(|k| by.is_none_or(|b| b == *k))
        .filter(|k| match k {
            Key::Image => !a.cids.is_disjoint(&b.cids) || !a.hashes.is_disjoint(&b.hashes),
            Key::Link => !a.links.is_disjoint(&b.links),
            Key::Age => a.age.is_young() && a.age == b.age,
        })
        .collect()
}

/// What a case's chip says it shares with the chosen one.
#[must_use]
pub fn why(k: Key, keys: &Keys) -> &'static str {
    match k {
        Key::Image => "Same image",
        Key::Link => "Same link",
        Key::Age => keys.age.words(),
    }
}

/// The CID of one of cairn's media paths (its last segment).
#[must_use]
pub fn cid_of(src: &str) -> Option<&str> {
    src.rsplit('/').next().filter(|c| !c.is_empty())
}

/// The keys of each of `cases` (in order) for member `viewer` on labeler
/// `labeler_id`, judged at `now`: only those `by` needs (every key for
/// `None`), so a narrowed choice reads less.
///
/// # Errors
///
/// A database error.
pub async fn gather(
    pool: &PgPool,
    labeler_id: i64,
    viewer: &str,
    cases: &[CaseSummary],
    by: Option<Key>,
    now: DateTime<Utc>,
) -> Result<Vec<Keys>, Error> {
    let wants = |k: Key| by.is_none_or(|b| b == k);
    let mut out: Vec<Keys> = cases
        .iter()
        .map(|c| Keys {
            cids: c
                .media
                .iter()
                .filter_map(|m| cid_of(&m.src))
                .map(str::to_owned)
                .collect(),
            age: if wants(Key::Age) {
                Age::of(&c.author.created, now)
            } else {
                Age::Unknown
            },
            ..Keys::default()
        })
        .collect();
    let mut subjects: Vec<Option<Subject>> = cases
        .iter()
        .map(|c| parse_shown(&c.key.subject, c.key.convo.as_deref()))
        .collect();
    // A closed post is left out before any of its keys is read.
    let posts: Vec<String> = subjects
        .iter()
        .flatten()
        .filter_map(crate::ui::subject::record_uri)
        .collect();
    let open = {
        let mut conn = pool.acquire().await?;
        opened::may_read_among(&mut conn, Reader::Member(viewer), &posts).await?
    };
    for (k, subject) in out.iter_mut().zip(&mut subjects) {
        let uri = subject.as_ref().and_then(crate::ui::subject::record_uri);
        if uri.is_some_and(|u| !open.has(&u)) {
            k.cids.clear();
            *subject = None;
        }
    }
    if wants(Key::Image) {
        image_keys(pool, labeler_id, cases, &subjects, &mut out).await?;
    }
    if wants(Key::Link) {
        let mut conn = pool.acquire().await?;
        let viewing = Viewing::of(&mut conn, viewer).await?;
        for (k, subject) in out.iter_mut().zip(&subjects) {
            let Some(subject) = subject else { continue };
            let SubjectKind::Record(r) = subject.kind() else {
                continue;
            };
            let uri = format!("at://{}/{}", subject.did(), r.path());
            let t = preview::compact(&mut conn, &uri, viewing).await?;
            if let Some(card) = &t.post {
                k.links = preview::links_of(card).into_iter().collect();
            }
        }
    }
    Ok(out)
}

/// The subject statuses' `blob_cids` added to each case's CIDs, then the
/// stored `sha256` of every CID.
async fn image_keys(
    pool: &PgPool,
    labeler_id: i64,
    cases: &[CaseSummary],
    subjects: &[Option<Subject>],
    out: &mut [Keys],
) -> Result<(), Error> {
    let dids: Vec<String> = cases.iter().map(|c| c.account_did.clone()).collect();
    let rows: Vec<(String, String, String, Vec<String>)> = sqlx::query_as(
        "SELECT did, record_path, convo_id, blob_cids FROM moderation_subject_status
         WHERE labeler_id = $1 AND did = ANY($2) AND cardinality(blob_cids) > 0",
    )
    .bind(labeler_id)
    .bind(&dids)
    .fetch_all(pool)
    .await?;
    for (k, subject) in out.iter_mut().zip(subjects) {
        let Some(subject) = subject else { continue };
        let key = subject.status_key();
        let [d, p, c] = key.columns();
        for (_, _, _, cids) in rows
            .iter()
            .filter(|(rd, rp, rc, _)| rd == d && rp == p && rc == c)
        {
            k.cids.extend(cids.iter().cloned());
        }
    }
    let mut by_did: Vec<String> = Vec::new();
    let mut by_cid: Vec<String> = Vec::new();
    for (k, c) in out.iter().zip(cases) {
        for cid in &k.cids {
            by_did.push(c.account_did.clone());
            by_cid.push(cid.clone());
        }
    }
    if by_cid.is_empty() {
        return Ok(());
    }
    let hashes: Vec<(String, String, Vec<u8>)> = sqlx::query_as(
        "SELECT b.did, b.cid, b.sha256 FROM subject_blob b
         JOIN unnest($1::text[], $2::text[]) AS k(did, cid) ON b.did = k.did AND b.cid = k.cid
         WHERE b.sha256 IS NOT NULL",
    )
    .bind(&by_did)
    .bind(&by_cid)
    .fetch_all(pool)
    .await?;
    for (k, c) in out.iter_mut().zip(cases) {
        for (did, cid, sha) in &hashes {
            if *did == c.account_did && k.cids.contains(cid) {
                k.hashes.insert(sha.clone());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> Keys {
        Keys::default()
    }

    fn set(v: &[&str]) -> HashSet<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    /// Each key matches on its own, and only when it is shared: an image by
    /// CID or by bytes, a link, a young account's same bucket.
    #[test]
    fn each_key_matches_only_what_is_shared() {
        let a = Keys {
            cids: set(&["bafkone", "bafktwo"]),
            hashes: [vec![1u8; 32]].into_iter().collect(),
            links: set(&["https://spam.example/"]),
            age: Age::Week,
        };
        // The same CID, from another account.
        let b = Keys {
            cids: set(&["bafktwo"]),
            ..keys()
        };
        assert_eq!(shared(&a, &b, None), [Key::Image]);
        // The same bytes under another CID.
        let c = Keys {
            cids: set(&["bafkother"]),
            hashes: [vec![1u8; 32]].into_iter().collect(),
            ..keys()
        };
        assert_eq!(shared(&a, &c, None), [Key::Image]);
        // A shared link.
        let d = Keys {
            links: set(&["https://elsewhere.example/", "https://spam.example/"]),
            ..keys()
        };
        assert_eq!(shared(&a, &d, None), [Key::Link]);
        // A young account of the same bucket; not another bucket, not old,
        // not unknown.
        let e = Keys {
            age: Age::Week,
            ..keys()
        };
        assert_eq!(shared(&a, &e, None), [Key::Age]);
        for age in [Age::Day, Age::Month, Age::Older, Age::Unknown] {
            let f = Keys { age, ..keys() };
            assert!(shared(&a, &f, None).is_empty(), "{age:?}");
        }
        let old = Keys {
            age: Age::Older,
            ..keys()
        };
        assert!(shared(&old, &old, None).is_empty());
        let unknown = keys();
        assert!(shared(&unknown, &unknown, None).is_empty());
        // Nothing shared, nothing matched.
        let g = Keys {
            cids: set(&["bafkthree"]),
            links: set(&["https://other.example/"]),
            age: Age::Day,
            ..keys()
        };
        assert!(shared(&a, &g, None).is_empty());
        // All three at once, and `by` narrows to one.
        let h = Keys {
            cids: set(&["bafkone"]),
            links: set(&["https://spam.example/"]),
            age: Age::Week,
            ..keys()
        };
        assert_eq!(shared(&a, &h, None), [Key::Image, Key::Link, Key::Age]);
        for k in Key::ALL {
            assert_eq!(shared(&a, &h, Some(k)), [k]);
            assert_eq!(Key::parse(k.as_str()), Some(k));
        }
        assert_eq!(shared(&a, &b, Some(Key::Link)), Vec::<Key>::new());
        assert_eq!(Key::parse(""), None);
        assert_eq!(cid_of("/ui/media/public/did:plc:a/bafkx"), Some("bafkx"));
    }

    #[test]
    fn an_accounts_age_is_bucketed_from_its_profile() {
        let now = DateTime::parse_from_rfc3339("2026-11-20T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(Age::of("2026-11-20T01:00:00.000Z", now), Age::Day);
        assert_eq!(Age::of("2026-11-15T12:00:00Z", now), Age::Week);
        assert_eq!(Age::of("2026-11-01T12:00:00Z", now), Age::Month);
        assert_eq!(Age::of("2026-01-01T12:00:00Z", now), Age::Older);
        // No profile, no time, or a time in the future: unknown.
        assert_eq!(Age::of("", now), Age::Unknown);
        assert_eq!(Age::of("yesterday", now), Age::Unknown);
        assert_eq!(Age::of("2027-01-01T00:00:00Z", now), Age::Unknown);
        assert!(!Age::Unknown.is_young() && !Age::Older.is_young());
    }

    #[test]
    fn a_posts_links_are_its_link_facets_and_card() {
        use crate::ui::preview::{External, PostCard, Segment};
        let seg = |text: &str, href: &str, kind| Segment {
            text: text.to_owned(),
            href: href.to_owned(),
            kind,
        };
        let c = PostCard {
            text: vec![
                seg("see ", "", ""),
                seg("spam.example", "https://spam.example/", "link"),
                seg("@al", "/ui/subject?subject=did", "mention"),
                seg("again", "https://spam.example/", "link"),
            ],
            external: Some(External {
                href: "https://card.example/".to_owned(),
                ..External::default()
            }),
            ..PostCard::default()
        };
        assert_eq!(
            preview::links_of(&c),
            ["https://spam.example/", "https://card.example/"]
        );
        // A card whose URL is not a web link adds nothing.
        let none = PostCard {
            external: Some(External::default()),
            ..PostCard::default()
        };
        assert!(preview::links_of(&none).is_empty());
    }
}
