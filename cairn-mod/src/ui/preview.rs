//! The Post card: the reported subject as a client shows it, at the top of
//! the report screen and the subject screen (`templates/post_preview.html`).
//!
//! Built only from what cairn already holds; nothing here fetches:
//!
//! - **the thread**: the posts above the focused one, oldest first, each
//!   compact (avatar, name, handle, relative time, the post) with a line
//!   joining the avatars, as a client's thread view shows them. Above a
//!   public post, up to two: what the shown version replies to, then that
//!   post's parent; the walk stops at the first closed post, whose stored
//!   version is not read. Above a kryphocron or Umbrae post, the posts its
//!   report opened ([`thread_above`]), ten at a time with "Show earlier",
//!   then the public posts where they end. A post cairn has not captured is a
//!   short "not captured" stub with a link to its subject screen;
//! - **the version shown**: the record's current version where cairn holds
//!   it, else the newest captured one; on a report screen, when the report
//!   names another version, the card says "edited since the report" and
//!   offers the reported version (closed, below);
//! - **the author**: the handle cairn's stored DID document gives, and the
//!   display name, avatar and bio of the author's profile record when cairn
//!   captured one. The avatar is loaded only through cairn's public media
//!   path (same origin, the CSP unchanged); without a captured profile there
//!   is none;
//! - **the post**: its text with its facets (links, mentions and tags; a
//!   link only for an `http(s)` URL, a mention to the subject screen), its
//!   images with their alt text (a gallery's too, with a note when it holds
//!   something other than images), a video, an external link card, a quote
//!   (built from the quoted record's captured version, else a link to its
//!   subject screen), "Replying to …", `createdAt` (absolute on the focused
//!   post), and the labels in force; "Open in" the client when one is
//!   set ([`super::client`]);
//! - **media is blurred**: every image, video and link thumbnail renders
//!   blurred under a "Show media" control (`templates/media_veil.html`, a
//!   `<details>` toggle, so no script), revealed one item at a time by a
//!   click or key on that control only; a video never autoplays and loads
//!   nothing until played. `<html data-veil="off">` turns the blur off for
//!   a member who chooses that (restricted media stays a placeholder);
//! - **a kryphocron or Umbrae post shows only while it is open**
//!   ([`crate::model::opened`]): asked once per post, before anything of it
//!   is read, a quoted or reposted one as its own post. A closed one is its
//!   URI, its author and [`CLOSED_WORDS`], the same whether or not cairn
//!   holds a copy. A viewer who is not on the moderation team sees
//!   [`NOT_SHOWN`] in its place;
//! - **an open kryphocron post** is decoded from the stored block as the card
//!   is built ([`crate::decode::decode`]) and shown as any post is, its media
//!   through cairn's kryphocron media path
//!   ([`crate::media::kryphocron::kryphocron_path`]); a block that does not
//!   decode says so. Decoded content lives only in this response;
//! - **an open Umbrae post** shows from the versions cairn holds (read
//!   from E5, never a public source), each read by Umbrae's own record rules
//!   (`umbrae_labeler::posts::read`): its text, facets, embed and
//!   languages, its media through cairn's Umbrae media path
//!   ([`crate::media::umbrae_blobs::umbrae_path`]), its author its `<author>`
//!   segment (never the Umbrae's owner). With no version held the card says
//!   cairn holds no copy of it yet; a version Umbrae's rules refuse (and any
//!   version, in a build without Umbrae support) says so. An Umbrae repost
//!   says it is a repost; its post shows in the Reposted post section and,
//!   on a work layout, inside the case ([`Preview::reposted`]);
//! - **an account** shows its profile card (display name, handle, avatar,
//!   bio) where cairn captured the profile record, else its handle and DID.
//!
//! Every value is escaped by the template; nothing from a record is marked
//! safe.

#![deny(clippy::wildcard_enum_match_arm)]

#[cfg(all(test, feature = "umbrae"))]
mod umbrae_tests;

use askama::Template;
use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::PgConnection;

use super::subject::SubjectView;
use crate::model::cid::BlobCid;
use crate::model::opened::{self, CLOSED_WORDS, Reader};
use crate::model::openings::{self, How};
use crate::model::record::{decode_block, value_to_json};
use crate::model::subject::{
    Subject, SubjectKind, UmbraeKind, is_umbrae_uri, umbrae_author_segment,
};
use crate::xrpc::compat;

/// A profile record's path under its DID.
pub const PROFILE_PATH: &str = "app.bsky.actor.profile/self";

/// How many posts above a focused public post the thread shows.
pub const ANCESTORS: usize = 2;

/// In place of a kryphocron or Umbrae post, for a viewer who is not on the
/// moderation team.
pub const NOT_SHOWN: &str = "A kryphocron post. Its content is shown to the moderation team only.";

/// An Umbrae post cairn holds no version of.
pub const NO_COPY: &str = "cairn holds no copy of this post yet.";

/// An Umbrae version Umbrae's rules do not read as a post or a repost.
pub const REFUSED: &str = "cairn does not read this stored version as an Umbrae post.";

/// Which media path a post's blobs load from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MediaTier {
    /// The public path.
    Public,
    /// The kryphocron path (a kryphocron post's).
    Kryphocron,
    /// The Umbrae path (an Umbrae post's).
    Umbrae,
}

/// Why a stored version shows no content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unread {
    /// The block does not decode.
    Block,
    /// An Umbrae version Umbrae's rules refuse.
    Refused,
    /// An Umbrae repost: no text of its own (only a build with Umbrae
    /// support reads one).
    #[cfg_attr(not(feature = "umbrae"), allow(dead_code))]
    Repost,
}

/// The author of `uri`: an Umbrae post's `<author>` segment (never the
/// Umbrae's owner, its URI's authority; empty when it has none), else the
/// URI's authority.
pub fn author_of(uri: &str) -> String {
    if is_umbrae_uri(uri) {
        return umbrae_author_segment(uri).unwrap_or_default().to_owned();
    }
    crate::ui::nav::account_of(uri)
}

/// One run of a post's text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    /// The text.
    pub text: String,
    /// Where it links, or empty.
    pub href: String,
    /// `link`, `mention`, `tag`, or empty for plain text.
    pub kind: &'static str,
}

/// An image or video.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaLine {
    /// cairn's public, kryphocron or Umbrae media path.
    pub src: String,
    /// The alt text, or empty.
    pub alt: String,
    /// Restricted: the card renders a placeholder and no media URL at all,
    /// so nothing is fetched. No code path sets it, and the placeholder's
    /// Reveal button is inert.
    pub restricted: bool,
}

/// An external link card.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct External {
    /// The link (an `http(s)` URL), or empty when it is none.
    pub href: String,
    /// The URL as given.
    pub uri: String,
    /// The title.
    pub title: String,
    /// The description.
    pub description: String,
    /// The URL's host.
    pub domain: String,
    /// The thumbnail's media path, or empty.
    pub thumb: String,
}

/// A quoted record.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Quote {
    /// The quoted record's subject screen.
    pub href: String,
    /// Its at-URI.
    pub uri: String,
    /// Its author's DID (shown by its handle, [`super::handles`]).
    pub author: String,
    /// Its text, or empty.
    pub text: String,
    /// cairn captured a version of it.
    pub captured: bool,
    /// A note in place of its text (a closed post, or a version that does
    /// not read), or empty.
    pub note: String,
}

/// A link with its text.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LinkLine {
    /// The text.
    pub text: String,
    /// Where it links.
    pub href: String,
}

/// An author or an account.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Author {
    /// The display name, or empty.
    pub name: String,
    /// The DID (shown by its handle, [`super::handles`]).
    pub did: String,
    /// The avatar's public path, or empty.
    pub avatar: String,
    /// The bio, or empty.
    pub bio: String,
    /// The account's subject screen.
    pub href: String,
    /// The captured profile record's `createdAt` as it gives it, or empty
    /// (no profile captured, or none given).
    pub created: String,
}

/// One version of a record, as a client shows it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PostCard {
    /// The record's URI.
    pub uri: String,
    /// The version's CID.
    pub cid: String,
    /// `createdAt` as the record gives it, or empty.
    pub created: String,
    /// `createdAt` as a client shows it on a focused post ("5:31 PM · Nov
    /// 13, 2026 UTC"), or empty.
    pub created_long: String,
    /// `createdAt` relative to now ("3h"), or empty.
    pub created_ago: String,
    /// The languages, comma-separated, or empty.
    pub langs: String,
    /// "Replying to …".
    pub reply_to: Option<LinkLine>,
    /// The text with its facets.
    pub text: Vec<Segment>,
    /// The images.
    pub images: Vec<MediaLine>,
    /// A video.
    pub video: Option<MediaLine>,
    /// An external link card.
    pub external: Option<External>,
    /// A quoted record.
    pub quote: Option<Quote>,
    /// Another app's public record, or a profile link, as text and links
    /// ([`super::app_record`]).
    pub app: Option<super::app_record::AppRecord>,
    /// A kryphocron-tier post (shown decoded).
    pub kryphocron: bool,
    /// An Umbrae post or repost.
    pub umbrae: bool,
    /// An Umbrae repost (no text of its own).
    pub repost: bool,
    /// An Umbrae version Umbrae's rules refuse ([`REFUSED`]).
    pub refused: bool,
    /// Notes on the decoded content (a dropped field, clear fields that
    /// disagree with it).
    pub notes: Vec<String>,
    /// The stored block does not decode.
    pub unreadable: bool,
    /// Shown compact, as a thread's ancestor (no reply line or meta line).
    pub compact: bool,
}

impl PostCard {
    /// The name of its video, which a reported moment asks for
    /// ([`super::moment`]).
    #[must_use]
    pub fn video_key(&self) -> String {
        super::moment::video_key(&self.uri, &self.cid)
    }

    /// It draws the record's own content: it decoded, and is no repost.
    #[must_use]
    pub fn draws(&self) -> bool {
        !(self.unreadable || self.refused || self.repost)
    }

    /// The posts whose content this version of `uri` draws: its own, and the
    /// quoted one's when its text shows.
    fn posts(&self, uri: &str) -> Vec<String> {
        if !self.draws() {
            return Vec::new();
        }
        let quoted = self
            .quote
            .iter()
            .filter(|q| q.captured && q.note.is_empty() && !q.text.is_empty())
            .map(|q| q.uri.clone());
        std::iter::once(uri.to_owned()).chain(quoted).collect()
    }
}

/// A post above the focused one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ThreadPost {
    /// Its at-URI.
    pub uri: String,
    /// Its subject screen.
    pub href: String,
    /// Its author.
    pub author: Author,
    /// What shows in place of a post this viewer may not read, or empty. With
    /// it, nothing else of the post is filled in.
    pub closed: &'static str,
    /// Its newest captured version, or `None` when cairn holds none.
    pub post: Option<PostCard>,
}

impl ThreadPost {
    /// The posts whose content it draws, for the openings log
    /// ([`crate::model::openings::show`]).
    #[must_use]
    pub fn posts(&self) -> Vec<String> {
        self.post
            .as_ref()
            .map(|c| c.posts(&self.uri))
            .unwrap_or_default()
    }
}

/// The posts above a kryphocron or Umbrae post that its report opened.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Above {
    /// The posts, oldest first.
    pub posts: Vec<ThreadPost>,
    /// The page of the posts above these ([`super::context::ABOVE_PATH`]), or
    /// empty.
    pub earlier: String,
    /// Why the list ends where it does ([`AT_LIMIT`], [`STILL_LOOKING`]), or
    /// empty.
    pub note: &'static str,
    /// The part of the page it is on, which its control's id carries.
    pub slot: &'static str,
}

/// Where the posts a report opened end.
pub const NO_MORE: &str = "No more posts are open above these.";

impl Above {
    /// What the last page says above its first post.
    pub fn end(&self) -> &'static str {
        if self.note.is_empty() {
            NO_MORE
        } else {
            self.note
        }
    }
}

/// The parts of a page that show a thread.
pub const SLOTS: [&str; 2] = ["post", "context"];

/// A thread that ends at the most posts one report opens.
pub const AT_LIMIT: &str = "A report opens at most 50 posts above the reported one.";

/// A thread whose next post up is still being looked for.
pub const STILL_LOOKING: &str = "cairn is still looking for the post above.";

/// The Post card.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Preview {
    /// The record's or the Umbrae post's URI, or empty.
    pub uri: String,
    /// A record or an Umbrae post (else an account's profile card).
    pub is_record: bool,
    /// An Umbrae post or repost: with no version held the card says
    /// [`NO_COPY`].
    pub umbrae: bool,
    /// An Umbrae repost's post, for the moderation team (a work layout's
    /// case shows it; the subject screen's Reposted post section does
    /// there).
    pub reposted: Option<ThreadPost>,
    /// The author, or the account.
    pub author: Author,
    /// The record's collection, or empty.
    pub collection: String,
    /// What shows in place of a post this viewer may not read, or empty. With
    /// it, nothing read from a stored version is filled in.
    pub closed: &'static str,
    /// The posts above the shown version, oldest first.
    pub ancestors: Vec<ThreadPost>,
    /// The page of the posts above those, or empty ([`Above::earlier`]).
    pub earlier: String,
    /// Why they end where they do, or empty ([`Above::note`]).
    pub thread_note: &'static str,
    /// The version shown, or `None` when cairn holds none.
    pub post: Option<PostCard>,
    /// The version the report names, when it is not the one shown.
    pub reported: Option<PostCard>,
    /// The report names a version cairn does not hold.
    pub reported_missing: String,
    /// "Deleted at the author's PDS …", or empty.
    pub deleted: String,
    /// The labels in force.
    pub labels: Vec<String>,
    /// The subject in the client ([`super::client`]), or empty.
    pub client_href: String,
    /// The client's name, for "Open in ...".
    pub client_name: String,
}

impl Preview {
    /// The posts whose content the card draws, its reported version's quote
    /// included, for the openings log ([`crate::model::openings::show`]). The
    /// posts above it ([`Preview::above_posts`]) and the reposted one are left
    /// to the screens that draw them.
    #[must_use]
    pub fn posts(&self) -> Vec<String> {
        self.post
            .iter()
            .chain(&self.reported)
            .flat_map(|c| c.posts(&self.uri))
            .collect()
    }

    /// The posts whose content the thread above it draws.
    #[must_use]
    pub fn above_posts(&self) -> Vec<String> {
        self.ancestors.iter().flat_map(ThreadPost::posts).collect()
    }

    /// The posts whose content the reposted post draws.
    #[must_use]
    pub fn reposted_posts(&self) -> Vec<String> {
        self.reposted
            .as_ref()
            .map(ThreadPost::posts)
            .unwrap_or_default()
    }
}

/// The Post card, rendered.
#[derive(Template)]
#[template(path = "post_preview.html")]
pub struct PreviewTemplate<'a> {
    /// The card.
    pub p: &'a Preview,
    /// It is a draggable card of a layout (its heading carries the handle).
    pub sortable: bool,
    /// The handle's card name.
    pub card_label: &'a str,
}

/// One post's body (text, media, quote, meta), rendered alone: the Context
/// section's entries.
#[derive(Template)]
#[template(path = "post_body.html")]
pub struct PostBodyTemplate<'a> {
    /// The post.
    pub c: &'a PostCard,
}

/// A compact post with its author (a context entry), rendered.
#[derive(Template)]
#[template(path = "post_compact.html")]
pub struct CompactTemplate<'a> {
    /// The post.
    pub a: &'a ThreadPost,
}

/// Who the page is for, and the moment relative times count from.
#[derive(Debug, Clone, Copy)]
pub struct Viewing<'a> {
    /// The member.
    pub member: &'a str,
    /// The member is on the moderation team.
    pub team: bool,
    /// Now (one database clock read per request).
    pub now: DateTime<Utc>,
}

impl<'a> Viewing<'a> {
    /// For the session's member `did`: its team membership and the
    /// database clock.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn of(conn: &mut PgConnection, did: &'a str) -> Result<Self, sqlx::Error> {
        let (team, now): (bool, DateTime<Utc>) = sqlx::query_as(
            "SELECT EXISTS (SELECT 1 FROM member_effective
                            WHERE did = $1 AND labeler_kind = 'moderation'),
                    clock_timestamp()",
        )
        .bind(did)
        .fetch_one(&mut *conn)
        .await?;
        Ok(Self {
            member: did,
            team,
            now,
        })
    }

    /// What shows in place of the post `uri`, or empty when the member may
    /// read it. Asked before anything else of the post is read.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn closed(
        &self,
        conn: &mut PgConnection,
        uri: &str,
    ) -> Result<&'static str, sqlx::Error> {
        if !opened::is_guarded(uri) {
            return Ok("");
        }
        if !self.team {
            return Ok(NOT_SHOWN);
        }
        let open = opened::may_read_among(conn, Reader::Member(self.member), &[uri]).await?;
        Ok(if open.has(uri) { "" } else { CLOSED_WORDS })
    }
}

/// cairn's media path of a blob ref (`{$type: blob, ref: {$link}}` or the
/// legacy `{cid}`) of `did`: the public path, the kryphocron one for a
/// kryphocron post's, the Umbrae one for an Umbrae post's.
fn blob_src(did: &str, v: &Value, tier: MediaTier) -> Option<String> {
    let link = v
        .get("ref")
        .and_then(|r| r.get("$link"))
        .and_then(Value::as_str)
        .or_else(|| v.get("cid").and_then(Value::as_str))?;
    let cid = BlobCid::parse(link).ok()?;
    Some(match tier {
        MediaTier::Kryphocron => crate::media::kryphocron::kryphocron_path(did, &cid),
        MediaTier::Umbrae => crate::media::umbrae_blobs::umbrae_path(did, &cid),
        MediaTier::Public => crate::media::gate::public_path(did, &cid),
    })
}

fn str_of<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or_default()
}

/// An `http(s)` URL as a link, else empty.
fn web_link(uri: &str) -> String {
    match url::Url::parse(uri) {
        Ok(u) if matches!(u.scheme(), "http" | "https") => u.to_string(),
        _ => String::new(),
    }
}

/// `createdAt` as a focused post shows it.
pub fn long_time(created: &str) -> String {
    DateTime::parse_from_rfc3339(created).map_or_else(
        |_| String::new(),
        |t| {
            t.with_timezone(&Utc)
                .format("%-I:%M %p · %b %-d, %Y UTC")
                .to_string()
        },
    )
}

/// `createdAt` relative to `now`, as a thread's compact post shows it.
pub fn ago(created: &str, now: DateTime<Utc>) -> String {
    let Ok(t) = DateTime::parse_from_rfc3339(created) else {
        return String::new();
    };
    let t = t.with_timezone(&Utc);
    let secs = (now - t).num_seconds();
    match secs {
        s if s < 60 => "now".to_owned(),
        s if s < 3600 => format!("{}m", s / 60),
        s if s < 86_400 => format!("{}h", s / 3600),
        s if s < 30 * 86_400 => format!("{}d", s / 86_400),
        _ => t.format("%b %-d, %Y").to_string(),
    }
}

/// `text` split by its facets: a link facet (an `http(s)` URL), a mention
/// (a DID, to its subject screen) or a tag. Facets out of range, off a
/// character boundary, overlapping an earlier one or of another kind are
/// plain text.
pub fn segments(text: &str, facets: Option<&Value>) -> Vec<Segment> {
    let mut spans: Vec<(usize, usize, &'static str, String)> = Vec::new();
    for f in facets.and_then(Value::as_array).into_iter().flatten() {
        let index = f.get("index");
        let at = |k: &str| {
            index
                .and_then(|i| i.get(k))
                .and_then(Value::as_u64)
                .and_then(|n| usize::try_from(n).ok())
        };
        let (Some(start), Some(end)) = (at("byteStart"), at("byteEnd")) else {
            continue;
        };
        if start >= end
            || end > text.len()
            || !text.is_char_boundary(start)
            || !text.is_char_boundary(end)
        {
            continue;
        }
        let Some(feature) = f
            .get("features")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
        else {
            continue;
        };
        let span = match str_of(feature, "$type") {
            "app.bsky.richtext.facet#link" => {
                let href = web_link(str_of(feature, "uri"));
                (!href.is_empty()).then_some(("link", href))
            }
            "app.bsky.richtext.facet#mention" => {
                let did = str_of(feature, "did");
                did.starts_with("did:")
                    .then(|| ("mention", crate::ui::nav::subject_href(did)))
            }
            "app.bsky.richtext.facet#tag" => Some(("tag", String::new())),
            _ => None,
        };
        if let Some((kind, href)) = span {
            spans.push((start, end, kind, href));
        }
    }
    spans.sort_by_key(|s| s.0);
    let mut out = Vec::new();
    let mut at = 0;
    for (start, end, kind, href) in spans {
        if start < at {
            continue;
        }
        if start > at {
            out.push(Segment {
                text: text[at..start].to_owned(),
                href: String::new(),
                kind: "",
            });
        }
        out.push(Segment {
            text: text[start..end].to_owned(),
            href,
            kind,
        });
        at = end;
    }
    if at < text.len() {
        out.push(Segment {
            text: text[at..].to_owned(),
            href: String::new(),
            kind: "",
        });
    }
    out
}

/// A captured version of `uri`: the one with `cid`, or the newest.
async fn version(
    conn: &mut PgConnection,
    uri: &str,
    cid: Option<&str>,
) -> Result<Option<(String, Vec<u8>)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT cid, value_cbor FROM subject_snapshot
         WHERE uri = $1 AND ($2::text IS NULL OR cid = $2)
         ORDER BY observed_at DESC, id DESC LIMIT 1",
    )
    .bind(uri)
    .bind(cid)
    .fetch_optional(&mut *conn)
    .await
}

/// The newest captured version of `uri`, or that of the current CID when
/// cairn knows it.
async fn shown_version(
    conn: &mut PgConnection,
    uri: &str,
) -> Result<Option<(String, Vec<u8>)>, sqlx::Error> {
    let current: Option<Option<String>> =
        sqlx::query_scalar("SELECT current_cid FROM subject_record_state WHERE uri = $1")
            .bind(uri)
            .fetch_optional(&mut *conn)
            .await?;
    if let Some(c) = current.flatten()
        && let Some(v) = version(conn, uri, Some(&c)).await?
    {
        return Ok(Some(v));
    }
    version(conn, uri, None).await
}

/// The version of the public record `uri` the Post card shows, as its CID and
/// its [`super::app_record`] card; `None` when cairn holds none, and for a
/// kryphocron or Umbrae post.
///
/// # Errors
///
/// A database error.
pub(crate) async fn shown_app(
    conn: &mut PgConnection,
    uri: &str,
) -> Result<Option<(String, Option<super::app_record::AppRecord>)>, sqlx::Error> {
    if opened::is_guarded(uri) {
        return Ok(None);
    }
    let Some((cid, block)) = shown_version(conn, uri).await? else {
        return Ok(None);
    };
    let card = match readable(uri, &block).await {
        Ok((v, _)) => super::app_record::card(collection_of(uri), &v),
        Err(_) => None,
    };
    Ok(Some((cid, card)))
}

fn collection_of(uri: &str) -> &str {
    compat::split_uri(uri).map_or("", |(_, c, _)| c)
}

/// An Umbrae post's stored value as Umbrae's rules read it: its text,
/// `createdAt` and languages from that reading, beside the facets, embed and
/// reply the same rules checked.
#[cfg(feature = "umbrae")]
fn umbrae_value(uri: &str, mut value: Value) -> Result<Value, Unread> {
    use crate::umbrae_labeler::posts::{UmbraeRead, read};
    match read(uri, &value) {
        UmbraeRead::Post(p) => {
            if let Some(m) = value.as_object_mut() {
                m.insert("text".to_owned(), Value::String(p.text));
                m.insert("createdAt".to_owned(), Value::String(p.created_at));
                if p.langs.is_empty() {
                    m.remove("langs");
                } else {
                    m.insert(
                        "langs".to_owned(),
                        Value::Array(p.langs.into_iter().map(Value::String).collect()),
                    );
                }
            }
            Ok(value)
        }
        UmbraeRead::Repost => Err(Unread::Repost),
        UmbraeRead::Refused => Err(Unread::Refused),
    }
}

/// A build without Umbrae support reads no Umbrae version.
#[cfg(not(feature = "umbrae"))]
fn umbrae_value(_uri: &str, _value: Value) -> Result<Value, Unread> {
    Err(Unread::Refused)
}

/// The post a stored block shows: its value with, for a kryphocron post, the
/// decoded `text`, `facets` and `embed` in place of the gated fields, and
/// the notes on the decode; for an Umbrae post, the value as Umbrae's rules
/// read it ([`umbrae_value`]). The caller has asked whether the post is open
/// ([`Viewing::closed`]).
async fn readable(uri: &str, block: &[u8]) -> Result<(Value, Vec<String>), Unread> {
    let mut value = value_to_json(&decode_block(block).map_err(|_| Unread::Block)?);
    if is_umbrae_uri(uri) {
        return umbrae_value(uri, value).map(|v| (v, Vec::new()));
    }
    if !compat::is_kryphocron_collection(collection_of(uri)) {
        return Ok((value, Vec::new()));
    }
    let d = crate::decode::decode(crate::decode::registry(), uri, block)
        .await
        .map_err(|_| Unread::Block)?;
    let mut notes: Vec<String> = d
        .dropped
        .iter()
        .map(|f| format!("The content's {f} has the wrong type and is not shown."))
        .collect();
    if d.clear_mismatch {
        notes.push("The clear fields the encoder asserts do not match the content.".to_owned());
    }
    if let Some(m) = value.as_object_mut() {
        let mut put = |k: &str, v: Option<Value>| match v {
            Some(v) => {
                m.insert(k.to_owned(), v);
            }
            None => {
                m.remove(k);
            }
        };
        put("text", d.text.map(Value::String));
        put("facets", d.facets);
        put("embed", d.embed);
    }
    Ok((value, notes))
}

/// The quoted record `uri`, from its captured version, judged as its own
/// post.
async fn quote(
    conn: &mut PgConnection,
    uri: &str,
    viewing: Viewing<'_>,
) -> Result<Quote, sqlx::Error> {
    let mut q = Quote {
        href: crate::ui::nav::subject_href(uri),
        uri: uri.to_owned(),
        author: author_of(uri),
        ..Quote::default()
    };
    let closed = viewing.closed(&mut *conn, uri).await?;
    if !closed.is_empty() {
        closed.clone_into(&mut q.note);
        return Ok(q);
    }
    if let Some((_, block)) = version(conn, uri, None).await? {
        q.captured = true;
        match readable(uri, &block).await {
            Ok((v, _)) => q.text = str_of(&v, "text").to_owned(),
            Err(Unread::Block) => "The stored block does not decode.".clone_into(&mut q.note),
            Err(Unread::Refused | Unread::Repost) => REFUSED.clone_into(&mut q.note),
        }
    }
    Ok(q)
}

/// Add `item` (an `image` blob with its `alt`, as image and gallery embeds
/// both hold one) to the card's images. Whether it is one.
fn push_image(did: &str, item: &Value, card: &mut PostCard, tier: MediaTier) -> bool {
    let Some(src) = item.get("image").and_then(|b| blob_src(did, b, tier)) else {
        return false;
    };
    card.images.push(MediaLine {
        src,
        alt: str_of(item, "alt").to_owned(),
        restricted: false,
    });
    true
}

/// The items of `embed`'s list `key`.
fn items<'a>(embed: &'a Value, key: &str) -> &'a [Value] {
    embed
        .get(key)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
}

/// The images, video and external card of an embed.
fn media_of(did: &str, embed: &Value, card: &mut PostCard, tier: MediaTier) {
    match str_of(embed, "$type") {
        "app.bsky.embed.images" => {
            for i in items(embed, "images") {
                push_image(did, i, card, tier);
            }
        }
        // `items` is an open union, of `#image` alone so far.
        "app.bsky.embed.gallery" => {
            let mut other = 0_usize;
            for i in items(embed, "items") {
                if !push_image(did, i, card, tier) {
                    other += 1;
                }
            }
            if other > 0 {
                card.notes.push(format!(
                    "The gallery holds {other} {} cairn can't show.",
                    if other == 1 { "item" } else { "items" }
                ));
            }
        }
        "app.bsky.embed.video" => {
            card.video = embed
                .get("video")
                .and_then(|b| blob_src(did, b, tier))
                .map(|src| MediaLine {
                    src,
                    alt: str_of(embed, "alt").to_owned(),
                    restricted: false,
                });
        }
        "app.bsky.embed.external" => {
            let Some(e) = embed.get("external") else {
                return;
            };
            let uri = str_of(e, "uri");
            card.external = Some(External {
                href: web_link(uri),
                uri: uri.to_owned(),
                title: str_of(e, "title").to_owned(),
                description: str_of(e, "description").to_owned(),
                domain: url::Url::parse(uri)
                    .ok()
                    .and_then(|u| u.host_str().map(str::to_owned))
                    .unwrap_or_default(),
                thumb: e
                    .get("thumb")
                    .and_then(|b| blob_src(did, b, tier))
                    .unwrap_or_default(),
            });
        }
        _ => {}
    }
}

/// The web links a post carries, each once in the order they come: its link
/// facets' (only `http(s)` URLs, as [`segments`] keeps them), then its
/// external link card's.
#[must_use]
pub fn links_of(c: &PostCard) -> Vec<String> {
    let external = c.external.as_ref().map(|e| e.href.as_str());
    let mut out: Vec<String> = Vec::new();
    for href in c
        .text
        .iter()
        .filter(|s| s.kind == "link")
        .map(|s| s.href.as_str())
        .chain(external)
    {
        if !href.is_empty() && !out.iter().any(|o| o == href) {
            out.push(href.to_owned());
        }
    }
    out
}

/// A URI a stored record value names: an `at://` URI, or an Umbrae one in
/// its new form (a record value keeps the URIs it was written with).
fn named_uri(u: &str) -> Option<String> {
    let u = crate::model::subject::umbrae_uri::normalize_stored(u);
    (u.starts_with("at://") || is_umbrae_uri(&u)).then(|| u.into_owned())
}

/// The URI an embed quotes, if any.
fn quoted_uri(embed: &Value) -> Option<String> {
    let record = match str_of(embed, "$type") {
        "app.bsky.embed.record" => embed.get("record"),
        "app.bsky.embed.recordWithMedia" => embed.get("record").and_then(|r| r.get("record")),
        _ => None,
    }?;
    record
        .get("uri")
        .and_then(Value::as_str)
        .and_then(named_uri)
}

/// The parent a stored version replies to.
fn parent_of(v: &Value) -> Option<String> {
    v.get("reply")
        .and_then(|r| r.get("parent"))
        .and_then(|p| p.get("uri"))
        .and_then(Value::as_str)
        .and_then(named_uri)
}

/// One stored version of `uri` (by `did`), as a client shows it: a public
/// post's media through the public path; a kryphocron post decoded, its media
/// through the kryphocron path; an Umbrae post as Umbrae's rules read it, its
/// media through the Umbrae path under its `<author>` segment. The caller has
/// asked whether the post is open.
async fn card(
    conn: &mut PgConnection,
    uri: &str,
    cid: &str,
    block: &[u8],
    viewing: Viewing<'_>,
) -> Result<PostCard, sqlx::Error> {
    let did = author_of(uri);
    let collection = collection_of(uri);
    let mut c = PostCard {
        uri: uri.to_owned(),
        cid: cid.to_owned(),
        kryphocron: compat::is_kryphocron_collection(collection),
        umbrae: is_umbrae_uri(uri),
        ..PostCard::default()
    };
    let (v, notes) = match readable(uri, block).await {
        Ok(x) => x,
        Err(Unread::Block) => {
            c.unreadable = true;
            return Ok(c);
        }
        Err(Unread::Refused) => {
            c.refused = true;
            return Ok(c);
        }
        Err(Unread::Repost) => {
            c.repost = true;
            return Ok(c);
        }
    };
    c.notes = notes;
    c.created = str_of(&v, "createdAt").to_owned();
    c.created_long = long_time(&c.created);
    c.created_ago = ago(&c.created, viewing.now);
    c.langs = v
        .get("langs")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default();
    if let Some(parent) = parent_of(&v) {
        c.reply_to = Some(LinkLine {
            text: author_of(&parent),
            href: crate::ui::nav::subject_href(&parent),
        });
    }
    c.text = segments(str_of(&v, "text"), v.get("facets"));
    if !opened::is_guarded(uri) {
        c.app = super::app_record::card(collection, &v);
    }
    if let Some(embed) = v.get("embed") {
        let tier = if c.umbrae {
            Some(MediaTier::Umbrae)
        } else if c.kryphocron {
            Some(MediaTier::Kryphocron)
        } else if collection.starts_with("app.bsky.") {
            Some(MediaTier::Public)
        } else {
            None
        };
        if let Some(tier) = tier {
            media_of(&did, embed, &mut c, tier);
            if let Some(m) = embed.get("media") {
                media_of(&did, m, &mut c, tier);
            }
        }
        if let Some(u) = quoted_uri(embed) {
            c.quote = Some(quote(conn, &u, viewing).await?);
        }
    }
    Ok(c)
}

/// The author's (or account's) card: from a captured profile record, the
/// display name, avatar and bio.
async fn author(conn: &mut PgConnection, did: &str) -> Result<Author, sqlx::Error> {
    let mut a = Author {
        did: did.to_owned(),
        href: crate::ui::nav::subject_href(did),
        ..Author::default()
    };
    let uri = format!("at://{did}/{PROFILE_PATH}");
    if let Some((_, block)) = version(conn, &uri, None).await?
        && let Ok(value) = decode_block(&block)
    {
        let v = compat::compat_value("app.bsky.actor.profile", value_to_json(&value));
        a.name = str_of(&v, "displayName").to_owned();
        a.bio = str_of(&v, "description").to_owned();
        a.created = str_of(&v, "createdAt").to_owned();
        a.avatar = v
            .get("avatar")
            .and_then(|b| blob_src(did, b, MediaTier::Public))
            .unwrap_or_default();
    }
    Ok(a)
}

/// The avatar's public path of account `did`, from its captured profile
/// record, or empty: a member's card and chip.
///
/// # Errors
///
/// A database error.
pub async fn avatar(conn: &mut PgConnection, did: &str) -> Result<String, sqlx::Error> {
    Ok(author(conn, did).await?.avatar)
}

/// The compact post `uri` (a thread's ancestor or a context entry): its
/// author and newest captured version, or a stub when cairn holds none or the
/// post is closed.
///
/// # Errors
///
/// A database error.
pub async fn compact(
    conn: &mut PgConnection,
    uri: &str,
    viewing: Viewing<'_>,
) -> Result<ThreadPost, sqlx::Error> {
    compact_by(conn, uri, &author_of(uri), viewing).await
}

/// [`compact`] with the author `did` given: an Umbrae post's author is its
/// `<author>` segment, never its URI's authority (the Umbrae's owner).
///
/// # Errors
///
/// A database error.
pub async fn compact_by(
    conn: &mut PgConnection,
    uri: &str,
    did: &str,
    viewing: Viewing<'_>,
) -> Result<ThreadPost, sqlx::Error> {
    let mut t = ThreadPost {
        uri: uri.to_owned(),
        href: crate::ui::nav::subject_href(uri),
        author: author(conn, did).await?,
        closed: viewing.closed(&mut *conn, uri).await?,
        post: None,
    };
    if !t.closed.is_empty() {
        return Ok(t);
    }
    if let Some((cid, block)) = shown_version(conn, uri).await? {
        let mut c = card(conn, uri, &cid, &block, viewing).await?;
        c.compact = true;
        t.post = Some(c);
    }
    Ok(t)
}

/// The post the Umbrae repost `repost` reposts, as Umbrae's rules read the
/// versions cairn holds of it (`umbrae_labeler::posts::reposted_post`):
/// `None` when they name none, or more than one.
///
/// # Errors
///
/// A database error.
#[cfg(feature = "umbrae")]
pub async fn reposted_post(
    conn: &mut PgConnection,
    repost: &str,
) -> Result<Option<String>, sqlx::Error> {
    crate::umbrae_labeler::posts::reposted_post(conn, repost).await
}

/// A build without Umbrae support reads no Umbrae repost.
///
/// # Errors
///
/// None.
#[cfg(not(feature = "umbrae"))]
pub async fn reposted_post(
    _conn: &mut PgConnection,
    _repost: &str,
) -> Result<Option<String>, sqlx::Error> {
    Ok(None)
}

/// The posts above the version `block` of a public record: its parent and the
/// parent's parent, oldest first, at most [`ANCESTORS`]. The walk stops at the
/// first closed post, whose stored version is not read.
async fn ancestors(
    conn: &mut PgConnection,
    block: &[u8],
    viewing: Viewing<'_>,
) -> Result<Vec<ThreadPost>, sqlx::Error> {
    let mut out = Vec::new();
    let mut next = decode_block(block)
        .ok()
        .and_then(|v| parent_of(&value_to_json(&v)));
    while let Some(uri) = next.take() {
        if out.len() == ANCESTORS || out.iter().any(|a: &ThreadPost| a.uri == uri) {
            break;
        }
        let t = compact(conn, &uri, viewing).await?;
        if t.closed.is_empty()
            && let Some((_, b)) = shown_version(conn, &uri).await?
        {
            next = decode_block(&b)
                .ok()
                .and_then(|v| parent_of(&value_to_json(&v)));
        }
        out.push(t);
    }
    out.reverse();
    Ok(out)
}

/// Page `page` of the posts above the open kryphocron or Umbrae post `uri`,
/// as the report `viewed` opened them, else the latest report that did
/// ([`opened::event_for`]); on the last page, the public posts where they end
/// above them. None for a post only an appeal or a repost opened.
///
/// # Errors
///
/// A database error.
pub async fn thread_above(
    conn: &mut PgConnection,
    uri: &str,
    viewed: Option<i64>,
    page: usize,
    slot: &'static str,
    viewing: Viewing<'_>,
) -> Result<Above, sqlx::Error> {
    let mut out = Above {
        slot,
        ..Above::default()
    };
    let Some((event, hops)) = opened::event_for(&mut *conn, uri, viewed).await? else {
        return Ok(out);
    };
    let chain = opened::chain(&mut *conn, event, hops, page).await?;
    let mut uris = chain.uris;
    if chain.more {
        out.earlier = super::context::above_url(uri, event, page.saturating_add(1), slot);
    } else {
        uris.extend(opened::public_above(&mut *conn, event).await?);
        if chain.at_limit {
            out.note = AT_LIMIT;
        } else if chain.waiting {
            out.note = STILL_LOOKING;
        }
    }
    for u in &uris {
        out.posts.push(compact(&mut *conn, u, viewing).await?);
    }
    out.posts.reverse();
    Ok(out)
}

/// The report a screen is about.
#[derive(Debug, Clone, Copy)]
pub struct Reported<'a> {
    /// Its event.
    pub event: i64,
    /// The version it names.
    pub cid: Option<&'a str>,
}

/// The Post card of `subject`: `view` gives the labels, `reported` the report
/// a report screen or a case is about.
///
/// # Errors
///
/// A database error.
pub async fn gather(
    conn: &mut PgConnection,
    subject: &Subject,
    view: &SubjectView,
    reported: Option<Reported<'_>>,
    viewing: Viewing<'_>,
) -> Result<Preview, sqlx::Error> {
    let did = subject.did();
    let mut labels: Vec<String> = Vec::new();
    for l in &view.labels {
        if !labels.contains(&l.val) {
            labels.push(l.val.clone());
        }
    }
    let mut p = Preview {
        is_record: matches!(
            subject.kind(),
            SubjectKind::Record(_) | SubjectKind::Umbrae(_)
        ),
        umbrae: matches!(subject.kind(), SubjectKind::Umbrae(_)),
        author: author(conn, did).await?,
        labels,
        ..Preview::default()
    };
    let (uri, collection) = match subject.kind() {
        SubjectKind::Record(r) => (
            format!("at://{did}/{}", r.path()),
            r.collection().to_owned(),
        ),
        // An Umbrae post or repost: its author is the subject's DID (its
        // `<author>` segment), its versions are the ones cairn holds.
        SubjectKind::Umbrae(h) => {
            if viewing.closed(&mut *conn, h.as_bind()).await?.is_empty()
                && h.kind() == Some(UmbraeKind::Repost)
                && let Some(post) = reposted_post(conn, h.as_bind()).await?
            {
                p.reposted = Some(compact(conn, &post, viewing).await?);
            }
            (h.as_bind().to_owned(), h.collection().to_owned())
        }
        // An account or a chat subject gets the author card only.
        SubjectKind::Account | SubjectKind::Message { .. } | SubjectKind::Convo { .. } => {
            return Ok(p);
        }
    };
    p.collection = collection;
    p.uri.clone_from(&uri);
    p.closed = viewing.closed(&mut *conn, &uri).await?;
    if !p.closed.is_empty() {
        return Ok(p);
    }
    let deleted: Option<Option<DateTime<Utc>>> =
        sqlx::query_scalar("SELECT deleted_at FROM subject_record_state WHERE uri = $1")
            .bind(&uri)
            .fetch_optional(&mut *conn)
            .await?;
    if let Some(t) = deleted.flatten() {
        p.deleted = format!(
            "Deleted at the author's PDS (found deleted at {}); shown as cairn captured it.",
            t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        );
    }
    let shown = shown_version(conn, &uri).await?;
    if let Some((cid, block)) = &shown {
        p.post = Some(card(conn, &uri, cid, block, viewing).await?);
        if !opened::is_guarded(&uri) {
            p.ancestors = ancestors(conn, block, viewing).await?;
        }
    }
    if opened::is_guarded(&uri) {
        let above = thread_above(
            &mut *conn,
            &uri,
            reported.map(|r| r.event),
            0,
            SLOTS[0],
            viewing,
        )
        .await?;
        p.ancestors = above.posts;
        p.earlier = above.earlier;
        p.thread_note = above.note;
    }
    if let Some(rc) = reported.and_then(|r| r.cid)
        && shown.as_ref().is_some_and(|(c, _)| c != rc)
    {
        match version(conn, &uri, Some(rc)).await? {
            Some((cid, block)) => {
                p.reported = Some(card(conn, &uri, &cid, &block, viewing).await?);
            }
            None => {
                p.reported_missing = format!(
                    "The report names version {rc}, which cairn does not hold; the card shows \
                     the latest version cairn captured."
                );
            }
        }
    }
    Ok(p)
}

/// The Post card of `subject` for the member `viewer`, rendered (see
/// [`gather`]), with what it draws logged ([`crate::model::openings`]); `horizon_url` is `[service] horizon_url`, the client while
/// none is set in the UI ([`super::client`]).
///
/// # Errors
///
/// A database or template error.
pub async fn render_for(
    pool: &sqlx::PgPool,
    subject: &Subject,
    view: &SubjectView,
    reported: Option<Reported<'_>>,
    viewer: &str,
    horizon_url: Option<&str>,
    sortable: bool,
) -> Result<String, crate::error::Error> {
    let mut conn = pool.acquire().await?;
    let viewing = Viewing::of(&mut conn, viewer).await?;
    let mut p = gather(&mut conn, subject, view, reported, viewing).await?;
    let mut posts = p.posts();
    posts.extend(p.above_posts());
    openings::show(
        &mut conn,
        viewer,
        How::Case,
        reported.map(|r| r.event),
        posts,
    )
    .await?;
    let client = super::client::effective(pool, horizon_url).await?;
    p.client_href = super::client::link(client.as_ref(), subject);
    p.client_name = client.map(|c| c.name).unwrap_or_default();
    PreviewTemplate {
        p: &p,
        sortable,
        card_label: "Post",
    }
    .render()
    .map_err(|_| crate::error::Error::Xrpc(crate::error::XrpcError::internal()))
}

/// The `<img>` and `<video>` tags of `html` (avatars aside) that are not
/// behind the blur toggle, or that autoplay: empty when all media is veiled.
#[cfg(test)]
pub(crate) fn unveiled_media(html: &str) -> Vec<String> {
    let toggle = include_str!("../../templates/media_veil.html").trim_end();
    let mut bad = Vec::new();
    for tag in ["<img", "<video"] {
        for (i, _) in html.match_indices(tag) {
            let rest = &html[i..];
            let el = &rest[..rest.find('>').map_or(rest.len(), |e| e + 1)];
            if el.contains("class=\"avatar\"") {
                continue;
            }
            if !html[..i].ends_with(toggle) || el.contains("autoplay") {
                bad.push(el.to_owned());
            }
        }
    }
    bad
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const TOGGLE: &str = "<details class=\"veil-toggle\">";

    fn media_card() -> PostCard {
        let line = |src: &str, restricted| MediaLine {
            src: src.to_owned(),
            alt: "an alt".to_owned(),
            restricted,
        };
        PostCard {
            cid: "bafyexample".to_owned(),
            images: vec![
                line("/ui/media/public/did:plc:a/one", false),
                line("/ui/media/kryphocron/did:plc:a/two", false),
                line("/ui/media/public/did:plc:a/held", true),
            ],
            video: Some(line("/ui/media/public/did:plc:a/vid", false)),
            external: Some(External {
                uri: "https://x.example".to_owned(),
                thumb: "/ui/media/public/did:plc:a/thumb".to_owned(),
                ..External::default()
            }),
            ..PostCard::default()
        }
    }

    #[test]
    fn a_post_bodys_media_is_veiled_and_never_autoplays() {
        let c = media_card();
        let html = PostBodyTemplate { c: &c }.render().unwrap();
        assert_eq!(unveiled_media(&html), Vec::<String>::new(), "{html}");
        // Two images, the video and the thumbnail, each with its own toggle.
        assert_eq!(html.matches(TOGGLE).count(), 4, "{html}");
        assert!(html.contains("<video controls preload=\"none\""), "{html}");
        assert!(!html.contains("autoplay"), "{html}");
        // The restricted image: a placeholder with an inert Reveal, and no URL.
        assert!(!html.contains("/held"), "{html}");
        assert!(html.contains("class=\"veil veil-restricted\""), "{html}");
        assert!(
            html.contains("<button type=\"button\" class=\"secondary veil-reveal\" disabled>"),
            "{html}"
        );
    }

    #[test]
    fn the_post_cards_thread_and_reported_version_are_veiled() {
        let c = media_card();
        let p = Preview {
            is_record: true,
            ancestors: vec![ThreadPost {
                post: Some(PostCard {
                    compact: true,
                    ..c.clone()
                }),
                ..ThreadPost::default()
            }],
            post: Some(c.clone()),
            reported: Some(c),
            ..Preview::default()
        };
        let html = PreviewTemplate {
            p: &p,
            sortable: false,
            card_label: "Post",
        }
        .render()
        .unwrap();
        assert_eq!(unveiled_media(&html), Vec::<String>::new(), "{html}");
        assert_eq!(html.matches(TOGGLE).count(), 3 * 4, "{html}");
        let compact = CompactTemplate { a: &p.ancestors[0] }.render().unwrap();
        assert_eq!(unveiled_media(&compact), Vec::<String>::new(), "{compact}");
        assert!(compact.contains("class=\"veil\""), "{compact}");
    }

    /// A gallery's items show as image embeds do, in order with their alt
    /// text, on the path of the post's own layer; what is no image is
    /// counted in a note, and a gallery with none shows none.
    #[test]
    fn a_gallerys_pictures_show_as_images_do() {
        let cid = "bafkreidm3nz7peth3rjf7rjdon6fq7m7kxuoc2hmryiiofneyo2hjpofmi";
        let item = |alt: &str| {
            json!({"$type": "app.bsky.embed.gallery#image", "alt": alt,
                   "aspectRatio": {"width": 4, "height": 3},
                   "image": {"$type": "blob", "ref": {"$link": cid},
                             "mimeType": "image/png", "size": 10}})
        };
        let gallery = |items: Value| json!({"$type": "app.bsky.embed.gallery", "items": items});
        let two = gallery(json!([item("one"), item("two")]));
        for (tier, layer) in [
            (MediaTier::Public, "public"),
            (MediaTier::Kryphocron, "kryphocron"),
            (MediaTier::Umbrae, "umbrae"),
        ] {
            let mut c = PostCard::default();
            media_of("did:plc:a", &two, &mut c, tier);
            let got: Vec<(&str, &str)> = c
                .images
                .iter()
                .map(|m| (m.src.as_str(), m.alt.as_str()))
                .collect();
            let src = format!("/ui/media/{layer}/did:plc:a/{cid}");
            assert_eq!(got, [(src.as_str(), "one"), (src.as_str(), "two")]);
            assert!(c.notes.is_empty());
            let html = PostBodyTemplate { c: &c }.render().unwrap();
            assert_eq!(unveiled_media(&html), Vec::<String>::new(), "{html}");
            assert_eq!(html.matches(TOGGLE).count(), 2, "{html}");
            assert!(html.contains("alt=\"two\""), "{html}");
        }
        let odd = json!([
            {"$type": "app.bsky.embed.gallery#later", "clip": {}},
            item("kept"),
            {"$type": "app.bsky.embed.gallery#image", "alt": "no blob"},
            {"$type": "app.bsky.embed.gallery#image", "alt": "not a blob CID",
             "image": {"$type": "blob", "ref": {"$link": "../../x"}}}
        ]);
        let mut c = PostCard::default();
        media_of("did:plc:a", &gallery(odd), &mut c, MediaTier::Public);
        assert_eq!(c.images.len(), 1);
        assert_eq!(c.notes, ["The gallery holds 3 items cairn can't show."]);
        for none in [gallery(json!([])), gallery(json!("x"))] {
            let mut c = PostCard::default();
            media_of("did:plc:a", &none, &mut c, MediaTier::Public);
            assert!(c.images.is_empty() && c.notes.is_empty());
        }
    }

    #[test]
    fn facets_split_the_text_safely() {
        let text = "hi @al see https://x.example #tag é";
        let facets = json!([
            {"index": {"byteStart": 3, "byteEnd": 6},
             "features": [{"$type": "app.bsky.richtext.facet#mention", "did": "did:plc:alzaaaaaaaaaaaaaaaaaaaaa"}]},
            {"index": {"byteStart": 11, "byteEnd": 28},
             "features": [{"$type": "app.bsky.richtext.facet#link", "uri": "https://x.example"}]},
            {"index": {"byteStart": 29, "byteEnd": 33},
             "features": [{"$type": "app.bsky.richtext.facet#tag", "tag": "tag"}]},
            // Off a character boundary (inside é), out of range, overlapping,
            // and a link that is not http(s): all plain text.
            {"index": {"byteStart": 35, "byteEnd": 36},
             "features": [{"$type": "app.bsky.richtext.facet#tag", "tag": "x"}]},
            {"index": {"byteStart": 30, "byteEnd": 99},
             "features": [{"$type": "app.bsky.richtext.facet#tag", "tag": "x"}]},
            {"index": {"byteStart": 4, "byteEnd": 8},
             "features": [{"$type": "app.bsky.richtext.facet#tag", "tag": "x"}]},
            {"index": {"byteStart": 0, "byteEnd": 2},
             "features": [{"$type": "app.bsky.richtext.facet#link", "uri": "javascript:alert(1)"}]}
        ]);
        let s = segments(text, Some(&facets));
        let joined: String = s.iter().map(|x| x.text.as_str()).collect();
        assert_eq!(joined, text, "every byte once");
        let kinds: Vec<(&str, &str)> = s.iter().map(|x| (x.kind, x.text.as_str())).collect();
        assert_eq!(
            kinds,
            [
                ("", "hi "),
                ("mention", "@al"),
                ("", " see "),
                ("link", "https://x.example"),
                ("", " "),
                ("tag", "#tag"),
                ("", " é"),
            ]
        );
        assert_eq!(
            s[1].href,
            "/ui/subject?subject=did%3Aplc%3Aalzaaaaaaaaaaaaaaaaaaaaa"
        );
        assert_eq!(s[3].href, "https://x.example/");
        assert!(segments("plain", None).iter().all(|x| x.href.is_empty()));
    }

    #[test]
    fn times_read_as_a_client_shows_them() {
        let now = DateTime::parse_from_rfc3339("2026-11-13T20:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(
            long_time("2026-11-13T17:31:00.000Z"),
            "5:31 PM · Nov 13, 2026 UTC"
        );
        assert_eq!(ago("2026-11-13T19:59:30Z", now), "now");
        assert_eq!(ago("2026-11-13T19:15:00Z", now), "45m");
        assert_eq!(ago("2026-11-13T17:31:00Z", now), "2h");
        assert_eq!(ago("2026-11-10T20:00:00Z", now), "3d");
        assert_eq!(ago("2025-01-02T00:00:00Z", now), "Jan 2, 2025");
        assert_eq!(ago("not a time", now), "");
    }
}
