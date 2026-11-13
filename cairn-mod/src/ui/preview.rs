//! The Post card: the reported subject as a client shows it, at the top of
//! the report screen and the subject screen (`templates/post_preview.html`).
//!
//! Built only from what cairn already holds; nothing here fetches:
//!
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
//!   images with their alt text, a video, an external link card, a quote
//!   (built from the quoted record's captured version, else a link to its
//!   subject screen), "Replying to …", `createdAt`, and the labels in force;
//! - **a private post** goes through the compat redaction step
//!   ([`compat::compat_value`]) like every other surface, so its gated fields
//!   never reach the card: it shows the clear fields the encoder asserts and
//!   "Content held for a reveal", with a link to the screen's reveal forms.
//!   Nothing is revealed from here: a reveal is an audited, explicit act.
//!   A private post's media is never shown;
//! - **an account** shows its profile card (display name, handle, avatar,
//!   bio) where cairn captured the profile record, else its handle and DID.
//!
//! Every value is escaped by the template; nothing from a record is marked
//! safe.

use askama::Template;
use serde_json::Value;
use sqlx::PgConnection;

use super::subject::{FieldLine, SubjectView};
use crate::model::cid::BlobCid;
use crate::model::record::{decode_block, value_to_json};
use crate::model::subject::Subject;
use crate::xrpc::compat::{self, REDACTED_KEY};

/// A profile record's path under its DID.
pub const PROFILE_PATH: &str = "app.bsky.actor.profile/self";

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
    /// cairn's public media path.
    pub src: String,
    /// The alt text, or empty.
    pub alt: String,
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
    /// The thumbnail's public path, or empty.
    pub thumb: String,
}

/// A quoted record.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Quote {
    /// The quoted record's subject screen.
    pub href: String,
    /// Its at-URI.
    pub uri: String,
    /// Its author: the handle, else the DID.
    pub author: String,
    /// Its text, or empty.
    pub text: String,
    /// cairn captured a version of it.
    pub captured: bool,
    /// Its content is held for a reveal (a private post).
    pub held: bool,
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
    /// The handle, or empty.
    pub handle: String,
    /// The DID.
    pub did: String,
    /// The avatar's public path, or empty.
    pub avatar: String,
    /// The bio, or empty.
    pub bio: String,
    /// The account's subject screen.
    pub href: String,
}

/// One version of a record, as a client shows it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PostCard {
    /// The version's CID.
    pub cid: String,
    /// `createdAt` as the record gives it, or empty.
    pub created: String,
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
    /// The content is held for a reveal.
    pub held: bool,
    /// The fields held back.
    pub gated: Vec<String>,
    /// A held version's other clear fields.
    pub clear: Vec<FieldLine>,
    /// The stored block does not decode.
    pub unreadable: bool,
}

/// The Post card.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Preview {
    /// A record (else an account's profile card).
    pub is_record: bool,
    /// The author, or the account.
    pub author: Author,
    /// The record's collection, or empty.
    pub collection: String,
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
    /// The screen's reveal forms (`#reveal`), or empty when it has none.
    pub reveal_href: String,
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

/// cairn's public path of a blob ref (`{$type: blob, ref: {$link}}` or the
/// legacy `{cid}`) of `did`.
fn blob_src(did: &str, v: &Value) -> Option<String> {
    let link = v
        .get("ref")
        .and_then(|r| r.get("$link"))
        .and_then(Value::as_str)
        .or_else(|| v.get("cid").and_then(Value::as_str))?;
    let cid = BlobCid::parse(link).ok()?;
    Some(crate::media::gate::public_path(did, &cid))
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

async fn handle_of(conn: &mut PgConnection, did: &str) -> Result<String, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, Option<String>>(
        "SELECT handle FROM stored_did_document WHERE did = $1",
    )
    .bind(did)
    .fetch_optional(&mut *conn)
    .await?
    .flatten()
    .unwrap_or_default())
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

/// A stored block as a compat answer may carry it ([`compat::compat_value`]:
/// a private value's gated fields removed) and the fields held back.
fn shown_value(collection: &str, block: &[u8]) -> Option<(Value, Vec<String>)> {
    let value = value_to_json(&decode_block(block).ok()?);
    let mut shown = compat::compat_value(collection, value);
    let gated = shown
        .as_object_mut()
        .and_then(|m| m.remove(REDACTED_KEY))
        .and_then(|m| m.get("fields").cloned())
        .and_then(|f| serde_json::from_value::<Vec<String>>(f).ok())
        .unwrap_or_default();
    Some((shown, gated))
}

fn collection_of(uri: &str) -> &str {
    compat::split_uri(uri).map_or("", |(_, c, _)| c)
}

/// The quoted record `uri`, from its captured version.
async fn quote(conn: &mut PgConnection, uri: &str) -> Result<Quote, sqlx::Error> {
    let did = crate::ui::nav::account_of(uri);
    let handle = handle_of(conn, &did).await?;
    let mut q = Quote {
        href: crate::ui::nav::subject_href(uri),
        uri: uri.to_owned(),
        author: if handle.is_empty() { did } else { handle },
        ..Quote::default()
    };
    if let Some((_, block)) = version(conn, uri, None).await?
        && let Some((v, gated)) = shown_value(collection_of(uri), &block)
    {
        q.captured = true;
        q.held = !gated.is_empty();
        q.text = str_of(&v, "text").to_owned();
    }
    Ok(q)
}

/// The images, video and external card of a (public) embed.
fn media_of(did: &str, embed: &Value, card: &mut PostCard) {
    match str_of(embed, "$type") {
        "app.bsky.embed.images" => {
            for i in embed
                .get("images")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if let Some(src) = i.get("image").and_then(|b| blob_src(did, b)) {
                    card.images.push(MediaLine {
                        src,
                        alt: str_of(i, "alt").to_owned(),
                    });
                }
            }
        }
        "app.bsky.embed.video" => {
            card.video = embed
                .get("video")
                .and_then(|b| blob_src(did, b))
                .map(|src| MediaLine {
                    src,
                    alt: str_of(embed, "alt").to_owned(),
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
                    .and_then(|b| blob_src(did, b))
                    .unwrap_or_default(),
            });
        }
        _ => {}
    }
}

/// The at-URI an embed quotes, if any.
fn quoted_uri(embed: &Value) -> Option<&str> {
    let record = match str_of(embed, "$type") {
        "app.bsky.embed.record" => embed.get("record"),
        "app.bsky.embed.recordWithMedia" => embed.get("record").and_then(|r| r.get("record")),
        _ => None,
    }?;
    record
        .get("uri")
        .and_then(Value::as_str)
        .filter(|u| u.starts_with("at://"))
}

/// The fields the card shows in their own places (a held version's other
/// clear fields are listed).
const PLACED: [&str; 7] = [
    "$type",
    "text",
    "facets",
    "embed",
    "createdAt",
    "reply",
    "langs",
];

/// One stored version of a record of `collection` by `did`, as a client
/// shows it. Media only for a public (`app.bsky.*`) record.
///
/// # Errors
///
/// A database error.
pub async fn card(
    conn: &mut PgConnection,
    collection: &str,
    did: &str,
    cid: &str,
    block: &[u8],
) -> Result<PostCard, sqlx::Error> {
    let mut c = PostCard {
        cid: cid.to_owned(),
        ..PostCard::default()
    };
    let Some((v, gated)) = shown_value(collection, block) else {
        c.unreadable = true;
        return Ok(c);
    };
    c.held = !gated.is_empty() || compat::is_private_collection(collection);
    c.gated = gated;
    c.created = str_of(&v, "createdAt").to_owned();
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
    if let Some(parent) = v
        .get("reply")
        .and_then(|r| r.get("parent"))
        .and_then(|p| p.get("uri"))
        .and_then(Value::as_str)
        .filter(|u| u.starts_with("at://"))
    {
        let pdid = crate::ui::nav::account_of(parent);
        let handle = handle_of(conn, &pdid).await?;
        c.reply_to = Some(LinkLine {
            text: if handle.is_empty() {
                pdid
            } else {
                format!("@{handle}")
            },
            href: crate::ui::nav::subject_href(parent),
        });
    }
    if !c.held {
        c.text = segments(str_of(&v, "text"), v.get("facets"));
        if let Some(embed) = v.get("embed") {
            if collection.starts_with("app.bsky.") {
                media_of(did, embed, &mut c);
                if let Some(m) = embed.get("media") {
                    media_of(did, m, &mut c);
                }
            }
            if let Some(u) = quoted_uri(embed) {
                c.quote = Some(quote(conn, u).await?);
            }
        }
    } else if let Some(map) = v.as_object() {
        c.clear = map
            .iter()
            .filter(|(k, _)| !PLACED.contains(&k.as_str()))
            .map(|(k, v)| FieldLine {
                name: k.clone(),
                value: match v {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                },
            })
            .collect();
    }
    Ok(c)
}

/// The author's (or account's) card: the stored handle and, from a
/// captured profile record, the display name, avatar and bio.
async fn author(conn: &mut PgConnection, did: &str, handle: &str) -> Result<Author, sqlx::Error> {
    let mut a = Author {
        handle: handle.to_owned(),
        did: did.to_owned(),
        href: crate::ui::nav::subject_href(did),
        ..Author::default()
    };
    let uri = format!("at://{did}/{PROFILE_PATH}");
    if let Some((_, block)) = version(conn, &uri, None).await?
        && let Some((v, _)) = shown_value("app.bsky.actor.profile", &block)
    {
        a.name = str_of(&v, "displayName").to_owned();
        a.bio = str_of(&v, "description").to_owned();
        a.avatar = v
            .get("avatar")
            .and_then(|b| blob_src(did, b))
            .unwrap_or_default();
    }
    Ok(a)
}

/// The Post card of `subject`: `view` gives the handle and the labels,
/// `reported_cid` the version a report names (a report screen), and
/// `reveal_here` whether the screen carries the reveal forms.
///
/// # Errors
///
/// A database error.
pub async fn gather(
    conn: &mut PgConnection,
    subject: &Subject,
    view: &SubjectView,
    reported_cid: Option<&str>,
    reveal_here: bool,
) -> Result<Preview, sqlx::Error> {
    let did = subject.did();
    let mut labels: Vec<String> = Vec::new();
    for l in &view.labels {
        if !labels.contains(&l.val) {
            labels.push(l.val.clone());
        }
    }
    let mut p = Preview {
        is_record: subject.is_record(),
        author: author(conn, did, &view.handle).await?,
        labels,
        reveal_href: if reveal_here {
            "#reveal".to_owned()
        } else {
            String::new()
        },
        ..Preview::default()
    };
    let Some(uri) = subject.uri() else {
        return Ok(p);
    };
    let collection = subject
        .record_path()
        .map(|r| r.collection().to_owned())
        .unwrap_or_default();
    let state: Option<(Option<String>, Option<chrono::DateTime<chrono::Utc>>)> =
        sqlx::query_as("SELECT current_cid, deleted_at FROM subject_record_state WHERE uri = $1")
            .bind(&uri)
            .fetch_optional(&mut *conn)
            .await?;
    let (current, deleted) = state.unwrap_or_default();
    if let Some(t) = deleted {
        p.deleted = format!(
            "Deleted at the author's PDS (found deleted at {}); shown as cairn captured it.",
            t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        );
    }
    let mut shown = match current.as_deref() {
        Some(c) => version(conn, &uri, Some(c)).await?,
        None => None,
    };
    if shown.is_none() {
        shown = version(conn, &uri, None).await?;
    }
    if let Some((cid, block)) = &shown {
        p.post = Some(card(conn, &collection, did, cid, block).await?);
    }
    if let Some(rc) = reported_cid
        && shown.as_ref().is_some_and(|(c, _)| c != rc)
    {
        match version(conn, &uri, Some(rc)).await? {
            Some((cid, block)) => {
                p.reported = Some(card(conn, &collection, did, &cid, &block).await?);
            }
            None => {
                p.reported_missing = format!(
                    "The report names version {rc}, which cairn does not hold; the card shows \
                     the latest version cairn captured."
                );
            }
        }
    }
    p.collection = collection;
    Ok(p)
}

/// The Post card of `subject`, rendered (see [`gather`]).
///
/// # Errors
///
/// A database or template error.
pub async fn render_for(
    pool: &sqlx::PgPool,
    subject: &Subject,
    view: &SubjectView,
    reported_cid: Option<&str>,
    reveal_here: bool,
    sortable: bool,
) -> Result<String, crate::error::Error> {
    let mut conn = pool.acquire().await?;
    let p = gather(&mut conn, subject, view, reported_cid, reveal_here).await?;
    PreviewTemplate {
        p: &p,
        sortable,
        card_label: "Post",
    }
    .render()
    .map_err(|_| crate::error::Error::Xrpc(crate::error::XrpcError::internal()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn facets_split_the_text_safely() {
        let text = "hi @al see https://x.example #tag é";
        let facets = json!([
            {"index": {"byteStart": 3, "byteEnd": 6},
             "features": [{"$type": "app.bsky.richtext.facet#mention", "did": "did:plc:al"}]},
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
        assert_eq!(s[1].href, "/ui/subject?subject=did%3Aplc%3Aal");
        assert_eq!(s[3].href, "https://x.example/");
        assert!(segments("plain", None).iter().all(|x| x.href.is_empty()));
    }
}
