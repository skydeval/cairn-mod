//! The Context section of a kryphocron post's or an Umbrae post's screens,
//! and the pages of a thread's earlier posts.
//!
//! Shown only for an open post ([`crate::model::opened`]), to a member of
//! the moderation team:
//!
//! - **the posts above it** that its report opened
//!   ([`super::preview::thread_above`]), ten at a time: "Show earlier posts"
//!   loads `GET /ui/thread-above` ([`ABOVE_PATH`], [`above`]), a fragment the
//!   Post card's thread uses too;
//! - **the posts its held versions quote**, and for an Umbrae repost the post
//!   it reposts, each marked with the versions that name it and judged as its
//!   own post: a quoted post is closed unless a report opened it, a reposted
//!   one is open with its repost. An Umbrae record's are as Umbrae's rules
//!   read it ([`umbrae_named`]): in its own Umbrae or community only;
//! - **Capture** ([`super::capture`]), while cairn holds no version of an open
//!   kryphocron post.
//!
//! The replies below a post and the posts quoting it are not listed, nor is
//! an author's list of kryphocron posts. Nothing here reads a source.

#![deny(clippy::wildcard_enum_match_arm)]

#[cfg(all(test, feature = "umbrae"))]
mod umbrae_named_tests;

use askama::Template;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::Value;
use sqlx::{PgConnection, PgPool};

use super::layer::signed_in;
use super::preview::{
    Above, CompactTemplate, SLOTS, ThreadPost, Viewing, compact, compact_by, thread_above,
};
use super::session::Session;
use super::{UiState, no_store, page, render};
use crate::error::{Error, XrpcError};
use crate::model::context;
use crate::model::opened;
use crate::model::openings::{self, How};
use crate::model::record::{decode_block, value_to_json};
use crate::model::subject::{Subject, SubjectKind, UmbraeUri};

/// The page of a thread's earlier posts.
pub const ABOVE_PATH: &str = "/ui/thread-above";

/// A post another one names, on its screen.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PostEntry {
    /// The URI.
    pub uri: String,
    /// Its subject screen.
    pub href: String,
    /// The post, rendered compact ([`CompactTemplate`]).
    pub html: String,
    /// The CID the reference names, or empty.
    pub cid: String,
    /// `quote` or `repost`.
    pub relation: &'static str,
    /// The versions that name it.
    pub versions: Vec<String>,
    /// The posts whose content it draws ([`ThreadPost::posts`]).
    pub shown: Vec<String>,
}

/// One reference a post's versions make: `(relation, URI, CID, the versions
/// naming it)`.
type Named = (&'static str, String, String, Vec<String>);

fn render_err(_: askama::Error) -> Error {
    Error::Xrpc(XrpcError::internal())
}

fn note(refs: &mut Vec<Named>, relation: &'static str, uri: String, cid: String, version: String) {
    match refs
        .iter_mut()
        .find(|r| r.0 == relation && r.1 == uri && r.2 == cid)
    {
        Some(r) => r.3.push(version),
        None => refs.push((relation, uri, cid, vec![version])),
    }
}

/// The link of page `page` of the posts above `post` that the report event
/// `event` opened, for the part `slot` of a screen.
pub fn above_url(post: &str, event: i64, page: usize, slot: &str) -> String {
    let mut q = url::form_urlencoded::Serializer::new(String::new());
    q.append_pair("post", post)
        .append_pair("event", &event.to_string())
        .append_pair("page", &page.to_string())
        .append_pair("slot", slot);
    format!("{ABOVE_PATH}?{}", q.finish())
}

/// The query of [`ABOVE_PATH`].
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct AboveQuery {
    /// The post whose thread it is.
    pub post: String,
    /// The report event that opened it.
    pub event: i64,
    /// The page, from 0.
    pub page: usize,
    /// The part of the screen asking ([`SLOTS`]).
    pub slot: String,
}

/// A page of a thread's earlier posts (an htmx fragment).
#[derive(Template)]
#[template(path = "thread_above.html")]
pub struct AboveTemplate<'a> {
    /// The page.
    pub above: &'a Above,
}

/// `GET /ui/thread-above` (module docs). A closed post is `403`.
pub async fn above(
    State(st): State<UiState>,
    headers: HeaderMap,
    Query(q): Query<AboveQuery>,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let slot = SLOTS.into_iter().find(|x| *x == q.slot).unwrap_or(SLOTS[0]);
    let r = async {
        let mut conn = st.pool.acquire().await?;
        let viewing = Viewing::of(&mut conn, &s.did).await?;
        let closed = viewing.closed(&mut conn, &q.post).await?;
        if !closed.is_empty() {
            return Ok::<_, sqlx::Error>(Err(closed));
        }
        let above = thread_above(&mut conn, &q.post, Some(q.event), q.page, slot, viewing).await?;
        let posts = above.posts.iter().flat_map(ThreadPost::posts).collect();
        openings::show(&mut conn, &s.did, How::Case, Some(q.event), posts).await?;
        Ok(Ok(above))
    };
    match r.await {
        Ok(Ok(above)) => no_store(render(StatusCode::OK, &AboveTemplate { above: &above })),
        Ok(Err(closed)) => no_store(page(StatusCode::FORBIDDEN, "refused", closed)),
        Err(e) => Error::from(e).into_response(),
    }
}

/// The posts the held versions of the kryphocron post `uri` quote: from the
/// clear `quote`, the record-level `embed` or the decoded content. The caller
/// has asked whether the post is open.
///
/// # Errors
///
/// A database error.
async fn quoted_refs(conn: &mut PgConnection, uri: &str) -> Result<Vec<Named>, sqlx::Error> {
    let versions: Vec<(String, Vec<u8>)> = sqlx::query_as(
        "SELECT cid, value_cbor FROM subject_snapshot WHERE uri = $1
         ORDER BY observed_at DESC, id DESC",
    )
    .bind(uri)
    .fetch_all(&mut *conn)
    .await?;
    let mut refs = Vec::new();
    for (vcid, block) in versions {
        let Ok(value) = decode_block(&block) else {
            continue;
        };
        let v = value_to_json(&value);
        let quote = match context::quote_reference(&v).0 {
            Some(q) => Some(q),
            None => match crate::decode::decode(crate::decode::registry(), uri, &block).await {
                Ok(d) => context::embed_quote(d.embed.as_ref()),
                Err(_) => None,
            },
        };
        let Some(quoted) = quote else { continue };
        // A record value keeps the URIs it was written with: an old-form
        // Umbrae reference is read in its new form.
        let quoted = crate::model::subject::umbrae_uri::normalize_stored(&quoted).into_owned();
        let umbrae = crate::model::subject::is_umbrae_uri(&quoted);
        if !(quoted.starts_with("at://") || umbrae) || quoted == uri {
            continue;
        }
        let cid = v
            .get("quote")
            .and_then(|q| q.get("cid"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        note(&mut refs, "quote", quoted, cid.to_owned(), vcid);
    }
    Ok(refs)
}

/// The Context section.
#[derive(Template)]
#[template(path = "context_section.html")]
pub struct ContextSectionTemplate<'a> {
    /// The CSRF token (Capture).
    pub csrf: &'a str,
    /// The post's URI.
    pub uri: &'a str,
    /// The posts above it.
    pub above: &'a Above,
    /// The heading of the posts it names: "Quoted post" or "Reposted post".
    pub title: &'a str,
    /// The posts its held versions name.
    pub refs: &'a [PostEntry],
    /// cairn holds no version of it: Capture is offered.
    pub capture: bool,
}

/// The Umbrae posts the held versions of the Umbrae record `anchor` name,
/// as Umbrae's rules read each version: a post's quote of an Umbrae post, or
/// a repost's post, each in `anchor`'s own Umbrae, or in a community, in
/// another member's Umbrae of it (Umbrae refuses any other). None in a build
/// without Umbrae support. The caller has asked whether the record is open.
///
/// # Errors
///
/// A database error.
async fn umbrae_refs(conn: &mut PgConnection, anchor: &str) -> Result<Vec<Named>, sqlx::Error> {
    let versions: Vec<(String, Vec<u8>)> = sqlx::query_as(
        "SELECT cid, value_cbor FROM subject_snapshot WHERE uri = $1
         ORDER BY observed_at DESC, id DESC",
    )
    .bind(anchor)
    .fetch_all(&mut *conn)
    .await?;
    let mut refs = Vec::new();
    for (vcid, block) in versions {
        let Ok(value) = decode_block(&block) else {
            continue;
        };
        let Some((relation, uri, cid)) = umbrae_named_by(anchor, &value_to_json(&value)) else {
            continue;
        };
        note(&mut refs, relation, uri, cid, vcid);
    }
    Ok(refs)
}

/// The Umbrae post one version `v` of the Umbrae record `anchor` names.
#[cfg(feature = "umbrae")]
fn umbrae_named_by(anchor: &str, v: &Value) -> Option<(&'static str, String, String)> {
    use crate::umbrae_labeler::posts::{UmbraeRecord, classify};
    match classify(anchor, v)? {
        UmbraeRecord::Post { quote } => quote.map(|q| ("quote", q.uri, q.cid)),
        UmbraeRecord::Repost { subject } => Some(("repost", subject.uri, subject.cid)),
    }
}

/// A build without Umbrae support reads no Umbrae record.
#[cfg(not(feature = "umbrae"))]
fn umbrae_named_by(_anchor: &str, _v: &Value) -> Option<(&'static str, String, String)> {
    None
}

/// The Umbrae posts an Umbrae subject's held versions name
/// (`umbrae_refs`), each shown as a client shows it and judged as its own
/// post. `None` unless the subject is an Umbrae post or repost this member
/// may read.
///
/// # Errors
///
/// A database or template error.
pub async fn umbrae_named(
    conn: &mut PgConnection,
    subject: &Subject,
    viewing: Viewing<'_>,
) -> Result<Option<Vec<PostEntry>>, Error> {
    let Some(anchor) = subject.umbrae_uri().filter(|h| h.is_open()) else {
        return Ok(None);
    };
    if !viewing
        .closed(&mut *conn, anchor.as_bind())
        .await?
        .is_empty()
    {
        return Ok(None);
    }
    let mut out = Vec::new();
    for (relation, uri, cid, versions) in umbrae_refs(&mut *conn, anchor.as_bind()).await? {
        let Some(named) = UmbraeUri::parse_post(&uri) else {
            continue;
        };
        let author = named.author().unwrap_or_default().to_owned();
        let t = compact_by(&mut *conn, &uri, &author, viewing).await?;
        out.push(PostEntry {
            html: CompactTemplate { a: &t }.render().map_err(render_err)?,
            shown: t.posts(),
            href: t.href,
            uri,
            cid,
            relation,
            versions,
        });
    }
    Ok(Some(out))
}

/// The Context section of `subject` for session `s`, a screen about the
/// report event `viewed` (module docs), rendered, with what it draws logged
/// ([`openings`]); empty for a closed post and for any other subject.
///
/// # Errors
///
/// A database or template error.
pub async fn section_for(
    pool: &PgPool,
    s: &Session,
    subject: &Subject,
    viewed: Option<i64>,
) -> Result<String, Error> {
    let mut c = pool.acquire().await?;
    let viewing = Viewing::of(&mut c, &s.did).await?;
    let uri = match subject.kind() {
        SubjectKind::Record(_) if subject.is_kryphocron_post() => subject.to_param(),
        SubjectKind::Umbrae(h) if h.is_open() => h.as_bind().to_owned(),
        SubjectKind::Record(_)
        | SubjectKind::Umbrae(_)
        | SubjectKind::Account
        | SubjectKind::Message { .. }
        | SubjectKind::Convo { .. } => return Ok(String::new()),
    };
    if !viewing.closed(&mut c, &uri).await?.is_empty() {
        return Ok(String::new());
    }
    let above = thread_above(&mut c, &uri, viewed, 0, SLOTS[1], viewing).await?;
    let umbrae = subject.umbrae_uri().is_some();
    let refs = if umbrae {
        umbrae_named(&mut c, subject, viewing)
            .await?
            .unwrap_or_default()
    } else {
        let mut out = Vec::new();
        for (relation, quoted, cid, versions) in quoted_refs(&mut c, &uri).await? {
            let t = compact(&mut c, &quoted, viewing).await?;
            out.push(PostEntry {
                html: CompactTemplate { a: &t }.render().map_err(render_err)?,
                shown: t.posts(),
                href: t.href,
                uri: quoted,
                cid,
                relation,
                versions,
            });
        }
        out
    };
    let mut posts: Vec<String> = above.posts.iter().flat_map(ThreadPost::posts).collect();
    posts.extend(refs.iter().flat_map(|e| e.shown.iter().cloned()));
    openings::show(&mut c, &s.did, How::Case, viewed, posts).await?;
    let capture = !umbrae && !opened::holds(&mut c, &uri).await?;
    ContextSectionTemplate {
        csrf: &s.csrf,
        uri: &uri,
        above: &above,
        title: if refs.iter().any(|e| e.relation == "repost") {
            "Reposted post"
        } else {
            "Quoted post"
        },
        refs: &refs,
        capture,
    }
    .render()
    .map_err(render_err)
}
