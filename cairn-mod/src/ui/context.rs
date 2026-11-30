//! The Context section and the Kryphocron posts listing.
//!
//! Every post here is shown as a client shows it, a kryphocron one decoded
//! ([`super::preview::compact`]); a kryphocron post cairn has not captured yet
//! is offered **Capture** ([`super::capture`]), after which it shows
//! decoded too.
//!
//! **Context** (a kryphocron post with a basis of its own, the anchor A): its
//! subject screen lists the parent, root and quoted posts of A's held
//! versions (the quote from the clear `quote`, the record-level `embed` or
//! the decoded content), each marked with the versions that name it, and
//! two paged listings from prism, `GET /ui/context?anchor=A&relation=reply|
//! quoted_by` (E5 `replyParent = A` / `quoteOf = A`, 25 per page).
//!
//! **An Umbrae post or repost** (an open Umbrae subject with a basis of its
//! own, the same rule): its subject screen shows the Umbrae post its held
//! versions name, as Umbrae's rules read them ([`umbrae_named`]): a post's
//! quote of an Umbrae post in its own Umbrae (or, in a community, the same
//! community), or a repost's post. It is read
//! from E5 alone, never a public source, and shown to the moderation team
//! only. The posts quoting it are listed in the Thread lens's Quoted by
//! section (E5 `quoteOf`), not here.
//!
//! **Kryphocron posts** (an account with the account basis): the kryphocron posts
//! of the DID cairn holds, and `GET /ui/kryphocron-posts?did=D` pages, prism
//! first (E5 `author = D`); when that listing fails the page says so and
//! lists from the author's PDS at once, and once it ends it offers
//! "Continue with the author's PDS" (`source=pds`): the account check
//! first, then `listRecords` 5 per page, nothing
//! listed for an inactive account.
//!
//! Every listing page re-checks the session (an active member, any role)
//! and the basis before any upstream call: no basis of A is `403
//! NotRevealable`, no account basis is `403 NoAccountBasis`. An entry not a
//! kryphocron post of the expected shape is dropped. Listings write no rows and
//! log no record values.

#![deny(clippy::wildcard_enum_match_arm)]

#[cfg(all(test, feature = "umbrae"))]
mod umbrae_named_tests;

use askama::Template;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Deserialize;
use serde_json::Value;
use sqlx::{PgConnection, PgPool};

pub use super::capture::account_basis;
use super::capture::{not_revealable, own_basis};
use super::preview::{CompactTemplate, Viewing, compact};
use super::service::UiService;
use super::session::{self, Session};
use super::{UiState, no_store, page, render};
use crate::clients::pds::Version;
use crate::clients::prism::e5::{ListAnswer, ListBy, ListedPost};
use crate::error::{Error, XrpcError};
use crate::model::context::{self, Relation};
use crate::model::record::{decode_block, value_to_json};
use crate::model::subject::{POST_PRIVATE, Subject, SubjectKind, UmbraeUri};

/// The context listing route.
pub const CONTEXT_PATH: &str = "/ui/context";
/// The Kryphocron posts listing route.
pub const KRYPHOCRON_POSTS_PATH: &str = "/ui/kryphocron-posts";
/// An E5 listing page.
pub const E5_PAGE: u8 = 25;
/// A PDS `listRecords` page (5 records of at most 1,000,000 bytes of
/// `encodedContent` each fit the 8 MiB cap).
pub const PDS_PAGE: u32 = 5;
/// The most held kryphocron posts the Kryphocron posts section shows.
pub const HELD_SHOWN: i64 = 50;

/// What the author's PDS listing gave.
#[derive(Debug, Clone, PartialEq)]
pub enum PdsListing {
    /// A page.
    Page {
        /// The records (each a `postPrivate` of the DID's repo).
        posts: Vec<Version>,
        /// The next page's cursor.
        cursor: Option<String>,
    },
    /// The account check showed it taken down, deactivated or gone: nothing
    /// is listed (the PDS would pass `listRecords` through).
    Inactive(&'static str),
    /// The listing failed.
    Failed(String),
}

fn when(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// Whether `uri` is a `postPrivate` record URI (by `did`, when given).
fn kryphocron_uri(uri: &str, did: Option<&str>) -> bool {
    Subject::record(uri).is_ok_and(|s| s.is_kryphocron_post() && did.is_none_or(|d| s.did() == d))
}

/// One post shown in a listing: decoded when cairn holds it, else with
/// Capture.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PostEntry {
    /// The URI.
    pub uri: String,
    /// Its subject screen.
    pub href: String,
    /// The post, rendered compact ([`CompactTemplate`]), when cairn holds a
    /// version; else empty.
    pub html: String,
    /// A kryphocron post cairn has not captured: Capture is offered.
    pub capture: bool,
    /// The CID the listing or reference names, or empty.
    pub cid: String,
    /// Its `createdAt` as listed, or empty.
    pub created_at: String,
    /// prism assembled the listed value from indexed fields.
    pub unverified: bool,
    /// A context reference's relation (`parent`, `root`, `quote`), or empty.
    pub relation: &'static str,
    /// The versions of A that name it (a context reference), or empty.
    pub versions: Vec<String>,
}

/// Whether cairn holds a version of `uri`.
async fn held(conn: &mut PgConnection, uri: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM subject_snapshot WHERE uri = $1)")
        .bind(uri)
        .fetch_one(conn)
        .await
}

fn render_err(_: askama::Error) -> Error {
    Error::Xrpc(XrpcError::internal())
}

/// The entry for `uri`: the post decoded when held, else Capture for a
/// kryphocron post (and a link for a public one).
async fn entry(conn: &mut PgConnection, uri: &str, viewing: Viewing) -> Result<PostEntry, Error> {
    let mut e = PostEntry {
        uri: uri.to_owned(),
        href: crate::ui::nav::subject_href(uri),
        ..PostEntry::default()
    };
    if held(&mut *conn, uri).await? {
        let t = compact(conn, uri, viewing).await?;
        e.html = CompactTemplate { a: &t }.render().map_err(render_err)?;
    } else {
        e.capture = kryphocron_uri(uri, None);
    }
    Ok(e)
}

async fn listed_entry(
    conn: &mut PgConnection,
    uri: &str,
    cid: String,
    created_at: String,
    unverified: bool,
    viewing: Viewing,
) -> Result<PostEntry, Error> {
    Ok(PostEntry {
        cid,
        created_at,
        unverified,
        ..entry(conn, uri, viewing).await?
    })
}

async fn e5_entry(
    conn: &mut PgConnection,
    p: &ListedPost,
    viewing: Viewing,
) -> Result<PostEntry, Error> {
    listed_entry(
        conn,
        &p.uri,
        p.cid.clone(),
        when(p.created_at),
        !p.verified,
        viewing,
    )
    .await
}

async fn pds_entry(
    conn: &mut PgConnection,
    v: &Version,
    viewing: Viewing,
) -> Result<PostEntry, Error> {
    let created = v
        .value
        .0
        .get("createdAt")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    listed_entry(
        conn,
        &v.uri,
        v.cid.clone().unwrap_or_default(),
        created,
        false,
        viewing,
    )
    .await
}

/// A listing page (an htmx fragment).
#[derive(Template)]
#[template(path = "listing.html")]
pub struct ListingTemplate<'a> {
    /// The CSRF token for the Capture forms.
    pub csrf: &'a str,
    /// The anchor, for a context capture (else empty).
    pub anchor: &'a str,
    /// The relation, for a context capture (else empty).
    pub relation: &'a str,
    /// A note above the entries (a failed or inactive source), or empty.
    pub note: &'a str,
    /// The entries.
    pub entries: &'a [PostEntry],
    /// The next page's URL, or empty.
    pub next: &'a str,
    /// "Continue with the author's PDS", or empty.
    pub continue_pds: &'a str,
}

fn url(path: &str, pairs: &[(&str, &str)]) -> String {
    let mut q = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        q.append_pair(k, v);
    }
    format!("{path}?{}", q.finish())
}

fn refused(e: &XrpcError) -> Response {
    let b = e.body();
    let msg = b.message.as_deref().unwrap_or(b.error.as_ref());
    no_store(page(e.status(), "refused", &format!("{}: {msg}", b.error)))
}

/// `403 NoAccountBasis`.
pub fn no_account_basis() -> XrpcError {
    XrpcError::new(
        StatusCode::FORBIDDEN,
        "NoAccountBasis",
        Some("this account has no event in cairn's log"),
    )
}

/// The session for a listing page: an active member, else `401`.
async fn member(pool: &PgPool, headers: &HeaderMap) -> Result<Session, Response> {
    match session::current(pool, headers).await {
        Ok(Some(s)) => Ok(s),
        Ok(None) => Err(refused(&XrpcError::authentication_required())),
        Err(e) => Err(Error::from(e).into_response()),
    }
}

/// The context listing's query.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct ContextQuery {
    /// A's URI.
    pub anchor: String,
    /// `reply` or `quoted_by`.
    pub relation: String,
    /// The page cursor.
    pub cursor: String,
}

/// `GET /ui/context` (module docs).
pub async fn context_listing(
    State(st): State<UiState>,
    headers: HeaderMap,
    Query(q): Query<ContextQuery>,
) -> Response {
    let s = match member(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Some(anchor) = Subject::record(&q.anchor)
        .ok()
        .filter(Subject::is_kryphocron_post)
    else {
        return refused(&not_revealable());
    };
    let basis = async {
        let mut c = st.pool.acquire().await?;
        own_basis(&mut c, &anchor).await
    };
    match basis.await {
        Ok(Some(_)) => {}
        Ok(None) => return refused(&not_revealable()),
        Err(e) => return Error::from(e).into_response(),
    }
    let a = anchor.to_param();
    let (by, relation) = match Relation::parse(&q.relation) {
        Some(Relation::Reply) => (ListBy::ReplyParent(a.clone()), Relation::Reply),
        Some(Relation::QuotedBy) => (ListBy::QuoteOf(a.clone()), Relation::QuotedBy),
        _ => {
            return refused(&XrpcError::invalid_request(
                "relation must be reply or quoted_by",
            ));
        }
    };
    let Some(svc) = &st.service else {
        return refused(&XrpcError::unavailable(
            "ListingUnavailable",
            "cairn cannot list here",
        ));
    };
    let cursor = Some(q.cursor.as_str()).filter(|c| !c.is_empty());
    let answer = svc.list_e5(by, cursor.map(str::to_owned)).await;
    let r = async {
        let mut conn = st.pool.acquire().await?;
        let viewing = Viewing::of(&mut conn, &s.did).await?;
        Ok::<_, Error>(match answer {
            ListAnswer::Page { posts, cursor, .. } => {
                let mut entries = Vec::new();
                for p in posts
                    .iter()
                    .filter(|p| kryphocron_uri(&p.uri, None) && p.uri != a)
                {
                    entries.push(e5_entry(&mut conn, p, viewing).await?);
                }
                let next = cursor.map_or_else(String::new, |c| {
                    url(
                        CONTEXT_PATH,
                        &[
                            ("anchor", &a),
                            ("relation", relation.as_str()),
                            ("cursor", &c),
                        ],
                    )
                });
                (String::new(), entries, next)
            }
            ListAnswer::Failed(_) => (
                "The listing from prism failed.".to_owned(),
                Vec::new(),
                String::new(),
            ),
        })
    };
    let (note, entries, next) = match r.await {
        Ok(x) => x,
        Err(e) => return e.into_response(),
    };
    no_store(render(
        StatusCode::OK,
        &ListingTemplate {
            csrf: &s.csrf,
            anchor: &a,
            relation: relation.as_str(),
            note: &note,
            entries: &entries,
            next: &next,
            continue_pds: "",
        },
    ))
}

/// The Kryphocron posts listing's query.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct KryphocronPostsQuery {
    /// The author's DID.
    pub did: String,
    /// `e5` (the default) or `pds`.
    pub source: String,
    /// The page cursor.
    pub cursor: String,
}

/// `GET /ui/kryphocron-posts` (module docs).
pub async fn kryphocron_posts(
    State(st): State<UiState>,
    headers: HeaderMap,
    Query(q): Query<KryphocronPostsQuery>,
) -> Response {
    let s = match member(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Some(account) = Subject::account(&q.did).ok() else {
        return refused(&no_account_basis());
    };
    let did = account.did().to_owned();
    let basis = async {
        let mut c = st.pool.acquire().await?;
        account_basis(&mut c, &did).await
    };
    match basis.await {
        Ok(true) => {}
        Ok(false) => return refused(&no_account_basis()),
        Err(e) => return Error::from(e).into_response(),
    }
    let Some(svc) = &st.service else {
        return refused(&XrpcError::unavailable(
            "ListingUnavailable",
            "cairn cannot list here",
        ));
    };
    let cursor = Some(q.cursor.clone()).filter(|c| !c.is_empty());
    let mut note = String::new();
    let mut e5_posts: Vec<ListedPost> = Vec::new();
    let mut pds_posts: Vec<Version> = Vec::new();
    let mut next = String::new();
    let mut continue_pds = String::new();
    let mut from_pds = q.source == "pds";
    if !from_pds {
        match svc
            .list_e5(ListBy::Author(did.clone()), cursor.clone())
            .await
        {
            ListAnswer::Page { posts, cursor, .. } => {
                e5_posts = posts
                    .into_iter()
                    .filter(|p| kryphocron_uri(&p.uri, Some(&did)))
                    .collect();
                match cursor {
                    Some(c) => {
                        next = url(
                            KRYPHOCRON_POSTS_PATH,
                            &[("did", &did), ("source", "e5"), ("cursor", &c)],
                        );
                    }
                    None => {
                        continue_pds =
                            url(KRYPHOCRON_POSTS_PATH, &[("did", &did), ("source", "pds")]);
                    }
                }
            }
            ListAnswer::Failed(_) => {
                "The listing from prism failed; listing from the author's PDS."
                    .clone_into(&mut note);
                from_pds = true;
            }
        }
    }
    if from_pds {
        // A fallback after a failed E5 page starts at the PDS's first page.
        let pds_cursor = if q.source == "pds" { cursor } else { None };
        match svc.list_pds(&did, pds_cursor).await {
            PdsListing::Page { posts, cursor } => {
                pds_posts = posts
                    .into_iter()
                    .filter(|v| kryphocron_uri(&v.uri, Some(&did)))
                    .collect();
                if let Some(c) = cursor {
                    next = url(
                        KRYPHOCRON_POSTS_PATH,
                        &[("did", &did), ("source", "pds"), ("cursor", &c)],
                    );
                }
            }
            PdsListing::Inactive(state) => {
                note = format!(
                    "{note} The account is {state} at its PDS, so nothing is listed from it."
                )
                .trim()
                .to_owned();
            }
            PdsListing::Failed(_) => {
                note = format!("{note} The listing from the author's PDS failed.")
                    .trim()
                    .to_owned();
            }
        }
    }
    let r = async {
        let mut conn = st.pool.acquire().await?;
        let viewing = Viewing::of(&mut conn, &s.did).await?;
        let mut entries = Vec::new();
        for p in &e5_posts {
            entries.push(e5_entry(&mut conn, p, viewing).await?);
        }
        for v in &pds_posts {
            entries.push(pds_entry(&mut conn, v, viewing).await?);
        }
        Ok::<_, Error>(entries)
    };
    let entries = match r.await {
        Ok(e) => e,
        Err(e) => return e.into_response(),
    };
    no_store(render(
        StatusCode::OK,
        &ListingTemplate {
            csrf: &s.csrf,
            anchor: "",
            relation: "",
            note: &note,
            entries: &entries,
            next: &next,
            continue_pds: &continue_pds,
        },
    ))
}

/// The parent, root and quoted posts of A's held versions (the quote from
/// the clear `quote`, the record-level `embed` or the decoded content):
/// `(relation, URI, CID, the versions of A naming it)`.
///
/// # Errors
///
/// A database error.
pub async fn anchor_refs(
    conn: &mut PgConnection,
    anchor: &str,
) -> Result<Vec<(&'static str, String, String, Vec<String>)>, sqlx::Error> {
    let versions: Vec<(String, Vec<u8>)> = sqlx::query_as(
        "SELECT cid, value_cbor FROM subject_snapshot WHERE uri = $1
         ORDER BY observed_at DESC, id DESC",
    )
    .bind(anchor)
    .fetch_all(&mut *conn)
    .await?;
    let mut refs: Vec<(&'static str, String, String, Vec<String>)> = Vec::new();
    for (vcid, block) in versions {
        let Ok(value) = decode_block(&block) else {
            continue;
        };
        let v = value_to_json(&value);
        let mut found: Vec<(&'static str, String, String)> = Vec::new();
        for (rel, key) in [("parent", "parent"), ("root", "root")] {
            if let Some(r) = v.get("reply").and_then(|r| r.get(key))
                && let Some(u) = r.get("uri").and_then(Value::as_str)
            {
                let c = r.get("cid").and_then(Value::as_str).unwrap_or_default();
                found.push((rel, u.to_owned(), c.to_owned()));
            }
        }
        let quote = match context::quote_reference(&v).0 {
            Some(q) => Some(q),
            None => match crate::decode::decode(crate::decode::registry(), anchor, &block).await {
                Ok(d) => context::embed_quote(d.embed.as_ref()),
                Err(_) => None,
            },
        };
        if let Some(u) = quote {
            let c = v
                .get("quote")
                .and_then(|q| q.get("cid"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            found.push(("quote", u, c.to_owned()));
        }
        for (relation, uri, cid) in found {
            // A record value keeps the URIs it was written with: an old-form
            // Umbrae reference is read in its new form.
            let uri = crate::model::subject::umbrae_uri::normalize_stored(&uri).into_owned();
            let umbrae = crate::model::subject::is_umbrae_uri(&uri);
            if !(uri.starts_with("at://") || umbrae) || uri == anchor {
                continue;
            }
            match refs
                .iter_mut()
                .find(|r| r.0 == relation && r.1 == uri && r.2 == cid)
            {
                Some(r) => r.3.push(vcid.clone()),
                None => refs.push((relation, uri, cid, vec![vcid.clone()])),
            }
        }
    }
    Ok(refs)
}

/// The Context section on A's subject screen.
#[derive(Template)]
#[template(path = "context_section.html")]
pub struct ContextSectionTemplate<'a> {
    /// The CSRF token.
    pub csrf: &'a str,
    /// A's URI.
    pub anchor: &'a str,
    /// The posts A's held versions name.
    pub refs: &'a [PostEntry],
    /// The direct replies listing's URL.
    pub replies: &'a str,
    /// The quoting posts listing's URL.
    pub quotes: &'a str,
}

/// The Kryphocron posts section on an account's screen.
#[derive(Template)]
#[template(path = "kryphocron_posts_section.html")]
pub struct KryphocronPostsTemplate<'a> {
    /// The held posts, rendered compact, newest first.
    pub held: &'a [PostEntry],
    /// cairn holds more than the section shows.
    pub more: bool,
    /// The first listing page's URL.
    pub listing: &'a str,
}

/// The Umbrae post an Umbrae subject's held versions name, on its subject
/// screen.
#[derive(Template)]
#[template(path = "umbrae_named_section.html")]
pub struct UmbraeNamedTemplate<'a> {
    /// The heading: "Quoted post" or "Reposted post".
    pub title: &'a str,
    /// The posts, each with its relation (`quote` or `repost`).
    pub refs: &'a [PostEntry],
}

/// The Umbrae posts the held versions of the Umbrae record `anchor` name,
/// as Umbrae's rules read each version: a post's quote of an Umbrae post, or
/// a repost's post, each in `anchor`'s own Umbrae, or in a community, in
/// another member's Umbrae of it (Umbrae refuses any other). `(relation, URI, CID, the versions naming it)`. None in a build
/// without Umbrae support.
///
/// # Errors
///
/// A database error.
pub async fn umbrae_refs(
    conn: &mut PgConnection,
    anchor: &str,
) -> Result<Vec<(&'static str, String, String, Vec<String>)>, sqlx::Error> {
    let versions: Vec<(String, Vec<u8>)> = sqlx::query_as(
        "SELECT cid, value_cbor FROM subject_snapshot WHERE uri = $1
         ORDER BY observed_at DESC, id DESC",
    )
    .bind(anchor)
    .fetch_all(&mut *conn)
    .await?;
    let mut refs: Vec<(&'static str, String, String, Vec<String>)> = Vec::new();
    for (vcid, block) in versions {
        let Ok(value) = decode_block(&block) else {
            continue;
        };
        let Some((relation, uri, cid)) = umbrae_named_by(anchor, &value_to_json(&value)) else {
            continue;
        };
        match refs
            .iter_mut()
            .find(|r| r.0 == relation && r.1 == uri && r.2 == cid)
        {
            Some(r) => r.3.push(vcid),
            None => refs.push((relation, uri, cid, vec![vcid])),
        }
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
/// ([`umbrae_refs`]), each shown as a client shows it, under the reveal
/// basis: `None` unless the subject is an open Umbrae post or repost with a
/// basis of its own in cairn's log ([`own_basis`]) and the viewer is on the
/// moderation team. A named post cairn does not hold yet is read now, from
/// E5 alone (an Umbrae post's read tier), and stored as any read is; one
/// that still is not held shows as its link.
///
/// # Errors
///
/// A database or template error.
pub async fn umbrae_named(
    conn: &mut PgConnection,
    service: Option<&dyn UiService>,
    subject: &Subject,
    viewing: Viewing,
) -> Result<Option<Vec<PostEntry>>, Error> {
    let Some(anchor) = subject.umbrae_uri().filter(|h| h.is_open()) else {
        return Ok(None);
    };
    if !viewing.decode || own_basis(&mut *conn, subject).await?.is_none() {
        return Ok(None);
    }
    let mut out = Vec::new();
    for (relation, uri, cid, versions) in umbrae_refs(&mut *conn, anchor.as_bind()).await? {
        let Some(named) = UmbraeUri::parse_post(&uri) else {
            continue;
        };
        let author = named.author().unwrap_or_default().to_owned();
        if !held(&mut *conn, &uri).await?
            && let Some(svc) = service
            && !crate::purge::marked(&mut *conn, &author).await?
            && let Err(e) = svc.manual_reread(&uri, &author).await
        {
            // The author's DID only: an Umbrae URI is never logged.
            tracing::warn!(event = "umbrae_named_read_failed", did = %author, status = %e.status());
        }
        let mut e = PostEntry {
            uri: uri.clone(),
            href: crate::ui::nav::subject_href(&uri),
            relation,
            cid,
            versions,
            ..PostEntry::default()
        };
        if held(&mut *conn, &uri).await? {
            let t = super::preview::compact_by(conn, &uri, &author, viewing).await?;
            e.html = CompactTemplate { a: &t }.render().map_err(render_err)?;
        }
        out.push(e);
    }
    Ok(Some(out))
}

/// The Context section (a kryphocron post with a basis of its own), the
/// Kryphocron posts section (an account with the account basis) or an Umbrae
/// subject's named post ([`umbrae_named`]), rendered, or empty. `service`
/// reads a named Umbrae post cairn does not hold yet.
///
/// # Errors
///
/// A database or template error.
pub async fn section_for(
    pool: &PgPool,
    service: Option<&dyn UiService>,
    s: &Session,
    subject: &Subject,
) -> Result<String, Error> {
    let mut c = pool.acquire().await?;
    let viewing = Viewing::of(&mut c, &s.did).await?;
    match subject.kind() {
        SubjectKind::Record(r) => {
            let a = format!("at://{}/{}", subject.did(), r.path());
            if own_basis(&mut c, subject).await?.is_none() {
                return Ok(String::new());
            }
            let mut refs = Vec::new();
            for (relation, uri, cid, versions) in anchor_refs(&mut c, &a).await? {
                let mut e = entry(&mut c, &uri, viewing).await?;
                e.relation = relation;
                e.cid = cid;
                e.versions = versions;
                refs.push(e);
            }
            ContextSectionTemplate {
                csrf: &s.csrf,
                anchor: &a,
                refs: &refs,
                replies: &url(CONTEXT_PATH, &[("anchor", &a), ("relation", "reply")]),
                quotes: &url(CONTEXT_PATH, &[("anchor", &a), ("relation", "quoted_by")]),
            }
            .render()
            .map_err(render_err)
        }
        // An Umbrae post's quoted post, or an Umbrae repost's post.
        SubjectKind::Umbrae(_) => {
            let refs = umbrae_named(&mut c, service, subject, viewing)
                .await?
                .unwrap_or_default();
            if refs.is_empty() {
                return Ok(String::new());
            }
            let title = if refs.iter().any(|e| e.relation == "repost") {
                "Reposted post"
            } else {
                "Quoted post"
            };
            UmbraeNamedTemplate { title, refs: &refs }
                .render()
                .map_err(render_err)
        }
        // A chat subject has no kryphocron posts to show.
        SubjectKind::Message { .. } | SubjectKind::Convo { .. } => Ok(String::new()),
        SubjectKind::Account => {
            let did = subject.did();
            if !account_basis(&mut c, did).await? {
                return Ok(String::new());
            }
            let uris: Vec<String> = sqlx::query_scalar(
                "SELECT uri FROM subject_snapshot
                 WHERE did = $1 AND left(uri, length($2)) = $2
                 GROUP BY uri ORDER BY max(observed_at) DESC LIMIT $3",
            )
            .bind(did)
            .bind(format!("at://{did}/{POST_PRIVATE}/"))
            .bind(HELD_SHOWN + 1)
            .fetch_all(&mut *c)
            .await?;
            let more = uris.len() > usize::try_from(HELD_SHOWN).unwrap_or(usize::MAX);
            let mut held = Vec::new();
            for u in uris.iter().take(usize::try_from(HELD_SHOWN).unwrap_or(0)) {
                held.push(entry(&mut c, u, viewing).await?);
            }
            KryphocronPostsTemplate {
                held: &held,
                more,
                listing: &url(KRYPHOCRON_POSTS_PATH, &[("did", did), ("source", "e5")]),
            }
            .render()
            .map_err(render_err)
        }
    }
}
