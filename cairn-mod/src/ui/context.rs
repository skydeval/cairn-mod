//! The Context section and the Private posts listing ( "Context
//!", "Reaching an account's posts"; L32, L35, L40, L53, L54, L67).
//!
//! **Context** (a private post revealable on its own, the anchor A): its
//! subject screen lists the parent, root and clear-quote references of A's
//! held versions (URI and CID, marked with the version, and the clear fields
//! of the target's current version when cairn holds it), and two paged
//! listings from prism, `GET /ui/context?anchor=A&relation=reply|quoted_by`
//! (E5 `replyParent = A` / `quoteOf = A`, 25 per page). A record-level
//! `embed` quote and a quote only in the payload are never read here: the
//! reveal panel lists them from that reveal's own decode output.
//!
//! **Private posts** (an account with the account basis): the `postPrivate`
//! posts of the DID cairn holds, and `GET /ui/private-posts?did=D` pages,
//! prism first (E5 `author = D`); when that listing fails the page says so
//! and lists from the author's PDS at once, and once it ends it offers
//! "Continue with the author's PDS" (`source=pds`): the account check of
//! "Reading the author's PDS" first, then `listRecords` 5 per page, nothing
//! listed for an inactive account.
//!
//! Every listing page re-checks the session (an active member, any role,
//! L29) and the basis before any upstream call: no basis of A is `403
//! NotRevealable`, no account basis is `403 NoAccountBasis`. Entries show
//! URI, CID, created-at and clear fields only;
//! an entry not a `postPrivate` of the expected shape is dropped. Listings
//! write no rows and log no record values. Each private entry has
//! **Reveal** (a reveal-time fetch), or **Reveal as context** with the
//! anchor and relation.

use askama::Template;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Deserialize;
use serde_json::Value;
use sqlx::{PgConnection, PgPool};

use super::reveal::{not_revealable, own_basis};
use super::session::{self, Session};
use super::subject::FieldLine;
use super::{UiState, no_store, page, render};
use crate::clients::pds::Version;
use crate::clients::prism::e5::{ListAnswer, ListBy, ListedPost};
use crate::error::{Error, XrpcError};
use crate::model::context::{self, Relation};
use crate::model::record::{decode_block, value_to_json};
use crate::model::subject::{POST_PRIVATE, Subject};
use crate::xrpc::compat::{REDACTED_KEY, compat_value};

/// The context listing route.
pub const CONTEXT_PATH: &str = "/ui/context";
/// The Private posts listing route.
pub const PRIVATE_POSTS_PATH: &str = "/ui/private-posts";
/// An E5 listing page.
pub const E5_PAGE: u8 = 25;
/// A PDS `listRecords` page (5 records of at most 1,000,000 bytes of
/// `encodedContent` each fit the 8 MiB cap).
pub const PDS_PAGE: u32 = 5;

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
    /// Steps 1–2 showed the account taken down, deactivated or gone: nothing
    /// is listed (the PDS would pass `listRecords` through).
    Inactive(&'static str),
    /// The listing failed.
    Failed(String),
}

fn when(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// The clear fields of a private-post value, through the serializer.
pub fn clear_fields(value: Value) -> Vec<FieldLine> {
    let mut shown = compat_value(POST_PRIVATE, value);
    let Some(map) = shown.as_object_mut() else {
        return Vec::new();
    };
    map.remove(REDACTED_KEY);
    map.iter()
        .map(|(k, v)| FieldLine {
            name: k.clone(),
            value: match v {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            },
        })
        .collect()
}

/// Whether `uri` is a `postPrivate` record URI (by `did`, when given).
fn private_uri(uri: &str, did: Option<&str>) -> bool {
    Subject::record(uri).is_ok_and(|s| s.is_private_post() && did.is_none_or(|d| s.did() == d))
}

/// One listed post.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedLine {
    /// The URI.
    pub uri: String,
    /// The CID.
    pub cid: String,
    /// Its `createdAt`, or empty.
    pub created_at: String,
    /// Clear fields only.
    pub fields: Vec<FieldLine>,
    /// prism assembled the value from indexed fields.
    pub unverified: bool,
}

fn e5_line(p: &ListedPost) -> ListedLine {
    ListedLine {
        uri: p.uri.clone(),
        cid: p.cid.clone(),
        created_at: when(p.created_at),
        fields: clear_fields(p.value.0.clone()),
        unverified: !p.verified,
    }
}

fn pds_line(v: &Version) -> ListedLine {
    ListedLine {
        uri: v.uri.clone(),
        cid: v.cid.clone().unwrap_or_default(),
        created_at: v
            .value
            .0
            .get("createdAt")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        fields: clear_fields(v.value.0.clone()),
        unverified: false,
    }
}

/// A listing page (an htmx fragment).
#[derive(Template)]
#[template(path = "listing.html")]
pub struct ListingTemplate<'a> {
    /// The CSRF token for the reveal forms.
    pub csrf: &'a str,
    /// The anchor, for Reveal as context (else empty).
    pub anchor: &'a str,
    /// The relation, for Reveal as context (else empty).
    pub relation: &'a str,
    /// A note above the entries (a failed or inactive source), or empty.
    pub note: &'a str,
    /// The entries.
    pub entries: &'a [ListedLine],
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

/// Whether `did` has the account basis: an event on its account subject.
///
/// # Errors
///
/// A database error.
pub async fn account_basis(conn: &mut PgConnection, did: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM moderation_event
                        WHERE subject_did = $1 AND subject_record_path = '')",
    )
    .bind(did)
    .fetch_one(conn)
    .await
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
        .filter(Subject::is_private_post)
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
    let a = anchor.uri().unwrap_or_default();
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
    let (note, entries, next) = match svc.list_e5(by, cursor.map(str::to_owned)).await {
        ListAnswer::Page { posts, cursor, .. } => {
            let entries: Vec<ListedLine> = posts
                .iter()
                .filter(|p| private_uri(&p.uri, None) && p.uri != a)
                .map(e5_line)
                .collect();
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

/// The Private posts listing's query.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct PrivatePostsQuery {
    /// The author's DID.
    pub did: String,
    /// `e5` (the default) or `pds`.
    pub source: String,
    /// The page cursor.
    pub cursor: String,
}

/// `GET /ui/private-posts` (module docs).
pub async fn private_posts(
    State(st): State<UiState>,
    headers: HeaderMap,
    Query(q): Query<PrivatePostsQuery>,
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
    let mut entries = Vec::new();
    let mut next = String::new();
    let mut continue_pds = String::new();
    let mut from_pds = q.source == "pds";
    if !from_pds {
        match svc
            .list_e5(ListBy::Author(did.clone()), cursor.clone())
            .await
        {
            ListAnswer::Page { posts, cursor, .. } => {
                entries = posts
                    .iter()
                    .filter(|p| private_uri(&p.uri, Some(&did)))
                    .map(e5_line)
                    .collect();
                match cursor {
                    Some(c) => {
                        next = url(
                            PRIVATE_POSTS_PATH,
                            &[("did", &did), ("source", "e5"), ("cursor", &c)],
                        );
                    }
                    None => {
                        continue_pds = url(PRIVATE_POSTS_PATH, &[("did", &did), ("source", "pds")]);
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
                entries = posts
                    .iter()
                    .filter(|v| private_uri(&v.uri, Some(&did)))
                    .map(pds_line)
                    .collect();
                if let Some(c) = cursor {
                    next = url(
                        PRIVATE_POSTS_PATH,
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

/// One reference of A's held versions (parent, root or clear quote).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextRef {
    /// `parent`, `root` or `quote`.
    pub relation: &'static str,
    /// The target's URI.
    pub uri: String,
    /// The CID the reference names, or empty.
    pub cid: String,
    /// The versions of A that name it.
    pub versions: Vec<String>,
    /// The target's current version's clear fields, when cairn holds it.
    pub fields: Vec<FieldLine>,
}

/// The parent, root and clear-quote references of A's held versions, to
/// `postPrivate` targets.
///
/// # Errors
///
/// A database error.
pub async fn anchor_refs(
    conn: &mut PgConnection,
    anchor: &str,
) -> Result<Vec<ContextRef>, sqlx::Error> {
    let versions: Vec<(String, Vec<u8>)> = sqlx::query_as(
        "SELECT cid, value_cbor FROM subject_snapshot WHERE uri = $1
         ORDER BY observed_at DESC, id DESC",
    )
    .bind(anchor)
    .fetch_all(&mut *conn)
    .await?;
    let mut refs: Vec<ContextRef> = Vec::new();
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
        if let Some(u) = context::clear_quote(&v) {
            let c = v["quote"]
                .get("cid")
                .and_then(Value::as_str)
                .unwrap_or_default();
            found.push(("quote", u.to_owned(), c.to_owned()));
        }
        for (relation, uri, cid) in found {
            if !private_uri(&uri, None) || uri == anchor {
                continue;
            }
            match refs
                .iter_mut()
                .find(|r| r.relation == relation && r.uri == uri && r.cid == cid)
            {
                Some(r) => r.versions.push(vcid.clone()),
                None => refs.push(ContextRef {
                    relation,
                    uri,
                    cid,
                    versions: vec![vcid.clone()],
                    fields: Vec::new(),
                }),
            }
        }
    }
    for r in &mut refs {
        if let Some(cur) = crate::model::snapshot::current_version(&mut *conn, &r.uri).await?
            && let Ok(value) = decode_block(&cur.value_cbor)
        {
            r.fields = clear_fields(value_to_json(&value));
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
    /// The references of A's held versions.
    pub refs: &'a [ContextRef],
    /// The direct replies listing's URL.
    pub replies: &'a str,
    /// The quoting posts listing's URL.
    pub quotes: &'a str,
}

/// The Private posts section on an account's screen.
#[derive(Template)]
#[template(path = "private_posts_section.html")]
pub struct PrivatePostsTemplate<'a> {
    /// The CSRF token.
    pub csrf: &'a str,
    /// The held posts: `(URI, subject screen link)`.
    pub held: &'a [(String, String)],
    /// The first listing page's URL.
    pub listing: &'a str,
}

/// The Context section (a private post revealable on its own) or the
/// Private posts section (an account with the account basis), rendered, or
/// empty.
///
/// # Errors
///
/// A database error.
pub async fn section_for(
    pool: &PgPool,
    s: &Session,
    subject: &Subject,
) -> Result<String, sqlx::Error> {
    let mut c = pool.acquire().await?;
    match subject.uri() {
        Some(a) => {
            if own_basis(&mut c, subject).await?.is_none() {
                return Ok(String::new());
            }
            let refs = anchor_refs(&mut c, &a).await?;
            Ok(ContextSectionTemplate {
                csrf: &s.csrf,
                anchor: &a,
                refs: &refs,
                replies: &url(CONTEXT_PATH, &[("anchor", &a), ("relation", "reply")]),
                quotes: &url(CONTEXT_PATH, &[("anchor", &a), ("relation", "quoted_by")]),
            }
            .render()
            .unwrap_or_default())
        }
        None => {
            let did = subject.did();
            if !account_basis(&mut c, did).await? {
                return Ok(String::new());
            }
            let held: Vec<String> = sqlx::query_scalar(
                "SELECT DISTINCT uri FROM subject_snapshot
                 WHERE did = $1 AND left(uri, length($2)) = $2 ORDER BY uri",
            )
            .bind(did)
            .bind(format!("at://{did}/{POST_PRIVATE}/"))
            .fetch_all(&mut *c)
            .await?;
            let held: Vec<(String, String)> = held
                .into_iter()
                .map(|u| {
                    let link = url("/ui/subject", &[("subject", &u)]);
                    (u, link)
                })
                .collect();
            Ok(PrivatePostsTemplate {
                csrf: &s.csrf,
                held: &held,
                listing: &url(PRIVATE_POSTS_PATH, &[("did", did), ("source", "e5")]),
            }
            .render()
            .unwrap_or_default())
        }
    }
}
