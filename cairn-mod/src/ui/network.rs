//! What the network says of a public subject, one page a question:
//! `GET /ui/subject/network?subject=<did or at-uri>&show=<view>`, every
//! role with `cases.view`.
//!
//! - **An account:** `followers` and `follows`, a page at a time, and
//!   `links`, the links on its profile.
//! - **A public post:** `likes`, and `versions`, every version with what
//!   changed since the one before it and how many reports named it.
//! - **Another app's public record:** `view`, the record as cairn captured it
//!   ([`super::app_record`]) and what an AppView adds.
//!
//! **Read when opened.** The subject screen only links here ([`links`]); each
//! page makes one read, through the configured AppViews
//! ([`crate::xrpc::appview_reads`]: 10 s and 2 MiB an AppView), and says so
//! when it can't. Nothing read is stored or logged.
//!
//! **Never a kryphocron or Umbrae post.** Any address but an account's or a
//! public record's is refused from its spelling, before the database or an
//! AppView is asked, with the same words for every one ([`NOT_HERE`]), so the
//! page never tells a closed post from a missing one. This screen draws no
//! such post, so it writes nothing to the openings log.
//!
//! **Into the workspace.** `POST /ui/subject/network/add` (CSRF) adds the
//! ticked accounts of one page to the member's workspace.

#![deny(clippy::wildcard_enum_match_arm)]

use std::collections::HashMap;

use askama::Template;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::Value;
use sqlx::PgPool;

use super::actions::Fields;
use super::app_record::{self, AppRecord, Line};
use super::service::UiService;
use super::session::Session;
use super::status::StatusView;
use super::{UiState, csrf_field, csrf_refusal, no_store, page, render, see_other, signed_in};
use crate::auth::roles::Permission;
use crate::error::{Error, XrpcError};
use crate::model::cid::canonical_text;
use crate::model::opened;
use crate::model::subject::{CollectionTier, Subject, SubjectKind};
use crate::xrpc::appview_reads::{List, PEOPLE_PAGE, Person};

#[cfg(test)]
mod tests;

/// Where the pages are served.
pub const NETWORK_PATH: &str = "/ui/subject/network";
/// Adds the ticked accounts to the workspace.
pub const ADD_PATH: &str = "/ui/subject/network/add";
/// The refusal of a subject these pages never ask about.
pub const NOT_HERE: &str =
    "This page is for accounts, public posts and other apps' public records.";
/// The line in place of what could not be read.
pub const UNREAD: &str = "The AppView could not be read just now. Try again in a moment.";
/// The line for a subject the AppView does not have.
pub const NOTHING: &str =
    "The AppView has nothing for this. It may be deleted, taken down there or never seen by it.";
/// The most versions one page draws.
pub const VERSIONS_MAX: usize = 50;
/// The most profile links one page draws.
pub const LINKS_MAX: usize = 50;
/// The longest version text drawn, in characters.
const TEXT_MAX: usize = 5000;
/// The largest word comparison made (the words of one text times the other's).
const DIFF_MAX: usize = 250_000;

const POST: &str = "app.bsky.feed.post";

/// One page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Show {
    /// Who follows the account.
    Followers,
    /// Whom the account follows.
    Follows,
    /// The profile's links.
    Links,
    /// Who liked the post.
    Likes,
    /// The post's versions.
    Versions,
    /// Another app's record.
    View,
}

impl Show {
    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "followers" => Self::Followers,
            "follows" => Self::Follows,
            "links" => Self::Links,
            "likes" => Self::Likes,
            "versions" => Self::Versions,
            "view" => Self::View,
            _ => return None,
        })
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Followers => "followers",
            Self::Follows => "follows",
            Self::Links => "links",
            Self::Likes => "likes",
            Self::Versions => "versions",
            Self::View => "view",
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Followers => "Followers",
            Self::Follows => "Follows",
            Self::Links => "Profile links",
            Self::Likes => "Who liked it",
            Self::Versions => "Every version",
            Self::View => "App preview",
        }
    }
}

/// The pages `subject` has: none for a kryphocron or Umbrae post, a chat
/// subject, or a public record of no known kind.
fn shows(subject: &Subject) -> &'static [Show] {
    if opened::is_guarded(&subject.to_param()) {
        return &[];
    }
    match subject.kind() {
        SubjectKind::Account => &[Show::Followers, Show::Follows, Show::Links],
        SubjectKind::Record(r) if r.tier() == CollectionTier::Public => {
            if r.collection() == POST {
                &[Show::Versions, Show::Likes]
            } else if app_record::has_view(r.collection()) {
                &[Show::View]
            } else {
                &[]
            }
        }
        SubjectKind::Record(_)
        | SubjectKind::Message { .. }
        | SubjectKind::Convo { .. }
        | SubjectKind::Umbrae(_) => &[],
    }
}

fn link(subject: &str, show: Show, cursor: Option<&str>) -> String {
    let mut q = url::form_urlencoded::Serializer::new(String::new());
    q.append_pair("subject", subject);
    q.append_pair("show", show.as_str());
    if let Some(c) = cursor {
        q.append_pair("cursor", c);
    }
    format!("{NETWORK_PATH}?{}", q.finish())
}

/// A link on the subject screen's "Look further" card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MoreLink {
    /// Where to.
    pub href: String,
    /// Its words.
    pub label: &'static str,
    /// Opening it asks an AppView.
    pub network: bool,
}

/// The "Look further" links of `subject`: an account's reports received, then
/// its network pages.
#[must_use]
pub fn links(subject: &Subject) -> Vec<MoreLink> {
    let mut out = Vec::new();
    if matches!(subject.kind(), SubjectKind::Account) {
        out.push(MoreLink {
            href: super::nav::href(super::reports::REPORTS_PATH, "account", subject.did()),
            label: "Reports received",
            network: false,
        });
    }
    let param = subject.to_param();
    out.extend(shows(subject).iter().map(|s| MoreLink {
        href: link(&param, *s, None),
        label: s.label(),
        network: true,
    }));
    out
}

/// A piece of a version's text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Piece {
    /// `""` (the same), `"ins"` or `"del"`.
    pub kind: &'static str,
    /// The text.
    pub text: String,
}

/// One version of a post.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Version {
    /// "Original", "Edit 2".
    pub label: String,
    /// The newest one.
    pub current: bool,
    /// Its CID.
    pub cid: String,
    /// When it was posted or edited, or empty.
    pub when: String,
    /// Reports on this labeler that named this version.
    pub reports: i64,
    /// Its text against the version before it.
    pub text: Vec<Piece>,
    /// Its pictures' alt texts.
    pub alts: Vec<String>,
    /// Its languages, or empty.
    pub langs: String,
    /// Its self-labels, or empty.
    pub labels: String,
    /// What changed since the version before it, or empty.
    pub changed: String,
}

/// `s` as words and the space between them.
fn words(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut space = None;
    for (i, c) in s.char_indices() {
        if space.is_some_and(|was| was != c.is_whitespace()) {
            out.push(&s[start..i]);
            start = i;
        }
        space = Some(c.is_whitespace());
    }
    if start < s.len() {
        out.push(&s[start..]);
    }
    out
}

/// `new` against `old`, word by word. Texts too long to compare are given as
/// the new one alone.
fn diff(old: &str, new: &str) -> Vec<Piece> {
    let (a, b) = (words(old), words(new));
    let whole = |text: &str| {
        vec![Piece {
            kind: "",
            text: text.to_owned(),
        }]
    };
    if old == new || a.len().saturating_mul(b.len()) > DIFF_MAX {
        return whole(new);
    }
    // The longest run of words both hold, from each pair of positions on.
    let w = b.len() + 1;
    let mut best = vec![0u32; (a.len() + 1) * w];
    for i in (0..a.len()).rev() {
        for j in (0..b.len()).rev() {
            best[i * w + j] = if a[i] == b[j] {
                best[(i + 1) * w + j + 1] + 1
            } else {
                best[(i + 1) * w + j].max(best[i * w + j + 1])
            };
        }
    }
    let mut out: Vec<Piece> = Vec::new();
    let mut put = |kind: &'static str, text: &str| match out.last_mut() {
        Some(p) if p.kind == kind => p.text.push_str(text),
        _ => out.push(Piece {
            kind,
            text: text.to_owned(),
        }),
    };
    let (mut i, mut j) = (0, 0);
    while i < a.len() || j < b.len() {
        if i < a.len() && j < b.len() && a[i] == b[j] {
            put("", b[j]);
            (i, j) = (i + 1, j + 1);
        } else if j == b.len() || (i < a.len() && best[(i + 1) * w + j] >= best[i * w + j + 1]) {
            put("del", a[i]);
            i += 1;
        } else {
            put("ins", b[j]);
            j += 1;
        }
    }
    out
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(|s| s.chars().take(100).collect())
        .collect()
}

/// The alt texts in a post's embed, its pictures' and its video's.
pub(crate) fn alts_of(record: &Value) -> Vec<String> {
    let embed = &record["embed"];
    let mut out = Vec::new();
    for e in [embed, &embed["media"]] {
        let pictures = ["images", "items"]
            .iter()
            .filter_map(|k| e[*k].as_array())
            .flatten();
        for alt in pictures.map(|i| &i["alt"]).chain([&e["alt"]]) {
            if let Some(s) = alt.as_str().filter(|s| !s.is_empty()) {
                out.push(s.chars().take(TEXT_MAX).collect());
            }
        }
    }
    out.truncate(20);
    out
}

fn self_labels(record: &Value) -> Vec<String> {
    record["labels"]["values"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|l| l["val"].as_str())
        .map(|s| s.chars().take(100).collect())
        .collect()
}

/// `v`, a record's embed without its alt texts, to tell a change in what is
/// attached from one in how it is described.
fn without_alts(v: &Value) -> Value {
    match v {
        Value::Object(m) => m
            .iter()
            .filter(|(k, _)| *k != "alt")
            .map(|(k, v)| (k.clone(), without_alts(v)))
            .collect::<serde_json::Map<_, _>>()
            .into(),
        Value::Array(a) => a.iter().map(without_alts).collect(),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => v.clone(),
    }
}

/// The versions of a `getPostVersions` answer, newest first, at most
/// [`VERSIONS_MAX`], and how many there are.
fn versions_of(v: &Value, reports: &HashMap<String, i64>) -> (Vec<Version>, usize) {
    let none = Vec::new();
    let all = v["versions"].as_array().unwrap_or(&none);
    let text = |r: &Value| -> String {
        r["text"]
            .as_str()
            .unwrap_or_default()
            .chars()
            .take(TEXT_MAX)
            .collect()
    };
    let out = all
        .iter()
        .enumerate()
        .take(VERSIONS_MAX)
        .map(|(i, p)| {
            let record = &p["record"];
            let before = all.get(i + 1).map(|b| &b["record"]);
            let nth = all.len() - 1 - i;
            let cid = p["cid"].as_str().unwrap_or_default();
            let changed = before.map_or_else(String::new, |b| {
                let mut c = Vec::new();
                if b["text"] != record["text"] {
                    c.push("text");
                }
                if alts_of(b) != alts_of(record) {
                    c.push("alt text");
                }
                if without_alts(&b["embed"]) != without_alts(&record["embed"]) {
                    c.push("what is attached");
                }
                if b["langs"] != record["langs"] {
                    c.push("languages");
                }
                if self_labels(b) != self_labels(record) {
                    c.push("self-labels");
                }
                if c.is_empty() {
                    "something this page doesn't show".to_owned()
                } else {
                    c.join(", ")
                }
            });
            // `editedAt` is absent on the original.
            let at = p["editedAt"]
                .as_str()
                .or_else(|| (nth == 0).then(|| record["createdAt"].as_str()).flatten())
                .unwrap_or_default();
            Version {
                label: if nth == 0 {
                    "Original".to_owned()
                } else {
                    format!("Edit {nth}")
                },
                current: i == 0,
                when: super::preview::long_time(at),
                reports: canonical_text(cid)
                    .and_then(|c| reports.get(&c).copied())
                    .unwrap_or_default(),
                text: match before {
                    Some(b) => diff(&text(b), &text(record)),
                    None => diff("", &text(record))
                        .into_iter()
                        .map(|p| Piece { kind: "", ..p })
                        .collect(),
                }
                .into_iter()
                .filter(|p| !p.text.is_empty())
                .collect(),
                alts: alts_of(record),
                langs: strings(&record["langs"]).join(", "),
                labels: self_labels(record).join(", "),
                changed,
                cid: cid.to_owned(),
            }
        })
        .collect();
    (out, all.len())
}

/// How many reports in the session's lists named each version of the public
/// record `uri`, by CID.
async fn reports_by_version(
    pool: &PgPool,
    labelers: &[i64],
    subject: &Subject,
) -> Result<HashMap<String, i64>, sqlx::Error> {
    let rows: Vec<(String, i64)> = sqlx::query_as(
        "SELECT r.reported_cid, count(*)
         FROM moderation_event e JOIN report_snapshot r ON r.event_id = e.id
         WHERE e.action = 'modEventReport' AND e.subject_did = $1 AND e.subject_uri = $2
           AND e.labeler_id = ANY($3) AND r.reported_cid IS NOT NULL
         GROUP BY r.reported_cid",
    )
    .bind(subject.did())
    .bind(subject.to_param())
    .bind(labelers)
    .fetch_all(pool)
    .await?;
    let mut out = HashMap::new();
    for (cid, n) in rows {
        *out.entry(canonical_text(&cid).unwrap_or(cid)).or_default() += n;
    }
    Ok(out)
}

/// A link on a profile.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfileLink {
    /// Its title, else its host, else empty.
    pub title: String,
    /// The address: as it opens, or as it was given when it is no link.
    pub url: String,
    /// The link's host, or empty.
    pub host: String,
    /// It as a link, or empty.
    pub href: String,
    /// What to be careful about.
    pub warnings: Vec<&'static str>,
    /// Its own record's subject screen, or empty.
    pub record: String,
}

/// The links in `v`, the AppView's profile of `did`.
fn profile_links(did: &str, v: &Value) -> Vec<ProfileLink> {
    v["links"]
        .as_array()
        .into_iter()
        .flatten()
        .take(LINKS_MAX)
        .map(|l| {
            let url: String = l["url"]
                .as_str()
                .unwrap_or_default()
                .chars()
                .take(2000)
                .collect();
            let title: String = l["title"]
                .as_str()
                .unwrap_or_default()
                .trim()
                .chars()
                .take(300)
                .collect();
            let host = url::Url::parse(&url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_owned))
                .unwrap_or_default();
            let own = format!("at://{did}/app.bsky.actor.link/");
            let href = app_record::web_link(&url);
            ProfileLink {
                title: if title.is_empty() {
                    host.clone()
                } else {
                    title
                },
                host: if href.is_empty() { String::new() } else { host },
                warnings: app_record::url_warnings(&url),
                record: l["uri"]
                    .as_str()
                    .filter(|u| u.starts_with(&own))
                    .and_then(super::subject::parse_subject)
                    .map(|s| super::nav::subject_link(&s))
                    .unwrap_or_default(),
                url: if href.is_empty() { url } else { href.clone() },
                href,
            }
        })
        .collect()
}

/// What a page holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    /// A line in place of an answer.
    Note(&'static str),
    /// Accounts, and the next page's link or empty.
    People(Vec<Person>, String),
    /// A profile's links.
    Links(Vec<ProfileLink>),
    /// A post's versions, and the line on those left out, or empty.
    Versions(Vec<Version>, String),
    /// A record as cairn captured it, what the AppView adds, and the line in
    /// place of that when it adds nothing.
    View(Option<AppRecord>, Vec<Line>, &'static str),
}

/// The line for the refusal `e`.
fn unread(e: &XrpcError) -> &'static str {
    if e.status().is_client_error() {
        NOTHING
    } else {
        UNREAD
    }
}

async fn read(
    st: &UiState,
    svc: Option<&dyn UiService>,
    s: &Session,
    subject: &Subject,
    show: Show,
    cursor: Option<&str>,
) -> Result<Body, Error> {
    let param = subject.to_param();
    let Some(svc) = svc else {
        return Ok(Body::Note(UNREAD));
    };
    let list = match show {
        Show::Followers => Some(List::Followers),
        Show::Follows => Some(List::Follows),
        Show::Likes => Some(List::Likes),
        Show::Links | Show::Versions | Show::View => None,
    };
    if let Some(list) = list {
        return Ok(match svc.people(list, &param, cursor).await {
            Ok(p) => {
                let next = p
                    .cursor
                    .map(|c| link(&param, show, Some(&c)))
                    .unwrap_or_default();
                Body::People(p.people, next)
            }
            Err(e) => Body::Note(unread(&e)),
        });
    }
    if show == Show::Links {
        return Ok(match svc.network_profile(&param).await {
            Ok(v) => Body::Links(profile_links(&param, &v)),
            Err(e) => Body::Note(unread(&e)),
        });
    }
    if show == Show::Versions {
        return Ok(match svc.post_versions(&param).await {
            Ok(v) => {
                let reports = reports_by_version(&st.pool, &s.row_ids(), subject).await?;
                let (versions, total) = versions_of(&v, &reports);
                let more = if total > versions.len() {
                    format!("The {} older ones aren't shown.", total - versions.len())
                } else {
                    String::new()
                };
                Body::Versions(versions, more)
            }
            Err(e) => Body::Note(unread(&e)),
        });
    }
    let SubjectKind::Record(r) = subject.kind() else {
        return Ok(Body::Note(NOTHING));
    };
    let mut conn = st.pool.acquire().await?;
    let Some((cid, record)) = super::preview::shown_app(&mut conn, &param).await? else {
        return Ok(Body::View(
            None,
            Vec::new(),
            "cairn holds no version of this record, so there is none to ask about.",
        ));
    };
    drop(conn);
    let (lines, note) = match svc.record_view(&param, &cid).await {
        Ok(v) => {
            let lines = app_record::view_lines(r.collection(), &v["view"]);
            let note = if lines.is_empty() {
                "The AppView makes no preview of this version."
            } else {
                ""
            };
            (lines, note)
        }
        Err(e) => (Vec::new(), unread(&e)),
    };
    Ok(Body::View(record, lines, note))
}

/// The screen.
#[derive(Template)]
#[template(path = "network.html")]
struct NetworkTemplate<'a> {
    status: &'a StatusView,
    did: &'a str,
    role: &'a str,
    csrf: &'a str,
    /// The subject's string.
    subject: &'a str,
    /// Its screen.
    subject_link: String,
    /// The account.
    account: &'a str,
    /// The page's name.
    title: &'static str,
    /// Every page of the subject: its link, name, and whether it is this one.
    tabs: Vec<(String, &'static str, bool)>,
    /// This page, for the way back after adding.
    here: String,
    body: Body,
}

/// The screen's query.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct NetworkQuery {
    /// A DID or a public record's at-URI.
    pub subject: String,
    /// The page ([`Show`]), or empty for the subject's first.
    pub show: String,
    /// A page of accounts' cursor.
    pub cursor: String,
}

fn refused(status: StatusCode, msg: &str) -> Response {
    no_store(page(status, "refused", msg))
}

/// `GET /ui/subject/network` (see the module docs).
pub async fn screen(
    State(st): State<UiState>,
    headers: HeaderMap,
    Query(q): Query<NetworkQuery>,
) -> Response {
    let s = match super::layer::signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if !s.role.has(Permission::CasesView) {
        return refused(
            StatusCode::FORBIDDEN,
            "This page needs the cases.view permission on this labeler.",
        );
    }
    let subject = Some(q.subject.trim())
        .filter(|u| !opened::is_guarded(u))
        .and_then(super::subject::parse_subject)
        .filter(|x| !shows(x).is_empty());
    let Some(subject) = subject else {
        return refused(StatusCode::BAD_REQUEST, NOT_HERE);
    };
    let has = shows(&subject);
    let show = if q.show.is_empty() {
        has[0]
    } else {
        match Show::parse(&q.show).filter(|x| has.contains(x)) {
            Some(x) => x,
            None => return refused(StatusCode::BAD_REQUEST, NOT_HERE),
        }
    };
    let cursor = Some(q.cursor.as_str()).filter(|c| !c.is_empty());
    let r = async {
        let status = StatusView::gather(&st.pool, &st.status).await?;
        let body = read(&st, st.service.as_deref(), &s, &subject, show, cursor).await?;
        let param = subject.to_param();
        Ok::<_, Error>(no_store(render(
            StatusCode::OK,
            &NetworkTemplate {
                status: &status,
                did: &s.did,
                role: s.role.as_str(),
                csrf: &s.csrf,
                subject: &param,
                subject_link: super::nav::subject_link(&subject),
                account: subject.did(),
                title: show.label(),
                tabs: has
                    .iter()
                    .map(|x| (link(&param, *x, None), x.label(), *x == show))
                    .collect(),
                here: link(&param, show, cursor),
                body,
            },
        )))
    }
    .await;
    r.unwrap_or_else(IntoResponse::into_response)
}

/// `POST /ui/subject/network/add` (CSRF): `subject` once an account, at most
/// one page of them; then back to the page.
pub async fn add(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(r) = csrf_refusal(&s, &headers, csrf_field(&body).as_deref()) {
        return r;
    }
    let f = Fields::parse(&body);
    let picked = f.all("subject");
    if picked.is_empty() {
        return refused(StatusCode::BAD_REQUEST, "Tick at least one account.");
    }
    let accounts: Vec<String> = picked
        .iter()
        .filter_map(|p| super::subject::parse_subject(p))
        .filter(|x| matches!(x.kind(), SubjectKind::Account))
        .map(|x| x.to_param())
        .filter(|a| a.len() <= super::workspace::MAX_ITEM_BYTES)
        .collect();
    if picked.len() > PEOPLE_PAGE || accounts.len() != picked.len() {
        return refused(StatusCode::BAD_REQUEST, "Not a page of accounts.");
    }
    for a in &accounts {
        if let Err(e) = super::workspace::add(&st.pool, &s.did, a).await {
            return Error::from(e).into_response();
        }
    }
    let back = super::nav::return_to_or(f.get("back"), super::workspace::WORKSPACE_PATH);
    no_store(see_other(&super::nav::with_outcome(back, "in-workspace")))
}
