//! The Thread lens layout: the reported post inside its conversation.
//!
//! - **`GET /ui/work/thread?case=`** ([`PATH`], [`thread`]): the case
//!   `case` names ([`CaseKey::to_param`]), or, with no `case`, the first
//!   case of the list (`queue=`, `tab=`, `after=`, as Focus picks it). The
//!   case's head and actions as on Focus, then the post as cairn holds it in
//!   the place the conversation loads into, then "Review the author's other
//!   replies". The first paint reads nothing over the network: the page
//!   carries only the two partials' `hx-get` triggers.
//! - **`GET /ui/work/thread/conversation?uri=`** ([`CONVERSATION_PATH`],
//!   [`conversation`]): loaded once the page is shown. The posts above the
//!   reported one, the reported one marked, then its replies, each as text
//!   with its author (shown by handle) and its own actions.
//!   - A public post: a live `app.bsky.feed.getPostThread` through the
//!     hydration appviews ([`UiService::appview_thread`]).
//!   - A kryphocron or Umbrae post: never the public appview. Its parent and
//!     root from the versions cairn holds, its replies from E5
//!     `replyParent` ([`ListBy::ReplyParent`]), only when the post has a
//!     basis of its own in cairn's log, as the Context section rules
//!     ([`own_basis`]). Each kryphocron post's text is decoded from what cairn
//!     holds, for the moderation team only ([`preview::compact`]).
//! - **`GET /ui/work/thread/author?did=&source=&cursor=`**
//!   ([`AUTHOR_PATH`], [`author`]): loaded on request, one page at a time.
//!   The account's public replies (`getAuthorFeed`,
//!   [`UiService::appview_author_replies`]), or with `source=umbrae` (the
//!   page asks for it on a kryphocron post's case) its kryphocron replies from E5
//!   `author` ([`ListBy::Author`]) under the account basis.
//! - **`GET /ui/work/thread/quotes?uri=&cursor=`** ([`QUOTES_PATH`],
//!   [`quotes`]): loaded once the page is shown, one page at a time, for an
//!   Umbrae post or a kryphocron post only ([`read_quotes`]). The posts
//!   quoting it from E5 `quoteOf` ([`ListBy::QuoteOf`]), never the public
//!   appview, only when the post has a basis of its own in cairn's log
//!   ([`own_basis`]). An Umbrae post's quotes are kept only when they are
//!   Umbrae posts in its own Umbrae, or in a community, in another member's
//!   Umbrae of the same community. Each one's text comes from the versions
//!   cairn holds, for the moderation team only. A public post's quotes are
//!   not listed.
//! - **Each message's actions** are the registry's own offers on that post
//!   ([`registry::offers`] from [`ActionPanel::offer`]): its label actions,
//!   Escalate when an open report on it is visible to the member, and Open
//!   ([`row_offers`]). They go back to this case.
//!
//! The partials list their messages in sections ([`Section`]), one per kind
//! of related post: the conversation, the author's replies, the quotes.
//! Nothing here writes a row or logs a post's content.

#![deny(clippy::wildcard_enum_match_arm)]

use askama::Template;
use axum::Router;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::get;
use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgPool};

use super::{Actions, CaseView, Frame, focus};
use crate::clients::appview::ThreadItem;
use crate::clients::prism::e5::{ListAnswer, ListBy};
use crate::error::Error;
use crate::model::labeler::umbrae_gate;
use crate::model::queues::QueueAccess;
use crate::model::reports::is_appeal;
use crate::model::subject::{Subject, SubjectKind, UmbraeUri, is_umbrae_uri};
use crate::ui::actions::ActionPanel;
use crate::ui::capture::{account_basis, not_revealable, own_basis};
use crate::ui::case::{Case, CaseFilter, CaseKey, CaseTab, Viewer};
use crate::ui::context::{anchor_refs, no_account_basis};
use crate::ui::layer::signed_in;
use crate::ui::preview::{self, Viewing};
use crate::ui::registry::{self, ActionId, CaseCtx, Offer, ReportCase};
use crate::ui::report::Offers;
use crate::ui::screens::failed;
use crate::ui::service::UiService;
use crate::ui::session::Session;
use crate::ui::status::StatusView;
use crate::ui::subject::parse_shown;
use crate::ui::{UiState, nav, no_store, render};

#[cfg(test)]
mod tests;

/// Whether its screens exist. Only a built layout is offered; a member's
/// choice of one that is not built opens Classic.
pub const BUILT: bool = true;

/// The Thread lens.
pub const PATH: &str = "/ui/work/thread";
/// The conversation partial.
pub const CONVERSATION_PATH: &str = "/ui/work/thread/conversation";
/// The author's replies partial.
pub const AUTHOR_PATH: &str = "/ui/work/thread/author";
/// The quotes partial.
pub const QUOTES_PATH: &str = "/ui/work/thread/quotes";

/// The public post collection.
const FEED_POST: &str = "app.bsky.feed.post";
/// The deepest reply level drawn indented.
pub const MAX_LEVEL: i32 = 3;

/// Its routes, chained onto `r`.
pub fn routes(r: Router<UiState>) -> Router<UiState> {
    r.route(PATH, get(thread))
        .route(CONVERSATION_PATH, get(conversation))
        .route(AUTHOR_PATH, get(author))
        .route(QUOTES_PATH, get(quotes))
}

/// The lens's query.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ThreadQuery {
    /// The case ([`CaseKey::to_param`]), or empty for the list's first.
    pub case: String,
    /// The queue (`-1`: unmatched), or empty for every queue.
    pub queue: String,
    /// The tab.
    pub tab: String,
    /// The case just worked: the list goes on after it.
    pub after: String,
}

impl ThreadQuery {
    /// The query of a lens link; other fields are ignored.
    #[must_use]
    pub fn parse(raw: Option<&str>) -> Self {
        let mut q = Self::default();
        for (k, v) in url::form_urlencoded::parse(raw.unwrap_or_default().as_bytes()) {
            let v = v.trim().to_owned();
            match k.as_ref() {
                "case" => q.case = v,
                "queue" => q.queue = v,
                "tab" => q.tab = v,
                "after" => q.after = v,
                _ => {}
            }
        }
        q
    }

    /// The list's filter.
    fn filter(&self) -> CaseFilter {
        CaseFilter {
            queue: self.queue.parse().ok(),
            tab: CaseTab::parse(&self.tab),
            limit: 10,
            ..CaseFilter::default()
        }
    }

    /// The list's link, going on after `after`.
    #[must_use]
    pub fn list_link(&self, after: Option<&str>) -> String {
        let mut s = url::form_urlencoded::Serializer::new(String::new());
        if let Ok(q) = self.queue.parse::<i32>() {
            s.append_pair("queue", &q.to_string());
        }
        let tab = CaseTab::parse(&self.tab);
        if tab != CaseTab::All {
            s.append_pair("tab", tab.as_str());
        }
        if let Some(a) = after {
            s.append_pair("after", a);
        }
        let q = s.finish();
        if q.is_empty() {
            PATH.to_owned()
        } else {
            format!("{PATH}?{q}")
        }
    }
}

/// The lens on case `key` ([`CaseKey::to_param`]).
#[must_use]
pub fn case_link(key: &str) -> String {
    link(PATH, &[("case", key)])
}

fn link(path: &str, pairs: &[(&str, &str)]) -> String {
    let mut s = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        s.append_pair(k, v);
    }
    format!("{path}?{}", s.finish())
}

/// Whether `subject` is a post with a conversation: a public
/// `app.bsky.feed.post` or a kryphocron post.
#[must_use]
pub fn is_post(subject: &Subject) -> bool {
    match subject.kind() {
        SubjectKind::Record(r) => r.collection() == FEED_POST || subject.is_kryphocron_post(),
        SubjectKind::Account
        | SubjectKind::Message { .. }
        | SubjectKind::Convo { .. }
        | SubjectKind::Umbrae(_) => false,
    }
}

/// Whether the Thread lens lists the posts quoting `subject`: an open
/// Umbrae post (not a repost) or a kryphocron post. A public post's
/// quotes are not listed.
#[must_use]
pub fn has_quotes(subject: &Subject) -> bool {
    subject.is_kryphocron_post() || subject.umbrae_uri().is_some_and(open_umbrae_post)
}

/// Whether `h` is an Umbrae post this build parsed (not a repost).
fn open_umbrae_post(h: &UmbraeUri) -> bool {
    h.is_open() && h.is_post()
}

/// The Thread lens screen.
#[derive(Template)]
#[template(path = "work/thread.html")]
pub struct ThreadTemplate<'a> {
    /// The status banners.
    pub status: &'a StatusView,
    /// The member.
    pub did: &'a str,
    /// Their role's name.
    pub role: &'a str,
    /// Their CSRF token.
    pub csrf: &'a str,
    /// The frame.
    pub frame: Frame,
    /// The case, or `None`: the empty state.
    pub current: Option<CaseView<'a>>,
    /// The report the viewer claim is made on.
    pub anchor: i64,
    /// The case's actions.
    pub actions: Actions,
    /// The conversation partial's link, or empty (not a post).
    pub conversation: String,
    /// The author's replies partial's link.
    pub author: String,
    /// The quotes partial's link, or empty (a public post, or not a post).
    pub quotes: String,
    /// The empty state's words.
    pub empty: String,
}

/// One message as a partial shows it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Message {
    /// The post's URI.
    pub uri: String,
    /// Its author's DID (shown as the handle).
    pub did: String,
    /// Its text, or empty.
    pub text: String,
    /// What shows in place of its text, or empty.
    pub note: String,
    /// When it was posted, or empty.
    pub when: String,
    /// Its indent: 0 for the posts above and the reported one, else its
    /// reply level (at most [`MAX_LEVEL`]).
    pub level: i32,
    /// Above the reported post.
    pub above: bool,
    /// The reported post.
    pub reported: bool,
}

/// A group of messages in a partial.
#[derive(Debug, Clone, Default)]
pub struct Section {
    /// Its kind, as a class (`conversation`, `author`).
    pub kind: &'static str,
    /// Its heading, or empty.
    pub title: &'static str,
    /// A note above it (a source that did not answer), or empty.
    pub note: String,
    /// The messages, each with its own actions.
    pub rows: Vec<(Message, Actions)>,
}

/// The conversation, author and quotes partials.
#[derive(Template)]
#[template(path = "work/thread_messages.html")]
pub struct MessagesTemplate {
    /// The sections.
    pub sections: Vec<Section>,
    /// The next page's link, or empty.
    pub next: String,
    /// The next page's button words.
    pub more: &'static str,
}

/// `GET /ui/work/thread`: the lens (see the module docs).
pub async fn thread(
    State(st): State<UiState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let q = ThreadQuery::parse(raw.as_deref());
    match screen(&st, &s, &q).await {
        Ok(r) => r,
        Err(e) => failed(e),
    }
}

async fn screen(st: &UiState, s: &Session, q: &ThreadQuery) -> Result<Response, Error> {
    let pool = &st.pool;
    let (case, progress, empty) = if q.case.is_empty() {
        let after = Some(q.after.clone()).filter(|a| !a.is_empty());
        let scan = focus::scan_list(pool, Viewer::from(s), &q.filter(), after, 2, None).await?;
        let mut current = None;
        for c in &scan.found {
            if let Some(case) = Case::load(pool, &st.panel, s, &c.key).await? {
                current = Some(case);
                break;
            }
        }
        let empty = focus::empty_words(scan.progress, scan.taken);
        (current, Some(scan.progress), empty)
    } else {
        let case = match CaseKey::parse(s.labeler_id, &q.case) {
            Some(k) => Case::load(pool, &st.panel, s, &k).await?,
            None => None,
        };
        let empty = "This case has no open reports you can see.".to_owned();
        (case, None, empty)
    };
    let (actions, conversation, author, quotes) = match &case {
        Some(c) => {
            let here = c.summary.key.to_param();
            let return_to = if q.case.is_empty() {
                q.list_link(Some(&here))
            } else {
                case_link(&here)
            };
            let actions = focus::actions_of(pool, s, c, &return_to, None).await?;
            let subject = parse_shown(&c.summary.key.subject, c.summary.key.convo.as_deref());
            let conversation = subject
                .as_ref()
                .filter(|x| is_post(x))
                .map(|x| link(CONVERSATION_PATH, &[("uri", &x.to_param())]))
                .unwrap_or_default();
            let umbrae = subject.as_ref().is_some_and(Subject::is_kryphocron_post);
            let did = c.summary.account_did.as_str();
            let author = if umbrae {
                link(AUTHOR_PATH, &[("did", did), ("source", "umbrae")])
            } else {
                link(AUTHOR_PATH, &[("did", did)])
            };
            let quotes = subject
                .as_ref()
                .filter(|x| has_quotes(x))
                .map(|x| link(QUOTES_PATH, &[("uri", &x.to_param())]))
                .unwrap_or_default();
            (actions, conversation, author, quotes)
        }
        None => (
            Actions::default(),
            String::new(),
            String::new(),
            String::new(),
        ),
    };
    let status = StatusView::gather(pool, &st.status).await?;
    Ok(no_store(render(
        StatusCode::OK,
        &ThreadTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            frame: Frame::new("thread", false, progress, &[]),
            current: case.as_ref().map(CaseView::of),
            anchor: case.as_ref().map_or(0, |c| c.summary.anchor_report),
            actions,
            conversation,
            author,
            quotes,
            empty,
        },
    )))
}

/// What a partial read: the posts in order, and where their text comes
/// from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Fetched {
    /// The posts.
    pub items: Vec<ThreadItem>,
    /// Their text is cairn's own copy ([`preview::compact`]), not the
    /// listing's: every kryphocron post, and a public one no appview answered
    /// for.
    pub stored: bool,
    /// A note above them, or empty.
    pub note: String,
    /// The next page's cursor.
    pub cursor: Option<String>,
}

/// Whether `uri` is a kryphocron post's URI.
fn kryphocron_uri(uri: &str) -> bool {
    Subject::record(uri).is_ok_and(|s| s.is_kryphocron_post())
}

/// The reported post alone, at depth 0.
fn anchor_item(anchor: &Subject) -> ThreadItem {
    ThreadItem {
        uri: anchor.to_param(),
        author: anchor.did().to_owned(),
        ..ThreadItem::default()
    }
}

/// The conversation around the post `anchor` (see the module docs): a
/// kryphocron post from what cairn holds and E5 only, a public one from the
/// appviews.
///
/// # Errors
///
/// `403 NotRevealable` for a kryphocron post with no basis of its own, or a
/// database error.
pub async fn read_conversation(
    svc: Option<&dyn UiService>,
    conn: &mut PgConnection,
    anchor: &Subject,
) -> Result<Fetched, Error> {
    let a = anchor.to_param();
    if anchor.is_kryphocron_post() {
        if own_basis(&mut *conn, anchor).await?.is_none() {
            return Err(not_revealable().into());
        }
        let mut items = Vec::new();
        let refs = anchor_refs(&mut *conn, &a).await?;
        let first = |rel: &str| refs.iter().find(|r| r.0 == rel).map(|r| r.1.clone());
        let (root, parent) = (first("root"), first("parent"));
        if let Some(r) = root.as_ref().filter(|r| parent.as_ref() != Some(*r)) {
            items.push(ThreadItem {
                uri: r.clone(),
                author: nav::account_of(r),
                depth: -2,
                ..ThreadItem::default()
            });
        }
        if let Some(p) = &parent {
            items.push(ThreadItem {
                uri: p.clone(),
                author: nav::account_of(p),
                depth: -1,
                ..ThreadItem::default()
            });
        }
        items.push(anchor_item(anchor));
        let mut note = String::new();
        match svc {
            Some(svc) => match svc.list_e5(ListBy::ReplyParent(a.clone()), None).await {
                ListAnswer::Page { posts, .. } => {
                    items.extend(
                        posts
                            .into_iter()
                            .filter(|p| kryphocron_uri(&p.uri) && p.uri != a)
                            .map(|p| ThreadItem {
                                author: nav::account_of(&p.uri),
                                created_at: p.created_at.to_rfc3339(),
                                parent: Some(a.clone()),
                                depth: 1,
                                uri: p.uri,
                                ..ThreadItem::default()
                            }),
                    );
                }
                ListAnswer::Failed(_) => {
                    "The replies could not be listed from prism.".clone_into(&mut note);
                }
            },
            None => "cairn cannot list the replies here.".clone_into(&mut note),
        }
        return Ok(Fetched {
            items,
            stored: true,
            note,
            cursor: None,
        });
    }
    let thread = match svc {
        Some(svc) => svc.appview_thread(&a).await,
        None => None,
    };
    Ok(match thread {
        Some(items) => Fetched {
            items,
            stored: false,
            note: String::new(),
            cursor: None,
        },
        None => Fetched {
            items: vec![anchor_item(anchor)],
            stored: true,
            note:
                "The appview did not answer, so only the reported post is shown, as cairn holds it."
                    .to_owned(),
            cursor: None,
        },
    })
}

/// One page of `did`'s other replies: public ones from the appviews, or with
/// `umbrae` the kryphocron ones from E5 under the account basis.
///
/// # Errors
///
/// `403 NoAccountBasis` for kryphocron replies of an account with no event in
/// cairn's log, or a database error.
pub async fn read_author(
    svc: Option<&dyn UiService>,
    conn: &mut PgConnection,
    did: &str,
    umbrae: bool,
    cursor: Option<String>,
) -> Result<Fetched, Error> {
    let Some(svc) = svc else {
        return Ok(Fetched {
            note: "cairn cannot list the author's replies here.".to_owned(),
            ..Fetched::default()
        });
    };
    if umbrae {
        if !account_basis(&mut *conn, did).await? {
            return Err(no_account_basis().into());
        }
        return Ok(
            match svc.list_e5(ListBy::Author(did.to_owned()), cursor).await {
                ListAnswer::Page { posts, cursor, .. } => Fetched {
                    items: posts
                        .into_iter()
                        .filter(|p| kryphocron_uri(&p.uri) && nav::account_of(&p.uri) == did)
                        .filter_map(|p| {
                            let parent = p
                                .value
                                .0
                                .pointer("/reply/parent/uri")
                                .and_then(serde_json::Value::as_str)?
                                .to_owned();
                            Some(ThreadItem {
                                author: did.to_owned(),
                                created_at: p.created_at.to_rfc3339(),
                                parent: Some(parent),
                                depth: 1,
                                uri: p.uri,
                                ..ThreadItem::default()
                            })
                        })
                        .collect(),
                    stored: true,
                    note: String::new(),
                    cursor,
                },
                ListAnswer::Failed(_) => Fetched {
                    note: "The author's kryphocron replies could not be listed from prism."
                        .to_owned(),
                    stored: true,
                    ..Fetched::default()
                },
            },
        );
    }
    Ok(match svc.appview_author_replies(did, cursor).await {
        Some(page) => Fetched {
            items: page.posts,
            stored: false,
            note: String::new(),
            cursor: page.cursor,
        },
        None => Fetched {
            note: "The appview did not answer for the author's replies.".to_owned(),
            ..Fetched::default()
        },
    })
}

/// The Umbrae an Umbrae record's URI is in: its owner, group type and group
/// key (`at:space/<owner>/<type>/<key>/…`, or the old
/// `at://<owner>/space/<type>/<key>/…`), or `None` for another shape.
fn umbrae_of(uri: &str) -> Option<[&str; 3]> {
    if let Some(rest) = uri.strip_prefix(crate::model::subject::umbrae_uri::PREFIX) {
        let segs: Vec<&str> = rest.split('/').collect();
        return match segs.as_slice() {
            [owner, kind, key, _, _, _] => Some([*owner, *kind, *key]),
            _ => None,
        };
    }
    let segs: Vec<&str> = uri.strip_prefix("at://")?.split('/').collect();
    match segs.as_slice() {
        [owner, "space", kind, key, _, _, _] => Some([*owner, *kind, *key]),
        _ => None,
    }
}

/// Whether two Umbrae records' Umbrae ([`umbrae_of`]) are one for a quote:
/// the same Umbrae, or two members' Umbrae of one community (the same type
/// and community key, each member writing in their own). Which community a
/// key is, prism checks before it serves either.
fn same_umbrae(a: Option<[&str; 3]>, b: Option<[&str; 3]>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => {
            a == b
                || (a[1] == b[1]
                    && a[2] == b[2]
                    && crate::model::subject::umbrae_uri::is_community_key(a[2]))
        }
        _ => false,
    }
}

/// One page of the posts quoting `anchor` (see the module docs): from E5
/// `quoteOf` only, never the public appview, for an Umbrae post or a
/// kryphocron post with a basis of its own. An Umbrae post's quotes are kept
/// only when they are Umbrae posts in its own Umbrae (or another member's
/// Umbrae of the same community); a kryphocron post's only
/// when they are kryphocron posts. A public post's are not listed, and nothing
/// is read for it.
///
/// # Errors
///
/// `403 NotRevealable` for a post with no basis of its own, or a database
/// error.
pub async fn read_quotes(
    svc: Option<&dyn UiService>,
    conn: &mut PgConnection,
    anchor: &Subject,
    cursor: Option<String>,
) -> Result<Fetched, Error> {
    if !has_quotes(anchor) {
        return Ok(Fetched {
            note: "Quotes are listed here for Umbrae and kryphocron posts only.".to_owned(),
            stored: true,
            ..Fetched::default()
        });
    }
    if own_basis(&mut *conn, anchor).await?.is_none() {
        return Err(not_revealable().into());
    }
    let Some(svc) = svc else {
        return Ok(Fetched {
            note: "cairn cannot list the posts quoting it here.".to_owned(),
            stored: true,
            ..Fetched::default()
        });
    };
    let a = anchor.to_param();
    let umbrae = anchor.umbrae_uri().is_some();
    let home = umbrae_of(&a);
    Ok(
        match svc.list_e5(ListBy::QuoteOf(a.clone()), cursor).await {
            ListAnswer::Page { posts, cursor, .. } => Fetched {
                items: posts
                    .into_iter()
                    .filter(|p| p.uri != a)
                    .filter(|p| {
                        if umbrae {
                            UmbraeUri::parse_post(&p.uri).is_some()
                                && same_umbrae(home, umbrae_of(&p.uri))
                        } else {
                            kryphocron_uri(&p.uri)
                        }
                    })
                    .map(|p| ThreadItem {
                        author: preview::author_of(&p.uri),
                        created_at: p.created_at.to_rfc3339(),
                        uri: p.uri,
                        ..ThreadItem::default()
                    })
                    .collect(),
                stored: true,
                note: String::new(),
                cursor,
            },
            ListAnswer::Failed(_) => Fetched {
                note: "The posts quoting it could not be listed from prism.".to_owned(),
                stored: true,
                ..Fetched::default()
            },
        },
    )
}

/// The actions a message row carries: of `offers` (the registry's on its
/// post), its label actions, Escalate and Open, in the registry's order.
#[must_use]
pub fn row_offers(offers: Vec<Offer>) -> Vec<Offer> {
    offers
        .into_iter()
        .filter(|o| {
            matches!(
                o.id,
                ActionId::Label(_) | ActionId::LabelPick | ActionId::Escalate | ActionId::Open
            )
        })
        .collect()
}

/// An open report on `subject` the member may see (not an appeal, not
/// muted, in no queue hidden from them): `(id, status, assignee)`, the
/// highest priority first.
async fn open_report(
    conn: &mut PgConnection,
    labeler_id: i64,
    hidden: &[i32],
    subject: &Subject,
) -> Result<Option<(i64, String, Option<String>)>, sqlx::Error> {
    let key = subject.report_key();
    let p = key.pred("");
    let sql = format!(
        "SELECT id, status, assigned_to, report_type FROM report
         WHERE {} AND {}
           AND status <> 'closed' AND NOT is_muted AND queue_id <> ALL(${})
         ORDER BY priority_score DESC NULLS LAST, created_at, id LIMIT 20",
        crate::ui::layer::own_rows_sql("labeler_id", "$1"),
        p.render(2),
        p.params() + 2
    );
    let rows: Vec<(i64, String, Option<String>, String)> = p
        .bind(sqlx::query_as(&sql).bind(labeler_id))
        .bind(hidden.to_vec())
        .fetch_all(conn)
        .await?;
    Ok(rows
        .into_iter()
        .find(|r| !is_appeal(&r.3))
        .map(|(id, status, by, _)| (id, status, by)))
}

/// What the rows of one partial read once: the member's hidden queues and
/// whether they see the selected labeler at all.
struct RowCtx<'a> {
    pool: &'a PgPool,
    s: &'a Session,
    hidden: Vec<i32>,
    sees: bool,
}

impl<'a> RowCtx<'a> {
    async fn new(pool: &'a PgPool, conn: &mut PgConnection, s: &'a Session) -> Result<Self, Error> {
        let access = QueueAccess::for_caller(pool, &s.did, s.role).await?;
        let sees = umbrae_gate::sees(&mut *conn, &s.did, s.labeler_id).await?;
        Ok(Self {
            pool,
            s,
            hidden: access.hidden().to_vec(),
            sees,
        })
    }

    /// The actions on the post `subject` ([`row_offers`]), going on to
    /// `back`.
    async fn actions(
        &self,
        conn: &mut PgConnection,
        subject: &Subject,
        back: &str,
    ) -> Result<Actions, Error> {
        let s = self.s;
        let panel = ActionPanel::offer(&mut *conn, s, subject).await?;
        let report = if self.sees {
            open_report(&mut *conn, s.labeler_id, &self.hidden, subject).await?
        } else {
            None
        };
        let suggested = match &report {
            Some((id, _, _)) => focus::suggested_labels(self.pool, s.labeler_id, *id).await?,
            None => Vec::new(),
        };
        let ctx = CaseCtx {
            subject,
            me: &s.did,
            csrf: &s.csrf,
            report: report.as_ref().map(|(id, status, by)| ReportCase {
                id: *id,
                offers: Offers::of_status(status),
                appeal: false,
                claimed_by: by.as_deref(),
            }),
            suggested: &suggested,
            reporter: None,
            return_to: Some(back),
        };
        let card = registry::resolve_card(&ctx, &panel, s.role);
        let offers = registry::offers(&ctx, &panel, s.role, card.as_ref());
        Ok(Actions::of(&row_offers(offers)))
    }
}

/// "2026-11-01 09:30 UTC" for an RFC 3339 time, else the time as given.
fn when(t: &str) -> String {
    DateTime::parse_from_rfc3339(t).map_or_else(
        |_| t.to_owned(),
        |d| {
            d.with_timezone(&Utc)
                .format("%Y-%m-%d %H:%M UTC")
                .to_string()
        },
    )
}

/// The text of the post `uri` as cairn holds it, or the note in its place.
async fn stored_text(
    conn: &mut PgConnection,
    uri: &str,
    viewing: Viewing,
) -> Result<(String, String, String), sqlx::Error> {
    let t = preview::compact(conn, uri, viewing).await?;
    Ok(match t.post {
        None if is_umbrae_uri(uri) => (String::new(), preview::NO_COPY.to_owned(), String::new()),
        None => (
            String::new(),
            "cairn holds no copy of this post. Open it to capture it.".to_owned(),
            String::new(),
        ),
        Some(c) if c.hidden => (String::new(), preview::NOT_SHOWN.to_owned(), c.created),
        Some(c) if c.refused => (String::new(), preview::REFUSED.to_owned(), c.created),
        Some(c) => {
            let text: String = c.text.iter().map(|x| x.text.as_str()).collect();
            let note = if text.trim().is_empty() {
                "No text.".to_owned()
            } else {
                String::new()
            };
            (text, note, c.created)
        }
    })
}

/// The subject a message row acts on: a post, or an Umbrae post this build
/// parsed (a closed one, or an Umbrae repost, gets no actions).
fn row_subject(uri: &str) -> Option<Subject> {
    if is_umbrae_uri(uri) {
        return Subject::umbrae_screen(uri)
            .filter(|s| s.umbrae_uri().is_some_and(open_umbrae_post));
    }
    Subject::record(uri).ok().filter(is_post)
}

/// The rows of `f` ([`Fetched`]), the post `reported` marked, their actions
/// going on to `back` (with `None`, each to its own post's case).
async fn rows_of(
    rc: &RowCtx<'_>,
    conn: &mut PgConnection,
    f: &Fetched,
    reported: Option<&str>,
    back: Option<&str>,
) -> Result<Vec<(Message, Actions)>, Error> {
    let viewing = Viewing::of(&mut *conn, &rc.s.did).await?;
    let mut out = Vec::with_capacity(f.items.len());
    for item in &f.items {
        let mut m = Message {
            uri: item.uri.clone(),
            did: if item.author.is_empty() {
                preview::author_of(&item.uri)
            } else {
                item.author.clone()
            },
            when: when(&item.created_at),
            level: item.depth.clamp(0, MAX_LEVEL),
            above: item.depth < 0,
            reported: reported == Some(item.uri.as_str()),
            ..Message::default()
        };
        let subject = row_subject(&item.uri);
        if !item.gone.is_empty() {
            m.note = format!("This post is {}.", item.gone);
        } else if f.stored
            || is_umbrae_uri(&item.uri)
            || subject.as_ref().is_some_and(Subject::is_kryphocron_post)
        {
            // A kryphocron or Umbrae post's text only ever comes from cairn's
            // own copy.
            let (text, note, created) = stored_text(&mut *conn, &item.uri, viewing).await?;
            m.text = text;
            m.note = note;
            if m.when.is_empty() {
                m.when = when(&created);
            }
        } else {
            m.text.clone_from(&item.text);
        }
        let actions = if let Some(subject) = subject.as_ref().filter(|_| item.gone.is_empty()) {
            let own = case_link(&format!("r:{}", subject.to_param()));
            rc.actions(&mut *conn, subject, back.unwrap_or(&own))
                .await?
        } else {
            Actions::default()
        };
        out.push((m, actions));
    }
    Ok(out)
}

/// A partial's answer: its sections, or a note alone for a refusal.
fn partial(sections: Vec<Section>, next: String, more: &'static str) -> Response {
    no_store(render(
        StatusCode::OK,
        &MessagesTemplate {
            sections,
            next,
            more,
        },
    ))
}

/// A partial holding one note.
fn note_only(kind: &'static str, note: &str) -> Response {
    partial(
        vec![Section {
            kind,
            note: note.to_owned(),
            ..Section::default()
        }],
        String::new(),
        "",
    )
}

/// The words of a partial's refusal `e` (the partial of kind `kind`), or
/// `None` for another error.
fn refusal(kind: &str, e: &Error) -> Option<String> {
    let Error::Xrpc(x) = e else {
        return None;
    };
    if x.status() != StatusCode::FORBIDDEN {
        return None;
    }
    let words = match x.body().error.as_ref() {
        "NotRevealable" if kind == "quotes" => {
            "This post has no basis of its own in cairn's log, so the posts quoting it are not listed."
        }
        "NotRevealable" => {
            "This kryphocron post has no basis of its own in cairn's log, so its conversation is not listed."
        }
        "NoAccountBasis" => {
            "This account has no event in cairn's log, so its kryphocron replies are not listed."
        }
        _ => "Not listed for you.",
    };
    Some(words.to_owned())
}

/// `GET /ui/work/thread/conversation?uri=`: the conversation partial (see
/// the module docs).
pub async fn conversation(
    State(st): State<UiState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let uri = url::form_urlencoded::parse(raw.unwrap_or_default().as_bytes())
        .find(|(k, _)| k == "uri")
        .map(|(_, v)| v.trim().to_owned())
        .unwrap_or_default();
    let Some(anchor) = Subject::record(&uri).ok().filter(is_post) else {
        return note_only("conversation", "Not a post, so there is no conversation.");
    };
    let r = async {
        let mut conn = st.pool.acquire().await?;
        let fetched = read_conversation(st.service.as_deref(), &mut conn, &anchor).await?;
        let a = anchor.to_param();
        let back = case_link(&format!("r:{a}"));
        let rc = RowCtx::new(&st.pool, &mut conn, &s).await?;
        let rows = rows_of(&rc, &mut conn, &fetched, Some(&a), Some(&back)).await?;
        Ok::<_, Error>(Section {
            kind: "conversation",
            title: "",
            note: fetched.note,
            rows,
        })
    };
    match r.await {
        Ok(section) => partial(vec![section], String::new(), ""),
        Err(e) => match refusal("conversation", &e) {
            Some(words) => note_only("conversation", &words),
            None => failed(e),
        },
    }
}

/// `GET /ui/work/thread/author?did=&source=&cursor=`: one page of the
/// author's other replies (see the module docs).
pub async fn author(
    State(st): State<UiState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let (mut did, mut source, mut cursor) = (String::new(), String::new(), String::new());
    for (k, v) in url::form_urlencoded::parse(raw.unwrap_or_default().as_bytes()) {
        let v = v.trim().to_owned();
        match k.as_ref() {
            "did" => did = v,
            "source" => source = v,
            "cursor" => cursor = v,
            _ => {}
        }
    }
    let Ok(account) = Subject::account(&did) else {
        return note_only("author", "Not an account.");
    };
    let did = account.did().to_owned();
    let umbrae = source == "umbrae";
    let r = async {
        let mut conn = st.pool.acquire().await?;
        let cursor = Some(cursor).filter(|c| !c.is_empty());
        let fetched = read_author(st.service.as_deref(), &mut conn, &did, umbrae, cursor).await?;
        // Each reply's actions go back to its own case.
        let rc = RowCtx::new(&st.pool, &mut conn, &s).await?;
        let rows = rows_of(&rc, &mut conn, &fetched, None, None).await?;
        let next = fetched.cursor.as_deref().map_or_else(String::new, |c| {
            let mut pairs = vec![("did", did.as_str())];
            if umbrae {
                pairs.push(("source", "umbrae"));
            }
            pairs.push(("cursor", c));
            link(AUTHOR_PATH, &pairs)
        });
        Ok::<_, Error>((
            Section {
                kind: "author",
                title: "",
                note: if fetched.note.is_empty() && rows.is_empty() {
                    "No other replies listed.".to_owned()
                } else {
                    fetched.note
                },
                rows,
            },
            next,
        ))
    };
    match r.await {
        Ok((section, next)) => partial(vec![section], next, "More replies"),
        Err(e) => match refusal("author", &e) {
            Some(words) => note_only("author", &words),
            None => failed(e),
        },
    }
}

/// `GET /ui/work/thread/quotes?uri=&cursor=`: one page of the posts quoting
/// an Umbrae or kryphocron post (see the module docs).
pub async fn quotes(
    State(st): State<UiState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let (mut uri, mut cursor) = (String::new(), String::new());
    for (k, v) in url::form_urlencoded::parse(raw.unwrap_or_default().as_bytes()) {
        let v = v.trim().to_owned();
        match k.as_ref() {
            "uri" => uri = v,
            "cursor" => cursor = v,
            _ => {}
        }
    }
    let anchor = if is_umbrae_uri(&uri) {
        Subject::umbrae_screen(&uri)
    } else {
        Subject::record(&uri).ok().filter(is_post)
    };
    let Some(anchor) = anchor else {
        return note_only("quotes", "Not a post, so there are no quotes.");
    };
    let r = async {
        let mut conn = st.pool.acquire().await?;
        let cursor = Some(cursor).filter(|c| !c.is_empty());
        let fetched = read_quotes(st.service.as_deref(), &mut conn, &anchor, cursor).await?;
        let a = anchor.to_param();
        let back = case_link(&format!("r:{a}"));
        let rc = RowCtx::new(&st.pool, &mut conn, &s).await?;
        let rows = rows_of(&rc, &mut conn, &fetched, None, Some(&back)).await?;
        let next = fetched.cursor.as_deref().map_or_else(String::new, |c| {
            link(QUOTES_PATH, &[("uri", a.as_str()), ("cursor", c)])
        });
        Ok::<_, Error>((
            Section {
                kind: "quotes",
                title: "",
                note: if fetched.note.is_empty() && rows.is_empty() {
                    "No posts quoting it are listed.".to_owned()
                } else {
                    fetched.note
                },
                rows,
            },
            next,
        ))
    };
    match r.await {
        Ok((section, next)) => partial(vec![section], next, "More quotes"),
        Err(e) => match refusal("quotes", &e) {
            Some(words) => note_only("quotes", &words),
            None => failed(e),
        },
    }
}
