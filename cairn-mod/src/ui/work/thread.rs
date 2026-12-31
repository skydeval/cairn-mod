//! The Thread lens layout: the reported post inside its conversation.
//!
//! - **`GET /ui/work/thread?case=`** ([`PATH`], [`thread`]): the case
//!   `case` names ([`CaseKey::to_param`]), or, with no `case`, the first
//!   case of the list (`queue=`, `tab=`, `after=`, as Focus picks it). The
//!   case's head and actions as on Focus, then the post as cairn holds it in
//!   the place the conversation loads into, then "Review the author's other
//!   replies" (not for a kryphocron post). The first paint reads nothing over
//!   the network: the page carries only the partials' `hx-get` triggers.
//! - **`GET /ui/work/thread/conversation?uri=&event=&page=`**
//!   ([`CONVERSATION_PATH`], [`conversation`]): loaded once the page is shown.
//!   The posts above the reported one, the reported one marked, then a public
//!   post's replies, each as text with its author (shown by handle) and its
//!   own actions.
//!   - A public post: a live `app.bsky.feed.getPostThread` through the
//!     hydration appviews ([`UiService::appview_thread`]).
//!   - A kryphocron or Umbrae post: from what cairn holds, never the public
//!     appview or prism, and only while the post is open
//!     ([`crate::model::opened`]). The posts above it that the report `event`
//!     opened, ten at a time with "Show earlier posts", then the public posts
//!     where they end. Its thread's root shows only as one of those, and the
//!     replies below it and the posts quoting it are not listed.
//! - **`GET /ui/work/thread/author?did=&cursor=`** ([`AUTHOR_PATH`],
//!   [`author`]): loaded on request, one page at a time. The account's public
//!   replies (`getAuthorFeed`, [`UiService::appview_author_replies`]).
//! - **Each message's actions** are the registry's own offers on that post
//!   ([`registry::offers`] from [`ActionPanel::offer`]): its label actions,
//!   Escalate when an open report on it is visible to the member, and Open
//!   ([`row_offers`]). They go back to this case.
//!
//! The partials list their messages in sections ([`Section`]), one per kind
//! of related post: the conversation, the author's replies.
//! Nothing here logs a post's content. Drawing the content of a kryphocron or
//! Umbrae post, on the page or in a partial, adds an entry to the openings log
//! ([`crate::model::openings`]).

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
use crate::error::Error;
use crate::model::labeler::umbrae_gate;
use crate::model::opened;
use crate::model::openings::{self, How};
use crate::model::queues::QueueAccess;
use crate::model::reports::is_appeal;
use crate::model::subject::{Subject, SubjectKind, UmbraeUri, is_umbrae_uri};
use crate::ui::actions::ActionPanel;
use crate::ui::capture::not_revealable;
use crate::ui::case::{Case, CaseFilter, CaseKey, CaseTab, Viewer};
use crate::ui::layer::signed_in;
use crate::ui::preview::{self, Viewing};
use crate::ui::registry::{self, ActionId, CaseCtx, Offer, ReportCase};
use crate::ui::report::Offers;
use crate::ui::screens::failed;
use crate::ui::service::UiService;
use crate::ui::session::Session;
use crate::ui::status::StatusView;
use crate::ui::subject::parse_shown;
use crate::ui::{UiState, no_store, render};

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

/// The public post collection.
const FEED_POST: &str = "app.bsky.feed.post";
/// The deepest reply level drawn indented.
pub const MAX_LEVEL: i32 = 3;

/// Its routes, chained onto `r`.
pub fn routes(r: Router<UiState>) -> Router<UiState> {
    r.route(PATH, get(thread))
        .route(CONVERSATION_PATH, get(conversation))
        .route(AUTHOR_PATH, get(author))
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
/// `app.bsky.feed.post`, a kryphocron post or an Umbrae post (not a repost).
#[must_use]
pub fn is_post(subject: &Subject) -> bool {
    match subject.kind() {
        SubjectKind::Record(r) => r.collection() == FEED_POST || subject.is_kryphocron_post(),
        SubjectKind::Umbrae(h) => open_umbrae_post(h),
        SubjectKind::Account | SubjectKind::Message { .. } | SubjectKind::Convo { .. } => false,
    }
}

/// The post `uri` names, when it has a conversation ([`is_post`]).
fn post_of(uri: &str) -> Option<Subject> {
    if is_umbrae_uri(uri) {
        Subject::umbrae_screen(uri)
    } else {
        Subject::record(uri).ok()
    }
    .filter(is_post)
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
    /// The author's replies partial's link, or empty (a kryphocron post).
    pub author: String,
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

/// The conversation and author partials.
#[derive(Template)]
#[template(path = "work/thread_messages.html")]
pub struct MessagesTemplate {
    /// The sections.
    pub sections: Vec<Section>,
    /// The next page's link, or empty.
    pub next: String,
    /// The next page's button words.
    pub more: &'static str,
    /// The link of the posts above these, or empty.
    pub earlier_link: String,
    /// What a page of earlier posts says where they end, or empty.
    pub end: &'static str,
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
    let (actions, conversation, author) = match &case {
        Some(c) => {
            let here = c.summary.key.to_param();
            let return_to = if q.case.is_empty() {
                q.list_link(Some(&here))
            } else {
                case_link(&here)
            };
            let actions = focus::actions_of(pool, s, c, &return_to, None).await?;
            let subject = parse_shown(&c.summary.key.subject, c.summary.key.convo.as_deref());
            let event = c.anchor_event.to_string();
            let conversation = subject
                .as_ref()
                .filter(|x| is_post(x))
                .map(|x| {
                    let uri = x.to_param();
                    if opened::is_guarded(&uri) {
                        link(CONVERSATION_PATH, &[("uri", &uri), ("event", &event)])
                    } else {
                        link(CONVERSATION_PATH, &[("uri", &uri)])
                    }
                })
                .unwrap_or_default();
            let author = if subject.as_ref().is_some_and(Subject::is_kryphocron_post) {
                String::new()
            } else {
                link(AUTHOR_PATH, &[("did", &c.summary.account_did)])
            };
            (actions, conversation, author)
        }
        None => (Actions::default(), String::new(), String::new()),
    };
    if let Some(c) = &case {
        c.log(pool, s, false).await?;
    }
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
    /// listing's: every post of a kryphocron or Umbrae post's thread, and a
    /// public one no appview answered for.
    pub stored: bool,
    /// A note above them, or empty.
    pub note: String,
    /// The next page's cursor.
    pub cursor: Option<String>,
    /// More posts are open above these: the report event that opened them and
    /// the next page.
    pub earlier: Option<(i64, usize)>,
}

/// The reported post alone, at depth 0.
fn anchor_item(anchor: &Subject) -> ThreadItem {
    ThreadItem {
        uri: anchor.to_param(),
        author: anchor.did().to_owned(),
        ..ThreadItem::default()
    }
}

/// Page `page` of the conversation of the open kryphocron or Umbrae post
/// `anchor`: the posts above it that the report event `viewed` opened, else
/// the latest report that opened any ([`opened::event_for`]); the first page
/// ends with the post itself.
///
/// # Errors
///
/// `403 NotRevealable` for a closed post, or a database error.
pub async fn read_opened(
    conn: &mut PgConnection,
    anchor: &Subject,
    viewed: Option<i64>,
    page: usize,
    viewing: Viewing<'_>,
) -> Result<Fetched, Error> {
    let a = anchor.to_param();
    if !viewing.closed(&mut *conn, &a).await?.is_empty() {
        return Err(not_revealable().into());
    }
    let mut out = Fetched {
        stored: true,
        ..Fetched::default()
    };
    if let Some((event, hops)) = opened::event_for(&mut *conn, &a, viewed).await? {
        let chain = opened::chain(&mut *conn, event, hops, page).await?;
        let mut uris = chain.uris;
        if chain.more {
            out.earlier = Some((event, page.saturating_add(1)));
        } else {
            uris.extend(opened::public_above(&mut *conn, event).await?);
            if chain.at_limit {
                preview::AT_LIMIT.clone_into(&mut out.note);
            } else if chain.waiting {
                preview::STILL_LOOKING.clone_into(&mut out.note);
            }
        }
        out.items = uris
            .into_iter()
            .rev()
            .map(|uri| ThreadItem {
                author: preview::author_of(&uri),
                depth: -1,
                uri,
                ..ThreadItem::default()
            })
            .collect();
    }
    if page == 0 {
        out.items.push(anchor_item(anchor));
    }
    Ok(out)
}

/// The conversation around the public post `anchor`, from the appviews (see
/// the module docs).
pub async fn read_conversation(svc: Option<&dyn UiService>, anchor: &Subject) -> Fetched {
    let a = anchor.to_param();
    let thread = match svc {
        Some(svc) => svc.appview_thread(&a).await,
        None => None,
    };
    match thread {
        Some(items) => Fetched {
            items,
            ..Fetched::default()
        },
        None => Fetched {
            items: vec![anchor_item(anchor)],
            stored: true,
            note:
                "The appview did not answer, so only the reported post is shown, as cairn holds it."
                    .to_owned(),
            ..Fetched::default()
        },
    }
}

/// One page of `did`'s other public replies, from the appviews.
pub async fn read_author(
    svc: Option<&dyn UiService>,
    did: &str,
    cursor: Option<String>,
) -> Fetched {
    let Some(svc) = svc else {
        return Fetched {
            note: "cairn cannot list the author's replies here.".to_owned(),
            ..Fetched::default()
        };
    };
    match svc.appview_author_replies(did, cursor).await {
        Some(page) => Fetched {
            items: page.posts,
            cursor: page.cursor,
            ..Fetched::default()
        },
        None => Fetched {
            note: "The appview did not answer for the author's replies.".to_owned(),
            ..Fetched::default()
        },
    }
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
    viewing: Viewing<'_>,
) -> Result<(String, String, String), sqlx::Error> {
    let t = preview::compact(conn, uri, viewing).await?;
    if !t.closed.is_empty() {
        return Ok((String::new(), t.closed.to_owned(), String::new()));
    }
    Ok(match t.post {
        None if is_umbrae_uri(uri) => (String::new(), preview::NO_COPY.to_owned(), String::new()),
        None => (
            String::new(),
            "cairn holds no copy of this post. Open it to capture it.".to_owned(),
            String::new(),
        ),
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

/// The rows of `f` ([`Fetched`]), the post `reported` marked, their actions
/// going on to `back` (with `None`, each to its own post's case). Those whose
/// text is cairn's own copy are logged ([`openings`]), as opened by the report
/// event `viewed`.
async fn rows_of(
    rc: &RowCtx<'_>,
    conn: &mut PgConnection,
    f: &Fetched,
    viewed: Option<i64>,
    reported: Option<&str>,
    back: Option<&str>,
) -> Result<Vec<(Message, Actions)>, Error> {
    let viewing = Viewing::of(&mut *conn, &rc.s.did).await?;
    let mut out = Vec::with_capacity(f.items.len());
    let mut posts = Vec::new();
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
        // No actions on an Umbrae post this build cannot parse.
        let subject = post_of(&item.uri);
        if !item.gone.is_empty() {
            m.note = format!("This post is {}.", item.gone);
        } else if f.stored
            || is_umbrae_uri(&item.uri)
            || subject.as_ref().is_some_and(Subject::is_kryphocron_post)
        {
            // A kryphocron or Umbrae post's text only ever comes from cairn's
            // own copy.
            let (text, note, created) = stored_text(&mut *conn, &item.uri, viewing).await?;
            if !text.trim().is_empty() {
                posts.push(item.uri.clone());
            }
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
    openings::show(&mut *conn, &rc.s.did, How::Case, viewed, posts).await?;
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
            earlier_link: String::new(),
            end: "",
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

/// `GET /ui/work/thread/conversation?uri=&event=&page=`: the conversation
/// partial (see the module docs).
pub async fn conversation(
    State(st): State<UiState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let (mut uri, mut event, mut page) = (String::new(), None, 0_usize);
    for (k, v) in url::form_urlencoded::parse(raw.unwrap_or_default().as_bytes()) {
        match k.as_ref() {
            "uri" => v.trim().clone_into(&mut uri),
            "event" => event = v.trim().parse::<i64>().ok(),
            "page" => page = v.trim().parse().unwrap_or(0),
            _ => {}
        }
    }
    let Some(anchor) = post_of(&uri) else {
        return note_only("conversation", "Not a post, so there is no conversation.");
    };
    let r = async {
        let mut conn = st.pool.acquire().await?;
        let a = anchor.to_param();
        let fetched = if opened::is_guarded(&a) {
            let viewing = Viewing::of(&mut conn, &s.did).await?;
            read_opened(&mut conn, &anchor, event, page, viewing).await?
        } else {
            read_conversation(st.service.as_deref(), &anchor).await
        };
        let back = case_link(&format!("r:{a}"));
        let rc = RowCtx::new(&st.pool, &mut conn, &s).await?;
        let rows = rows_of(&rc, &mut conn, &fetched, event, Some(&a), Some(&back)).await?;
        let earlier_link = fetched.earlier.map_or_else(String::new, |(event, page)| {
            link(
                CONVERSATION_PATH,
                &[
                    ("uri", &a),
                    ("event", &event.to_string()),
                    ("page", &page.to_string()),
                ],
            )
        });
        Ok::<_, Error>(MessagesTemplate {
            end: if page > 0 && earlier_link.is_empty() {
                preview::NO_MORE
            } else {
                ""
            },
            earlier_link,
            sections: vec![Section {
                kind: "conversation",
                title: "",
                note: fetched.note,
                rows,
            }],
            next: String::new(),
            more: "",
        })
    };
    match r.await {
        Ok(t) => no_store(render(StatusCode::OK, &t)),
        Err(Error::Xrpc(e)) if e.status() == StatusCode::FORBIDDEN => {
            note_only("conversation", opened::CLOSED_WORDS)
        }
        Err(e) => failed(e),
    }
}

/// `GET /ui/work/thread/author?did=&cursor=`: one page of the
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
    let (mut did, mut cursor) = (String::new(), String::new());
    for (k, v) in url::form_urlencoded::parse(raw.unwrap_or_default().as_bytes()) {
        let v = v.trim().to_owned();
        match k.as_ref() {
            "did" => did = v,
            "cursor" => cursor = v,
            _ => {}
        }
    }
    let Ok(account) = Subject::account(&did) else {
        return note_only("author", "Not an account.");
    };
    let did = account.did().to_owned();
    let r = async {
        let mut conn = st.pool.acquire().await?;
        let cursor = Some(cursor).filter(|c| !c.is_empty());
        let fetched = read_author(st.service.as_deref(), &did, cursor).await;
        // Each reply's actions go back to its own case.
        let rc = RowCtx::new(&st.pool, &mut conn, &s).await?;
        let rows = rows_of(&rc, &mut conn, &fetched, None, None, None).await?;
        let next = fetched.cursor.as_deref().map_or_else(String::new, |c| {
            link(AUTHOR_PATH, &[("did", did.as_str()), ("cursor", c)])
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
        Err(e) => failed(e),
    }
}
