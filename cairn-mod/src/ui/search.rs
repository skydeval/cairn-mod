//! Post search: public posts by their words, through the AppView named by
//! `[hydration] search_appview_url`.
//!
//! `GET /ui/search?q=<words>&sort=<top|latest>`, every role with
//! `cases.view`. Most AppViews refuse a search from someone they don't
//! know, so it has a source of its own; without one there is no screen and
//! no menu entry ([`offered`]). The words go to that AppView and nowhere
//! else, and neither they nor the results are stored or logged.
//!
//! **Public posts only.** An answer's kryphocron, Umbrae and unknown
//! addresses are left out ([`crate::xrpc::appview_reads::search_posts`]), and
//! a search that names such a post, however it is spelled, is refused before
//! anyone is asked. The results are drawn as text, with their media named and not shown: a post's
//! own screen shows it.
//!
//! **Into the workspace.** `POST /ui/search/add` (CSRF) adds the ticked posts,
//! or their authors.

#![deny(clippy::wildcard_enum_match_arm)]

use askama::Template;
use axum::body::Bytes;
use axum::extract::{Query, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use super::actions::Fields;
use super::status::StatusView;
use super::{UiState, csrf_field, csrf_refusal, no_store, page, render, see_other, signed_in};
use crate::auth::roles::Permission;
use crate::error::Error;
use crate::xrpc::appview_reads::{
    FoundPost, Order, SEARCH_NOT_ALLOWED, SEARCH_PAGE, is_public_post,
};

/// The screen.
pub const SEARCH_PATH: &str = "/ui/search";
/// Adds the ticked posts, or their authors, to the workspace.
pub const ADD_PATH: &str = "/ui/search/add";
/// The line when the AppView can't be read.
pub const UNREAD: &str = "The search could not be read just now. Try again in a moment.";
/// The line when the AppView takes no search from this cairn.
pub const NOT_ALLOWED: &str = "The AppView named for the search does not let this cairn search. \
     Trying again won't help: ask your operator to name another one (search_appview_url).";

tokio::task_local! {
    static OFFERED: bool;
}

/// The middleware that lets the menu know whether there is a search.
pub async fn scope(offered: bool, req: Request, next: Next) -> Response {
    OFFERED.scope(offered, next.run(req)).await
}

/// Whether this cairn has a post search, for the menu.
#[must_use]
pub fn offered() -> bool {
    OFFERED.try_with(|o| *o).unwrap_or_default()
}

/// The screen's query.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct SearchQuery {
    /// The words.
    pub q: String,
    /// `latest`, else `top`.
    pub sort: String,
    /// A page's cursor.
    pub cursor: String,
}

#[derive(Template)]
#[template(path = "search.html")]
struct SearchTemplate<'a> {
    status: &'a StatusView,
    did: &'a str,
    role: &'a str,
    csrf: &'a str,
    q: &'a str,
    latest: bool,
    /// The two orders' links: address, name, whether it is this one.
    tabs: Vec<(String, &'static str, bool)>,
    /// The AppView answered this search.
    read: bool,
    /// A line in place of the results, or empty.
    note: String,
    posts: Vec<FoundPost>,
    /// The next page's link, or empty.
    next: String,
    /// This page, for the way back after adding.
    here: String,
}

fn link(q: &str, order: Order, cursor: &str) -> String {
    let mut s = url::form_urlencoded::Serializer::new(String::new());
    s.append_pair("q", q);
    s.append_pair("sort", order.as_str());
    if !cursor.is_empty() {
        s.append_pair("cursor", cursor);
    }
    format!("{SEARCH_PATH}?{}", s.finish())
}

fn refused(status: StatusCode, msg: &str) -> Response {
    no_store(page(status, "refused", msg))
}

/// `GET /ui/search` (see the module docs).
pub async fn screen(
    State(st): State<UiState>,
    headers: HeaderMap,
    Query(query): Query<SearchQuery>,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Some(svc) = st.service.as_ref().filter(|x| x.search_offered()) else {
        return refused(
            StatusCode::NOT_FOUND,
            "This cairn has no post search: its operator can name an AppView for it.",
        );
    };
    if !s.role.has(Permission::CasesView) {
        return refused(
            StatusCode::FORBIDDEN,
            "This page needs the cases.view permission on this labeler.",
        );
    }
    let q = query.q.trim();
    let order = if query.sort == "latest" {
        Order::Latest
    } else {
        Order::Top
    };
    let cursor = Some(query.cursor.as_str()).filter(|c| !c.is_empty());
    let r = async {
        let status = StatusView::gather(&st.pool, &st.status).await?;
        let mut read = false;
        let (posts, next, note) = if q.is_empty() {
            (Vec::new(), String::new(), String::new())
        } else {
            match svc.search_posts(q, order, cursor).await {
                Ok(f) => {
                    read = true;
                    let note = if f.posts.is_empty() {
                        "No public posts on this page.".to_owned()
                    } else {
                        String::new()
                    };
                    let next = f.cursor.map(|c| link(q, order, &c)).unwrap_or_default();
                    (f.posts, next, note)
                }
                Err(e) if e.status().is_client_error() => {
                    let b = e.body();
                    let why = b.message.as_deref().unwrap_or(b.error.as_ref());
                    (
                        Vec::new(),
                        String::new(),
                        format!("The search was refused: {why}"),
                    )
                }
                Err(e) if e.body().error == SEARCH_NOT_ALLOWED => {
                    (Vec::new(), String::new(), NOT_ALLOWED.to_owned())
                }
                Err(_) => (Vec::new(), String::new(), UNREAD.to_owned()),
            }
        };
        Ok::<_, Error>(no_store(render(
            StatusCode::OK,
            &SearchTemplate {
                status: &status,
                did: &s.did,
                role: s.role.as_str(),
                csrf: &s.csrf,
                q,
                latest: order == Order::Latest,
                tabs: [(Order::Top, "Top"), (Order::Latest, "Latest")]
                    .into_iter()
                    .map(|(o, name)| (link(q, o, ""), name, o == order))
                    .collect(),
                read,
                note,
                posts,
                next,
                here: link(q, order, &query.cursor),
            },
        )))
    }
    .await;
    r.unwrap_or_else(IntoResponse::into_response)
}

/// `POST /ui/search/add` (CSRF): `subject` once a post, at most one page of
/// them, and `what`: `posts` or `authors`; then back to the page.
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
        return refused(StatusCode::BAD_REQUEST, "Tick at least one post.");
    }
    if picked.len() > SEARCH_PAGE || !picked.iter().all(|p| is_public_post(p)) {
        return refused(StatusCode::BAD_REQUEST, "Not a page of public posts.");
    }
    let mut items: Vec<String> = Vec::new();
    for p in &picked {
        let item = match f.get("what") {
            "posts" => p.clone(),
            "authors" => super::nav::account_of(p),
            _ => return refused(StatusCode::BAD_REQUEST, "Pick what to add."),
        };
        if item.len() <= super::workspace::MAX_ITEM_BYTES && !items.contains(&item) {
            items.push(item);
        }
    }
    for i in &items {
        if let Err(e) = super::workspace::add(&st.pool, &s.did, i).await {
            return Error::from(e).into_response();
        }
    }
    let back = super::nav::return_to_or(f.get("back"), super::workspace::WORKSPACE_PATH);
    no_store(see_other(&super::nav::with_outcome(back, "in-workspace")))
}

#[cfg(test)]
mod tests;
