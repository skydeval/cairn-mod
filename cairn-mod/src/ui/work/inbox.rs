//! The Inbox layout: mail-like rows of cases beside the open one.
//!
//! - **`GET /ui/work/inbox?tab=&queue=`** ([`PATH`]) goes on to the pane
//!   route with the same list, so the address bar always holds the path the
//!   pane's forms come back to.
//! - **`GET /ui/work/inbox/pane?tab=&queue=&case=`** ([`PANE_PATH`]): the
//!   page with case `case` open, or the first row's without one. The rows
//!   are a page of [`CaseQueue`] for the tab (All, Mine, Escalated,
//!   Appeals) and the queue; each row shows the account, the post's text,
//!   its main reason and its age.
//! - **Picking a row** (a click, or `j` and `k`) asks the pane route with
//!   htmx for `#pane` ([`PANE_ID`]): the answer is the pane alone, with the
//!   rows out of band to mark the open one, and the address is pushed. No
//!   page loads between cases.
//! - **After an action** the handler goes on to the pane route for the next
//!   row (the form's `return_to`, [`registry::advance`]). That is the path
//!   the page is on, so the live layer ([`crate::ui::live`]) follows it,
//!   swaps the pane and brings the rows and the progress bar along out of
//!   band (`data-oob`).
//!
//! What a member may do on the open case is the registry's
//! ([`registry::offers`]), rendered by `actions.html`; nothing here decides
//! a permission.

use askama::Template;
use axum::Router;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::get;
use serde::Deserialize;

use super::{Actions, CaseView, Frame, Progress, chips};
use crate::error::Error;
use crate::model::subject::Subject;
use crate::ui::actions::ActionPanel;
use crate::ui::case::{
    Case, CaseFilter, CaseKey, CaseKind, CaseQueue, CaseSummary, CaseTab, Viewer, log_rows,
};
use crate::ui::layer::signed_in;
use crate::ui::registry::{self, CaseCtx, Offer, ReportCase};
use crate::ui::reports::{queue_label, queue_names};
use crate::ui::screens::failed;
use crate::ui::session::Session;
use crate::ui::status::StatusView;
use crate::ui::{UiState, no_store, render, see_other};

#[cfg(test)]
mod tests;

/// Whether its screens exist. Only a built layout is offered; a member's
/// choice of one that is not built opens Classic.
pub const BUILT: bool = true;

/// Where the Inbox opens.
pub const PATH: &str = "/ui/work/inbox";

/// The Inbox with one case open; the pane's own route.
pub const PANE_PATH: &str = "/ui/work/inbox/pane";

/// The open case's element id: what a row's swap updates.
pub const PANE_ID: &str = "pane";

/// The rows the list shows at most.
pub const ROWS: usize = 50;

/// Shown when the case asked for is no longer one the member's list holds.
pub const GONE: &str = "That case is no longer waiting.";

/// Its routes, chained onto `r`.
pub fn routes(r: Router<UiState>) -> Router<UiState> {
    r.route(PATH, get(inbox)).route(PANE_PATH, get(pane))
}

/// The Inbox's query.
#[derive(Debug, Default, Deserialize)]
pub struct InboxQuery {
    /// `mine`, `escalated`, `appeals`, or anything else for every case.
    #[serde(default)]
    pub tab: String,
    /// One queue's id, or empty for every queue the member sees.
    #[serde(default)]
    pub queue: String,
    /// The open case ([`CaseKey::to_param`]), or empty for the first row.
    #[serde(default)]
    pub case: String,
    /// What an action just did (set by the handler that goes on here).
    #[serde(default)]
    pub outcome: String,
}

/// The queue a link names: a number, else every queue.
fn queue_of(s: &str) -> Option<i32> {
    s.trim().parse().ok()
}

/// The pane route for the list of `tab` and `queue`, with case `case` open.
#[must_use]
pub fn pane_link(tab: CaseTab, queue: Option<i32>, case: Option<&str>) -> String {
    let mut q = url::form_urlencoded::Serializer::new(String::new());
    if tab != CaseTab::All {
        q.append_pair("tab", tab.as_str());
    }
    if let Some(n) = queue {
        q.append_pair("queue", &n.to_string());
    }
    if let Some(c) = case {
        q.append_pair("case", c);
    }
    let q = q.finish();
    if q.is_empty() {
        PANE_PATH.to_owned()
    } else {
        format!("{PANE_PATH}?{q}")
    }
}

/// `GET /ui/work/inbox`: a `303` to the pane route for the same list.
pub async fn inbox(
    State(st): State<UiState>,
    headers: HeaderMap,
    Query(q): Query<InboxQuery>,
) -> Response {
    if let Err(r) = signed_in(&st.pool, &headers).await {
        return r;
    }
    let case = Some(q.case.as_str()).filter(|c| !c.is_empty());
    no_store(see_other(&pane_link(
        CaseTab::parse(&q.tab),
        queue_of(&q.queue),
        case,
    )))
}

/// One tab of the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TabLink {
    /// Its words.
    pub name: &'static str,
    /// Its link.
    pub href: String,
    /// The tab shown.
    pub current: bool,
}

/// One row of the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// The case's key.
    pub key: String,
    /// Its pane link.
    pub href: String,
    /// The account's DID (shown as its handle).
    pub did: String,
    /// The account's avatar, or empty.
    pub avatar: String,
    /// The post's text, or what the case is.
    pub text: String,
    /// The main reason, short.
    pub reason: String,
    /// How long it has waited.
    pub age: String,
    /// A report is past its priority target.
    pub overdue: bool,
    /// The open case.
    pub open: bool,
}

/// One reporter's comment on the open case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Comment {
    /// The reporter's DID (shown as its handle).
    pub reporter: String,
    /// What they wrote.
    pub text: String,
}

/// What a row says when the post has no text to show.
fn row_text(s: &crate::ui::case::CaseSummary) -> String {
    if !s.excerpt.is_empty() {
        return s.excerpt.clone();
    }
    if s.key.kind == CaseKind::Appeal {
        return "An appeal of a decision".to_owned();
    }
    if s.key.subject.starts_with("did:") {
        return "The account".to_owned();
    }
    "No text".to_owned()
}

/// The rows of `list`, the case `open` marked.
fn rows(list: &CaseQueue, open: Option<&CaseKey>) -> Vec<Row> {
    let (tab, queue) = (list.filter.tab, list.filter.queue);
    list.cases
        .iter()
        .map(|s| {
            let key = s.key.to_param();
            Row {
                href: pane_link(tab, queue, Some(&key)),
                key,
                did: s.account_did.clone(),
                avatar: s.author.avatar.clone(),
                text: row_text(s),
                reason: s.top_reason.clone(),
                age: chips(s, &[])
                    .into_iter()
                    .find(|c| c.class == "age")
                    .map(|c| c.text)
                    .unwrap_or_default(),
                overdue: s.overdue,
                open: open.is_some_and(|k| *k == s.key),
            }
        })
        .collect()
}

/// The tabs, `tab` current.
fn tabs(tab: CaseTab, queue: Option<i32>) -> Vec<TabLink> {
    [
        (CaseTab::All, "All"),
        (CaseTab::Mine, "Mine"),
        (CaseTab::Escalated, "Escalated"),
        (CaseTab::Appeals, "Appeals"),
    ]
    .into_iter()
    .map(|(t, name)| TabLink {
        name,
        href: pane_link(t, queue, None),
        current: t == tab,
    })
    .collect()
}

/// What an empty tab says.
fn empty_words(tab: CaseTab) -> &'static str {
    match tab {
        CaseTab::All => "Nothing is waiting.",
        CaseTab::Mine => "No case is assigned to you.",
        CaseTab::Escalated => "Nothing is escalated.",
        CaseTab::Appeals => "No appeals are waiting.",
    }
}

/// The row to go on to after acting on `open`: the one below it, else the
/// one above; the first row when `open` is not in the list.
fn next_after(list: &CaseQueue, open: &CaseKey) -> Option<String> {
    let cases = &list.cases;
    let next = match cases.iter().position(|c| c.key == *open) {
        Some(i) => cases
            .get(i + 1)
            .or_else(|| i.checked_sub(1).and_then(|j| cases.get(j))),
        None => cases.first(),
    };
    next.map(|c| c.key.to_param())
}

/// The case to open: `wanted` when the member may see it, else the first
/// row's; with [`GONE`] when `wanted` named one that is not there.
async fn open_case(
    st: &UiState,
    s: &Session,
    list: &CaseQueue,
    wanted: &str,
) -> Result<(Option<Case>, &'static str), Error> {
    let mut note = "";
    if !wanted.is_empty() {
        if let Some(k) = CaseKey::parse(s.labeler_id, wanted)
            && let Some(c) = Case::load(&st.pool, &st.panel, s, &k).await?
        {
            return Ok((Some(c), ""));
        }
        note = GONE;
    }
    let Some(first) = list.cases.first() else {
        return Ok((None, note));
    };
    Ok((Case::load(&st.pool, &st.panel, s, &first.key).await?, note))
}

/// The registry's offers on case `c` for the member of `s`, each going on
/// to `return_to`: its anchor report's, with the report queue's suggested
/// labels and the reporter's own panel for muting them.
async fn offers_of(
    st: &UiState,
    s: &Session,
    c: &Case,
    return_to: &str,
) -> Result<Vec<Offer>, Error> {
    let key = &c.summary.key;
    let Some(subject) = crate::ui::subject::parse_shown(&key.subject, key.convo.as_deref()) else {
        return Ok(Vec::new());
    };
    let Some(anchor) = c.reports.iter().find(|r| r.id == c.summary.anchor_report) else {
        return Ok(Vec::new());
    };
    let suggested: Vec<String> = sqlx::query_scalar(
        "SELECT q.recommended_labels FROM report r
         JOIN report_queue q ON q.id = r.queue_id
         WHERE r.id = $1",
    )
    .bind(anchor.id)
    .fetch_optional(&st.pool)
    .await?
    .unwrap_or_default();
    let reporter = match Subject::account(&anchor.reporter) {
        Ok(acct) => {
            let mut conn = st.pool.acquire().await?;
            Some(ActionPanel::offer(&mut conn, s, &acct).await?)
        }
        Err(_) => None,
    };
    let ctx = CaseCtx {
        subject: &subject,
        me: &s.did,
        csrf: &s.csrf,
        report: Some(ReportCase {
            id: anchor.id,
            offers: crate::ui::report::Offers::of_status(&anchor.status),
            appeal: key.kind == CaseKind::Appeal,
            claimed_by: anchor.claimed_by.as_deref(),
        }),
        suggested: &suggested,
        reporter: reporter.as_ref(),
        return_to: Some(return_to),
    };
    let card = registry::resolve_card(&ctx, &c.panel, s.role);
    Ok(registry::offers(&ctx, &c.panel, s.role, card.as_ref()))
}

/// The Inbox page: the tabs, the rows and the pane.
#[derive(Template)]
#[template(path = "work/inbox.html")]
pub struct InboxTemplate<'a> {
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
    /// The tabs.
    pub tabs: Vec<TabLink>,
    /// The chosen queue's name, or empty.
    pub queue_name: String,
    /// The same tab over every queue.
    pub all_queues: String,
    /// The rows.
    pub rows: Vec<Row>,
    /// Cases past the rows shown.
    pub more: u32,
    /// What an empty list says.
    pub empty: &'static str,
    /// The rows as an out-of-band swap (else marked `data-oob`).
    pub oob: bool,
    /// A line above the case, or empty.
    pub note: &'static str,
    /// The open case.
    pub view: Option<CaseView<'a>>,
    /// Its reporters' comments.
    pub comments: Vec<Comment>,
    /// Its actions.
    pub actions: Actions,
}

/// A row's swap: the pane, and the rows out of band.
#[derive(Template)]
#[template(path = "work/inbox_swap.html")]
pub struct InboxSwapTemplate<'a> {
    /// The rows.
    pub rows: Vec<Row>,
    /// Cases past the rows shown.
    pub more: u32,
    /// What an empty list says.
    pub empty: &'static str,
    /// The rows as an out-of-band swap.
    pub oob: bool,
    /// A line above the case, or empty.
    pub note: &'static str,
    /// The open case.
    pub view: Option<CaseView<'a>>,
    /// Its reporters' comments.
    pub comments: Vec<Comment>,
    /// Its actions.
    pub actions: Actions,
}

fn header<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

/// Whether the request is a row's swap: htmx asking for the pane alone,
/// not after an action (that answer is the whole page, which the live
/// layer cuts) and not a history restore.
fn row_swap(h: &HeaderMap, q: &InboxQuery) -> bool {
    h.contains_key("hx-request")
        && header(h, "hx-target") == Some(PANE_ID)
        && !h.contains_key("hx-history-restore-request")
        && q.outcome.is_empty()
}

/// `GET /ui/work/inbox/pane`: the Inbox with one case open (see the module
/// docs); a row's swap gets the pane and the rows only.
pub async fn pane(
    State(st): State<UiState>,
    headers: HeaderMap,
    Query(q): Query<InboxQuery>,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let tab = CaseTab::parse(&q.tab);
    let queue = queue_of(&q.queue);
    let filter = CaseFilter {
        queue,
        tab,
        limit: ROWS,
        ..CaseFilter::default()
    };
    let list = match CaseQueue::gather(&st.pool, Viewer::from(&s), filter).await {
        Ok(l) => l,
        Err(e) => return failed(e),
    };
    let (case, note) = match open_case(&st, &s, &list, &q.case).await {
        Ok(x) => x,
        Err(e) => return failed(e),
    };
    let open = case.as_ref().map(|c| &c.summary.key);
    let actions = match &case {
        Some(c) => {
            let to = pane_link(tab, queue, next_after(&list, &c.summary.key).as_deref());
            match offers_of(&st, &s, c, &to).await {
                Ok(o) => Actions::of(&o),
                Err(e) => return failed(e),
            }
        }
        None => Actions::default(),
    };
    let comments: Vec<Comment> = case
        .iter()
        .flat_map(|c| c.reports.iter())
        .filter(|r| !r.comment.trim().is_empty())
        .map(|r| Comment {
            reporter: r.reporter.clone(),
            text: r.comment.clone(),
        })
        .collect();
    // The open case first, so that its post gets no `list` entry too.
    if let Some(c) = &case
        && let Err(e) = c.log(&st.pool, &s, false).await
    {
        return failed(e);
    }
    let posts = list
        .cases
        .iter()
        .filter_map(CaseSummary::text_post)
        .collect();
    if let Err(e) = log_rows(&st.pool, &s, posts).await {
        return failed(e);
    }
    let rows = rows(&list, open);
    let shown = u32::try_from(list.cases.len()).unwrap_or(u32::MAX);
    let more = list.remaining.saturating_sub(shown);
    let empty = empty_words(tab);
    let view = case.as_ref().map(CaseView::of);
    if row_swap(&headers, &q) {
        return no_store(render(
            StatusCode::OK,
            &InboxSwapTemplate {
                rows,
                more,
                empty,
                oob: true,
                note,
                view,
                comments,
                actions,
            },
        ));
    }
    let queue_name = match queue {
        Some(n) => match queue_names(&st.pool, &[n]).await {
            Ok(names) => queue_label(&names, n),
            Err(e) => return failed(e.into()),
        },
        None => String::new(),
    };
    let status = match StatusView::gather(&st.pool, &st.status).await {
        Ok(v) => v,
        Err(e) => return failed(e.into()),
    };
    no_store(render(
        StatusCode::OK,
        &InboxTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            frame: Frame::new("inbox", false, Some(Progress::of(&list)), &[]),
            tabs: tabs(tab, queue),
            queue_name,
            all_queues: pane_link(tab, None, None),
            rows,
            more,
            empty,
            oob: false,
            note,
            view,
            comments,
            actions,
        },
    ))
}
