//! The Focus layout: one case at a time, the next one right after you act.
//!
//! - **`GET /ui/work/focus?queue=&tab=&after=&skip=`** ([`focus`]): the
//!   first case of the list after `after` (from the top when `after` is no
//!   longer listed, and round to the top when nothing follows it), leaving
//!   out the cases in `skip` and those another member has open now (their
//!   viewer claim). The case fills the screen: who and why (the head's
//!   chips), the post with its media veiled, its reports and its history,
//!   the primary actions as big buttons with their keys and the rarer ones
//!   on one line below, the progress bar and an "Up next" line.
//! - **`GET /ui/work/case?subject=` or `?report=`** ([`case`]): one case on
//!   its own, with no list around it (a lookup, a link from an alert). A
//!   handle opens its account's case.
//! - **Auto-advance.** Every action form carries `return_to`: this list
//!   with `after=<the case>` (the single case: its own link). A written
//!   change redirects there, which live editing follows on the same path
//!   and swaps into `<main>`, so the next case comes in with no page load.
//!   A refusal is a notice in place, and the case stays.
//! - **The viewer claim.** Once a case is on screen, the page makes the
//!   member's temporary claim on its report, as the report screen does
//!   (`POST /ui/reports/{id}/view`, never on the `GET`), so the case is
//!   left out of other members' lists while they are on it.
//! - **Skip** adds the case to `skip` and starts the list again from the
//!   top without it.
//! - **Panel order.** The post, the reports and the history are cards in
//!   the member's own order ([`layout::FOCUS`]), dragged as on the report
//!   screen and saved per member (`POST /ui/work/focus/layout`, `…/reset`).
//!
//! What a member may do is the registry's ([`registry::offers`]); the
//! actions are rendered by `work/actions.html` alone.

use askama::Template;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Query, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use chrono::Utc;
use serde::Deserialize;
use sqlx::PgPool;

use super::{Actions, CaseView, Frame, Progress, age, plural};
use crate::error::Error;
use crate::model::reports::is_appeal;
use crate::model::subject::Subject;
use crate::ui::actions::ActionPanel;
use crate::ui::case::story::short_reason;
use crate::ui::case::{
    Case, CaseFilter, CaseKey, CaseKind, CaseQueue, CaseSummary, CaseTab, Viewer,
};
use crate::ui::layer::signed_in;
use crate::ui::layout::{self, Card};
use crate::ui::registry::{self, ActionId, CaseCtx, ReportCase};
use crate::ui::report::{self, Offers};
use crate::ui::screens::failed;
use crate::ui::session::Session;
use crate::ui::status::StatusView;
use crate::ui::subject::parse_shown;
use crate::ui::{UiState, no_store, render, see_other};

/// Whether its screens exist. Only a built layout is offered; a member's
/// choice of one that is not built opens Classic.
pub const BUILT: bool = true;

/// The Focus list.
pub const FOCUS_PATH: &str = "/ui/work/focus";
/// One case on its own.
pub const CASE_PATH: &str = "/ui/work/case";
/// The card order's save.
pub const LAYOUT_PATH: &str = "/ui/work/focus/layout";
/// The card order's reset.
pub const LAYOUT_RESET_PATH: &str = "/ui/work/focus/layout/reset";

/// Cases one read of the list summarizes while looking for the next one.
const SCAN_PAGE: usize = 10;
/// Reads at most per screen; past them the rest count as taken.
const SCAN_PAGES: usize = 10;
/// Skipped cases a link carries at most (the newest kept).
pub const MAX_SKIP: usize = 10;
/// Cases acted on a link carries at most (the newest kept); the link's
/// length may keep fewer.
pub const MAX_DONE: usize = 25;
/// The longest link this layout writes: well inside what `return_to`
/// admits ([`crate::ui::nav::MAX_RETURN`]).
const MAX_LINK: usize = 1800;

/// Its routes, chained onto `r`.
pub fn routes(r: Router<UiState>) -> Router<UiState> {
    r.route(FOCUS_PATH, get(focus))
        .route(CASE_PATH, get(case))
        .route(LAYOUT_PATH, post(layout_order))
        .route(LAYOUT_RESET_PATH, post(layout_reset))
}

/// The Focus list's query.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FocusQuery {
    /// The queue (`-1`: unmatched), or empty for every queue.
    pub queue: String,
    /// The tab (`all`, `mine`, `escalated`, `appeals`).
    pub tab: String,
    /// The case just worked ([`CaseKey::to_param`]).
    pub after: String,
    /// The case to show first while it is still open (the card layout's
    /// save and reset come back to it).
    pub at: String,
    /// Skipped cases, oldest first.
    pub skip: Vec<String>,
    /// Cases acted on in this run of the list, oldest first: left out like
    /// skipped ones, so a case acted on but still open (escalated, labelled)
    /// does not come round again when the list starts over from the top.
    pub done: Vec<String>,
}

impl FocusQuery {
    /// The query of a Focus link; other fields are ignored.
    #[must_use]
    pub fn parse(raw: Option<&str>) -> Self {
        let mut q = Self::default();
        for (k, v) in url::form_urlencoded::parse(raw.unwrap_or_default().as_bytes()) {
            let v = v.trim().to_owned();
            match k.as_ref() {
                "queue" => q.queue = v,
                "tab" => q.tab = v,
                "after" => q.after = v,
                "at" => q.at = v,
                "skip" if !v.is_empty() && !q.skip.contains(&v) => q.skip.push(v),
                "done" if !v.is_empty() && !q.done.contains(&v) => q.done.push(v),
                _ => {}
            }
        }
        let over = q.skip.len().saturating_sub(MAX_SKIP);
        q.skip.drain(..over);
        let over = q.done.len().saturating_sub(MAX_DONE);
        q.done.drain(..over);
        q
    }

    /// This list with `here` added to the cases acted on (the actions'
    /// `return_to` goes on from it).
    #[must_use]
    pub fn worked(&self, here: &str) -> Self {
        let mut q = self.clone();
        q.done.retain(|k| k != here);
        q.done.push(here.to_owned());
        let over = q.done.len().saturating_sub(MAX_DONE);
        q.done.drain(..over);
        q
    }

    /// This list from the top on `path`, with nothing skipped or acted on:
    /// the empty state's "Start over".
    #[must_use]
    pub fn restart(&self, path: &str) -> String {
        Self {
            queue: self.queue.clone(),
            tab: self.tab.clone(),
            ..Self::default()
        }
        .link_on(path, &[], None, None)
    }

    /// Whether every case left in a list with `p` left is one skipped or
    /// acted on here: the list is worked through.
    #[must_use]
    pub fn worked_through(&self, p: Progress) -> bool {
        p.remaining == 0 && !self.done.is_empty()
    }

    /// The queue chosen: `None` for every queue (or a value that is not
    /// one).
    #[must_use]
    pub fn queue_id(&self) -> Option<i32> {
        self.queue.parse().ok()
    }

    /// The tab chosen.
    #[must_use]
    pub fn tab(&self) -> CaseTab {
        CaseTab::parse(&self.tab)
    }

    /// The list's filter, without its starting point.
    pub(super) fn filter(&self) -> CaseFilter {
        CaseFilter {
            queue: self.queue_id(),
            tab: self.tab(),
            after: None,
            skip: self.skip.iter().chain(&self.done).cloned().collect(),
            limit: SCAN_PAGE,
        }
    }

    /// A link to this list with `skip` (and the cases acted on), starting
    /// after `after` or at `at`. The oldest acted-on cases, then the oldest
    /// skips, go first when the link would grow too long.
    #[must_use]
    pub fn link(&self, skip: &[String], after: Option<&str>, at: Option<&str>) -> String {
        self.link_on(FOCUS_PATH, skip, after, at)
    }

    /// [`Self::link`] on another layout's `path` that works the same list.
    #[must_use]
    pub fn link_on(
        &self,
        path: &str,
        skip: &[String],
        after: Option<&str>,
        at: Option<&str>,
    ) -> String {
        let mut skip = skip.to_vec();
        let over = skip.len().saturating_sub(MAX_SKIP);
        skip.drain(..over);
        let mut done = self.done.clone();
        loop {
            let mut s = url::form_urlencoded::Serializer::new(String::new());
            if let Some(q) = self.queue_id() {
                s.append_pair("queue", &q.to_string());
            }
            let tab = self.tab();
            if tab != CaseTab::All {
                s.append_pair("tab", tab.as_str());
            }
            for k in &skip {
                s.append_pair("skip", k);
            }
            for k in &done {
                s.append_pair("done", k);
            }
            if let Some(a) = after {
                s.append_pair("after", a);
            }
            if let Some(a) = at {
                s.append_pair("at", a);
            }
            let query = s.finish();
            let link = if query.is_empty() {
                path.to_owned()
            } else {
                format!("{path}?{query}")
            };
            if link.len() <= MAX_LINK || (skip.is_empty() && done.is_empty()) {
                return link;
            }
            if done.is_empty() {
                skip.remove(0);
            } else {
                done.remove(0);
            }
        }
    }
}

/// `/ui/work/case`'s query.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct CaseQuery {
    /// The subject: a DID, an AT-URI or a handle.
    pub subject: String,
    /// A message's convo id.
    pub convo: String,
    /// A report id: that report's case.
    pub report: String,
}

impl CaseQuery {
    /// This case's own link (the actions' `return_to`).
    #[must_use]
    pub fn link(&self) -> String {
        let mut s = url::form_urlencoded::Serializer::new(String::new());
        if let Ok(id) = self.report.trim().parse::<i64>() {
            s.append_pair("report", &id.to_string());
        } else {
            s.append_pair("subject", self.subject.trim());
            if !self.convo.trim().is_empty() {
                s.append_pair("convo", self.convo.trim());
            }
        }
        format!("{CASE_PATH}?{}", s.finish())
    }
}

/// One report of the case, as its card lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportLine {
    /// The report id.
    pub id: i64,
    /// The reporter's DID (shown as a handle).
    pub reporter: String,
    /// The reason, short.
    pub reason: String,
    /// How long ago.
    pub ago: String,
    /// The reporter's comment, or empty.
    pub comment: String,
    /// The moment of the video a report points at.
    pub moment: Option<crate::ui::moment::Moment>,
    /// Its status, when not plain `open`.
    pub status: String,
    /// Its queue.
    pub queue: String,
}

/// The Focus screen.
#[derive(Template)]
#[template(path = "work/focus.html")]
pub struct FocusTemplate<'a> {
    /// The status banners.
    pub status: &'a StatusView,
    /// The member.
    pub did: &'a str,
    /// The member's role.
    pub role: &'a str,
    /// The CSRF token.
    pub csrf: &'a str,
    /// The frame.
    pub frame: Frame,
    /// The case, or `None`: the empty state.
    pub current: Option<CaseView<'a>>,
    /// The report the viewer claim is made on.
    pub anchor: i64,
    /// The case's reports.
    pub reports: Vec<ReportLine>,
    /// Its actions.
    pub actions: Actions,
    /// The cards, in the member's order.
    pub cards: Vec<Card>,
    /// The next case.
    pub next: Option<&'a CaseSummary>,
    /// What the next case is about ("spam · 3 reports · 40 min").
    pub next_line: String,
    /// One case on its own (no list).
    pub single: bool,
    /// The empty state's words.
    pub empty: String,
    /// A link to the list, for the empty state of one case.
    pub list: String,
    /// The empty state's "Start over" link, or empty: none.
    pub restart: String,
    /// Where the card layout's save and reset come back to.
    pub back: String,
}

/// What a scan of the list found.
pub(super) struct Scan {
    /// The cases found, in order.
    pub(super) found: Vec<CaseSummary>,
    /// The list's progress.
    pub(super) progress: Progress,
    /// A case was left out because another member has it open.
    pub(super) taken: bool,
}

/// The first `want` cases of `base` after `after` (round to the top when
/// the end comes first), each once, leaving out `not` and the cases
/// another member is viewing.
pub(super) async fn scan_list(
    pool: &PgPool,
    v: Viewer<'_>,
    base: &CaseFilter,
    after: Option<String>,
    want: usize,
    not: Option<&str>,
) -> Result<Scan, Error> {
    let mut wrapped = after.is_none();
    let mut f = CaseFilter {
        after,
        ..base.clone()
    };
    let mut progress = None;
    let mut found: Vec<CaseSummary> = Vec::new();
    let mut taken = false;
    for _ in 0..SCAN_PAGES {
        let q = CaseQueue::gather(pool, v, f.clone()).await?;
        progress.get_or_insert(Progress::of(&q));
        let next = q.next_cursor.clone();
        for c in q.cases {
            let key = c.key.to_param();
            if not == Some(key.as_str()) || found.iter().any(|x| x.key.to_param() == key) {
                continue;
            }
            if !c.viewers.is_empty() {
                taken = true;
                continue;
            }
            found.push(c);
            if found.len() >= want {
                break;
            }
        }
        if found.len() >= want {
            break;
        }
        match next {
            Some(n) => f.after = Some(n),
            None if !wrapped => {
                wrapped = true;
                f.after = None;
            }
            None => break,
        }
    }
    Ok(Scan {
        found,
        progress: progress.unwrap_or(Progress {
            done: 0,
            remaining: 0,
        }),
        taken,
    })
}

/// The suggested labels of report `id`: its queue's recommended ones.
pub(super) async fn suggested_labels(
    pool: &PgPool,
    labeler_id: i64,
    id: i64,
) -> Result<Vec<String>, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, Vec<String>>(&format!(
        "SELECT q.recommended_labels FROM report r JOIN report_queue q ON q.id = r.queue_id
         WHERE r.id = $1 AND {}",
        crate::ui::layer::own_rows_sql("r.labeler_id", "$2")
    ))
    .bind(id)
    .bind(labeler_id)
    .fetch_optional(pool)
    .await?
    .unwrap_or_default())
}

/// The actions member `s` is offered on `c` ([`registry::offers`]), each
/// going on to `return_to`; Skip goes to `skip`, or is left out (one case
/// on its own).
pub(super) async fn actions_of(
    pool: &PgPool,
    s: &Session,
    c: &Case,
    return_to: &str,
    skip: Option<&str>,
) -> Result<Actions, Error> {
    let key = &c.summary.key;
    let Some(subject) = parse_shown(&key.subject, key.convo.as_deref()) else {
        return Ok(Actions::default());
    };
    let anchor = c.reports.iter().find(|r| r.id == c.summary.anchor_report);
    let suggested = match anchor {
        Some(r) => suggested_labels(pool, s.labeler_id, r.id).await?,
        None => Vec::new(),
    };
    let reporter = match anchor.and_then(|r| Subject::account(&r.reporter).ok()) {
        Some(acct) => {
            let mut conn = pool.acquire().await?;
            Some(ActionPanel::offer(&mut conn, s, &acct).await?)
        }
        None => None,
    };
    let ctx = CaseCtx {
        subject: &subject,
        me: &s.did,
        csrf: &s.csrf,
        report: anchor.map(|r| ReportCase {
            id: r.id,
            offers: Offers::of_status(&r.status),
            appeal: key.kind == CaseKind::Appeal,
            claimed_by: r.claimed_by.as_deref(),
        }),
        suggested: &suggested,
        reporter: reporter.as_ref(),
        return_to: Some(return_to),
    };
    let card = registry::resolve_card(&ctx, &c.panel, s.role);
    let mut offers = registry::offers(&ctx, &c.panel, s.role, card.as_ref());
    match skip {
        Some(to) => {
            for o in offers.iter_mut().filter(|o| o.id == ActionId::Skip) {
                to.clone_into(&mut o.path);
            }
        }
        None => offers.retain(|o| o.id != ActionId::Skip),
    }
    Ok(Actions::of(&offers))
}

/// The case's reports as its card lists them.
pub(super) fn report_lines(c: &Case) -> Vec<ReportLine> {
    let now = Utc::now();
    c.reports
        .iter()
        .map(|r| ReportLine {
            id: r.id,
            reporter: r.reporter.clone(),
            reason: short_reason(&r.reason),
            ago: format!("{} ago", age(r.created_at, now)),
            comment: r.comment.clone(),
            moment: r.moment.clone(),
            status: if r.status == "open" {
                String::new()
            } else {
                r.status.clone()
            },
            queue: r.queue.clone(),
        })
        .collect()
}

/// What the "Up next" line says about `n`.
#[must_use]
pub fn next_line(n: &CaseSummary) -> String {
    let mut parts = Vec::new();
    if !n.top_reason.is_empty() {
        parts.push(n.top_reason.clone());
    }
    parts.push(plural(n.report_count, "report", "reports"));
    parts.push(age(n.oldest_at, Utc::now()));
    parts.join(" · ")
}

/// The empty state's words once every case left has been acted on or
/// skipped in this run of the list.
pub const WORKED_THROUGH: &str =
    "You have been through every case in this list. Start over to see any still open again.";

/// The empty state's words for a list with `p` left, some of them `taken`.
#[must_use]
pub fn empty_words(p: Progress, taken: bool) -> String {
    if p.remaining == 0 {
        "No cases left in this list.".to_owned()
    } else if taken {
        format!(
            "{} left, all open for other members right now. Check back in a few minutes.",
            plural(p.remaining, "case is", "cases are")
        )
    } else {
        format!(
            "{} left, but none could be shown. Try again in a moment.",
            plural(p.remaining, "case is", "cases are")
        )
    }
}

/// Everything one Focus screen shows, before it is rendered.
pub(super) struct Shown {
    /// The case, or `None`: the empty state.
    pub(super) case: Option<Case>,
    /// The next case.
    pub(super) next: Option<CaseSummary>,
    /// The list's progress (none for one case on its own).
    pub(super) progress: Option<Progress>,
    /// The case's actions.
    pub(super) actions: Actions,
    /// One case on its own.
    pub(super) single: bool,
    /// The empty state's words.
    pub(super) empty: String,
    /// The empty state's "Start over" link, or empty: none.
    pub(super) restart: String,
    /// Where the card layout's save and reset come back to.
    pub(super) back: String,
}

/// The page of `shown` for `s`, the post it draws logged ([`Case::log`]).
async fn page_of(st: &UiState, s: &Session, shown: &Shown) -> Response {
    if let Some(c) = &shown.case
        && let Err(e) = c.log(&st.pool, s, false).await
    {
        return failed(e);
    }
    let status = match StatusView::gather(&st.pool, &st.status).await {
        Ok(v) => v,
        Err(e) => return Error::from(e).into_response(),
    };
    let cards = match layout::order(&st.pool, &s.did, &layout::FOCUS).await {
        Ok(c) => c,
        Err(e) => return Error::from(e).into_response(),
    };
    let t = FocusTemplate {
        status: &status,
        did: &s.did,
        role: s.role.as_str(),
        csrf: &s.csrf,
        frame: Frame::new("focus", false, shown.progress, &[]),
        current: shown.case.as_ref().map(CaseView::of),
        anchor: shown.case.as_ref().map_or(0, |c| c.summary.anchor_report),
        reports: shown.case.as_ref().map(report_lines).unwrap_or_default(),
        actions: shown.actions.clone(),
        cards,
        next: shown.next.as_ref(),
        next_line: shown.next.as_ref().map(next_line).unwrap_or_default(),
        single: shown.single,
        empty: shown.empty.clone(),
        list: FOCUS_PATH.to_owned(),
        restart: shown.restart.clone(),
        back: shown.back.clone(),
    };
    no_store(render(StatusCode::OK, &t))
}

/// The Focus screen of list `q` for `s`, its links (auto-advance, Skip,
/// the card layout's way back) on `path`: Focus's own, or another layout
/// that shows the same case in its own frame.
pub(super) async fn shown_list(
    st: &UiState,
    s: &Session,
    q: &FocusQuery,
    path: &str,
) -> Result<Shown, Error> {
    let pool = &st.pool;
    let v = Viewer::from(s);
    let base = q.filter();
    // The case asked for by `at`, while it is open and not skipped.
    let mut current = None;
    if !q.at.is_empty()
        && !q.skip.contains(&q.at)
        && !q.done.contains(&q.at)
        && let Some(key) = CaseKey::parse(s.labeler_id, &q.at)
    {
        current = Case::load(pool, &st.panel, s, &key).await?;
    }
    let (current, next, scan) = match current {
        Some(c) => {
            let here = c.summary.key.to_param();
            let scan = scan_list(pool, v, &base, Some(here.clone()), 1, Some(&here)).await?;
            let next = scan.found.first().cloned();
            (Some(c), next, scan)
        }
        None => {
            let after = Some(q.after.clone()).filter(|a| !a.is_empty());
            let scan = scan_list(pool, v, &base, after, 2, None).await?;
            let mut found = scan.found.iter();
            let mut current = None;
            for c in found.by_ref() {
                if let Some(case) = Case::load(pool, &st.panel, s, &c.key).await? {
                    current = Some(case);
                    break;
                }
            }
            let next = if current.is_some() {
                found.next().cloned()
            } else {
                None
            };
            (current, next, scan)
        }
    };
    let (actions, back) = match &current {
        Some(c) => {
            let here = c.summary.key.to_param();
            let return_to = q.worked(&here).link_on(path, &q.skip, Some(&here), None);
            let mut skipped = q.skip.clone();
            skipped.push(here.clone());
            let skip = q.link_on(path, &skipped, None, None);
            let actions = actions_of(pool, s, c, &return_to, Some(&skip)).await?;
            (actions, q.link_on(path, &q.skip, None, Some(&here)))
        }
        None => (Actions::default(), q.link_on(path, &q.skip, None, None)),
    };
    let (empty, restart) = if q.worked_through(scan.progress) {
        (WORKED_THROUGH.to_owned(), q.restart(path))
    } else {
        (empty_words(scan.progress, scan.taken), String::new())
    };
    Ok(Shown {
        empty,
        restart,
        progress: Some(scan.progress),
        case: current,
        next,
        actions,
        single: false,
        back,
    })
}

/// `GET /ui/work/focus`: the list's next case ([`FocusQuery`]).
pub async fn focus(
    State(st): State<UiState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let q = FocusQuery::parse(raw.as_deref());
    match shown_list(&st, &s, &q, FOCUS_PATH).await {
        Ok(shown) => page_of(&st, &s, &shown).await,
        Err(e) => failed(e),
    }
}

/// The key of the case `q` names for `s`, or `None`: no report the member
/// may see, or a subject that does not parse.
async fn case_key(st: &UiState, s: &Session, q: &CaseQuery) -> Result<Option<CaseKey>, Error> {
    if let Ok(id) = q.report.trim().parse::<i64>() {
        // The report may be on the labeler's Umbrae layer's row.
        let seated = crate::ui::layer::for_report(&st.pool, s, id).await?;
        let Some((r, _)) = report::visible_report(&st.pool, &seated, id).await? else {
            return Ok(None);
        };
        let subject = r.key.to_subject();
        let appeal = is_appeal(&r.report_type);
        return Ok(Some(CaseKey {
            labeler_id: r.labeler_id,
            kind: if appeal {
                CaseKind::Appeal
            } else {
                CaseKind::Reports
            },
            subject: subject.to_param(),
            convo: subject.convo_param().map(str::to_owned),
            appeal_report: appeal.then_some(id),
        }));
    }
    let convo = Some(q.convo.trim()).filter(|c| !c.is_empty());
    Ok(parse_shown(q.subject.trim(), convo).map(|subject| CaseKey {
        labeler_id: s.labeler_id,
        kind: CaseKind::Reports,
        subject: subject.to_param(),
        convo: subject.convo_param().map(str::to_owned),
        appeal_report: None,
    }))
}

/// `GET /ui/work/case?subject=` or `?report=`: one case on its own. A
/// handle is resolved to its account and opens that account's case.
pub async fn case(
    State(st): State<UiState>,
    headers: HeaderMap,
    Query(q): Query<CaseQuery>,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let typed = q.subject.trim().trim_start_matches('@');
    if q.report.trim().is_empty()
        && !typed.is_empty()
        && !typed.starts_with("did:")
        && !typed.starts_with("at://")
        && !crate::model::subject::is_umbrae_uri(typed)
        && let Ok(a) = st.flows.account(typed).await
    {
        let to = CaseQuery {
            subject: a.did,
            ..CaseQuery::default()
        };
        return no_store(see_other(&to.link()));
    }
    let shown = async {
        let loaded = match case_key(&st, &s, &q).await? {
            Some(key) => Case::load(&st.pool, &st.panel, &s, &key).await?,
            None => None,
        };
        let here = q.link();
        let actions = match &loaded {
            Some(c) => actions_of(&st.pool, &s, c, &here, None).await?,
            None => Actions::default(),
        };
        Ok::<_, Error>(Shown {
            case: loaded,
            next: None,
            progress: None,
            actions,
            single: true,
            empty: "This case has no open reports you can see.".to_owned(),
            restart: String::new(),
            back: here,
        })
    }
    .await;
    match shown {
        Ok(shown) => page_of(&st, &s, &shown).await,
        Err(e) => failed(e),
    }
}

/// Where a card layout post goes back to: its checked `back`, else the
/// list.
fn back_of(f: &crate::ui::actions::Fields) -> Response {
    let to = registry::advance(f.get("back"))
        .filter(|to| registry::is_work(to))
        .unwrap_or(FOCUS_PATH);
    no_store(see_other(to))
}

/// `POST /ui/work/focus/layout` (CSRF): the member's new order of the
/// case's cards ([`layout::reorder`], [`layout::save`]); back to the case.
pub async fn layout_order(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    match layout::post_order(&st.pool, &headers, &body, &layout::FOCUS).await {
        Ok(f) => back_of(&f),
        Err(r) => r,
    }
}

/// `POST /ui/work/focus/layout/reset` (CSRF): the cards back in the
/// default order ([`layout::reset`]); back to the case.
pub async fn layout_reset(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    match layout::post_reset(&st.pool, &headers, &body, &layout::FOCUS).await {
        Ok(f) => back_of(&f),
        Err(r) => r,
    }
}

#[cfg(test)]
mod tests;
