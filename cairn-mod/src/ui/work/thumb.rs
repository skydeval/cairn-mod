//! The Thumb-zone case layout: one case, its actions within reach of the
//! thumb.
//!
//! - **`GET /ui/work/thumb?queue=&tab=&after=&skip=`** ([`PATH`]): Focus's
//!   case, from the same list read as [`focus::focus`] reads it: the list's
//!   first case after `after`, leaving out the skipped ones and those
//!   another member has open, with
//!   the same auto-advance (each action's `return_to` is this list after
//!   the case, so the next case comes in on the same path) and the same
//!   Skip. Only the frame differs.
//! - **The screen:** the case head (who and why) and the post with its
//!   media veiled fill the screen; the reports follow; the history and the
//!   captured thread above the post are folded away. The cards are in the
//!   member's own order for this layout ([`layout::THUMB`]), dragged as on
//!   Focus and saved per member (`POST /ui/work/thumb/layout`, `…/reset`).
//! - **The bar:** `actions.html` in a bar fixed to the bottom of the
//!   screen, clear of the home indicator: the first [`IN_BAR`] primary
//!   actions as big buttons, and every other action in a "More" sheet
//!   ([`split`]). Between them the bar holds exactly the offers Focus shows
//!   on the same case.
//! - **Nothing by accident:** media is revealed only by its own "Show
//!   media" control, never by a tap on the card, and no video plays or
//!   loads until it is played.
//!
//! What a member may do is the registry's ([`registry::offers`]); the
//! actions are rendered by `work/actions.html` alone.

use askama::Template;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};

use super::focus::{self, FocusQuery, ReportLine, next_line};
use super::{ActionView, Actions, ActionsTemplate, CaseView, Frame};
use crate::ui::actions::Fields;
use crate::ui::case::CaseSummary;
use crate::ui::layer::signed_in;
use crate::ui::layout::{self, Card};
use crate::ui::registry;
use crate::ui::screens::failed;
use crate::ui::status::StatusView;
use crate::ui::{UiState, no_store, render, see_other};

#[cfg(test)]
mod tests;

/// Whether its screens exist. Only a built layout is offered; a member's
/// choice of one that is not built opens Classic.
pub const BUILT: bool = true;

/// The Thumb-zone case.
pub const PATH: &str = "/ui/work/thumb";
/// The card order's save.
pub const LAYOUT_PATH: &str = "/ui/work/thumb/layout";
/// The card order's reset.
pub const LAYOUT_RESET_PATH: &str = "/ui/work/thumb/layout/reset";

/// The primary actions the bar holds itself; the rest go in "More".
pub const IN_BAR: usize = 3;

/// Its routes, chained onto `r`.
pub fn routes(r: Router<UiState>) -> Router<UiState> {
    r.route(PATH, get(thumb))
        .route(LAYOUT_PATH, post(layout_order))
        .route(LAYOUT_RESET_PATH, post(layout_reset))
}

/// `list` as `actions.html` takes it: each tier's row opened before its
/// first action and closed after its last.
fn regroup(mut list: Vec<ActionView>) -> Actions {
    let tiers: Vec<&str> = list.iter().map(|a| a.tier).collect();
    for (i, a) in list.iter_mut().enumerate() {
        a.starts = i == 0 || tiers[i - 1] != a.tier;
        a.ends = tiers.get(i + 1) != Some(&a.tier);
    }
    Actions { list }
}

/// The bar's actions and the "More" sheet's: the first [`IN_BAR`] primary
/// actions of `actions`, then all the others, each once and in their
/// order.
#[must_use]
pub fn split(actions: &Actions) -> (Actions, Actions) {
    let mut bar = Vec::new();
    let mut sheet = Vec::new();
    for a in &actions.list {
        if a.tier == "primary" && bar.len() < IN_BAR {
            bar.push(a.clone());
        } else {
            sheet.push(a.clone());
        }
    }
    (regroup(bar), regroup(sheet))
}

/// `actions.html` for `actions`, or empty for none.
fn rendered(actions: &Actions) -> String {
    if actions.list.is_empty() {
        return String::new();
    }
    ActionsTemplate { actions }.render().unwrap_or_default()
}

/// The Thumb-zone screen.
#[derive(Template)]
#[template(path = "work/thumb.html")]
pub struct ThumbTemplate<'a> {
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
    /// The bar's actions (`actions.html`), or empty.
    pub bar: String,
    /// The "More" sheet's actions (`actions.html`), or empty.
    pub sheet: String,
    /// The cards, in the member's order.
    pub cards: Vec<Card>,
    /// The next case.
    pub next: Option<&'a CaseSummary>,
    /// What the next case is about.
    pub next_line: String,
    /// The empty state's words.
    pub empty: String,
    /// Where the card layout's save and reset come back to.
    pub back: String,
}

/// `GET /ui/work/thumb`: the list's next case ([`FocusQuery`]), its actions
/// in the bar.
pub async fn thumb(
    State(st): State<UiState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let q = FocusQuery::parse(raw.as_deref());
    let shown = match focus::shown_list(&st, &s, &q, PATH).await {
        Ok(x) => x,
        Err(e) => return failed(e),
    };
    let status = match StatusView::gather(&st.pool, &st.status).await {
        Ok(v) => v,
        Err(e) => return failed(e.into()),
    };
    let cards = match layout::order(&st.pool, &s.did, &layout::THUMB).await {
        Ok(c) => c,
        Err(e) => return failed(e.into()),
    };
    if let Some(c) = &shown.case
        && let Err(e) = c.log(&st.pool, &s, true).await
    {
        return failed(e);
    }
    let (bar, sheet) = split(&shown.actions);
    let t = ThumbTemplate {
        status: &status,
        did: &s.did,
        role: s.role.as_str(),
        csrf: &s.csrf,
        frame: Frame::new("thumb", true, shown.progress, &[]),
        current: shown.case.as_ref().map(CaseView::of),
        anchor: shown.case.as_ref().map_or(0, |c| c.summary.anchor_report),
        reports: shown
            .case
            .as_ref()
            .map(focus::report_lines)
            .unwrap_or_default(),
        bar: rendered(&bar),
        sheet: rendered(&sheet),
        cards,
        next: shown.next.as_ref(),
        next_line: shown.next.as_ref().map(next_line).unwrap_or_default(),
        empty: shown.empty.clone(),
        back: shown.back.clone(),
    };
    no_store(render(StatusCode::OK, &t))
}

/// Where a card layout post goes back to: its checked `back`, else the
/// list.
fn back_of(f: &Fields) -> Response {
    let to = registry::advance(f.get("back"))
        .filter(|to| registry::is_work(to))
        .unwrap_or(PATH);
    no_store(see_other(to))
}

/// `POST /ui/work/thumb/layout` (CSRF): the member's new order of the
/// case's cards; back to the case.
pub async fn layout_order(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    match layout::post_order(&st.pool, &headers, &body, &layout::THUMB).await {
        Ok(f) => back_of(&f),
        Err(r) => r,
    }
}

/// `POST /ui/work/thumb/layout/reset` (CSRF): the cards back in the
/// default order; back to the case.
pub async fn layout_reset(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    match layout::post_reset(&st.pool, &headers, &body, &layout::THUMB).await {
        Ok(f) => back_of(&f),
        Err(r) => r,
    }
}
