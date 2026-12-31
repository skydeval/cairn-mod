//! The Board layout: new, mine, escalated and done, as columns of cards.
//!
//! - **`GET /ui/work/board?queue=`** ([`PATH`]): the cases the member sees,
//!   in one queue or every queue, as cards in four columns ([`Column`]):
//!   **New** (open or queued, and no one holds it), **Mine** (a report of it
//!   is claimed by the member), **Escalated** (a report of it is escalated)
//!   and **Done today** (its reports closed today, read-only). An escalated
//!   case shows under Escalated even when it is the member's; a case another
//!   member holds is not on the board. Each card is a [`CaseSummary`]: the
//!   avatar, the account (shown by its handle), the post's text and its main
//!   reason. At most [`CARDS`] cards a column.
//! - **Moving a card** (dragging it by its handle, or from the keyboard, by
//!   the reordering script, [`crate::ui::sort`]) posts the whole board to
//!   **`POST /ui/work/board/move`** ([`MOVE_PATH`]), which finds the one card
//!   that changed column ([`moved`]) and does what that move means
//!   ([`move_action`]): New to Mine claims the case, any column to Escalated
//!   escalates it, Mine to New ends the member's claim. A drop on Done today
//!   is refused ([`DONE_WORDS`]): a case is decided on its own screen.
//! - **Every move is re-checked**: the case is loaded again, the registry
//!   says whether it offers that action to the member now
//!   ([`registry::offers`]), and the offer is posted to the same handler the
//!   Classic report screen uses (claim, unclaim, or the escalate activity),
//!   with its own checks. Nothing here decides a permission.
//! - **A refusal** is a notice above the board, and the script puts the card
//!   back where it was. A move that went through redraws the board.
//!
//! The order within a column is the list's own (overdue first, then
//! priority, then age) and is not saved.

use std::collections::HashMap;

use askama::Template;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use chrono::Utc;
use serde::Deserialize;

use super::focus::CaseQuery;
use super::{Frame, KeyHelp, age};
use crate::auth::roles::{Grants, Permission};
use crate::ui::case::{
    Case, CaseIndex, CaseKey, CaseKind, CaseSummary, Viewer, closed_today, log_rows,
};
use crate::ui::layer::signed_in;
use crate::ui::registry::{self, ActionId, CaseCtx, Offer, ReportCase};
use crate::ui::report::{self, Offers};
use crate::ui::reports::{REPORTS_PATH, queue_label, queue_names};
use crate::ui::screens::failed;
use crate::ui::session::Session;
use crate::ui::status::StatusView;
use crate::ui::subject::parse_shown;
use crate::ui::{UiState, no_store, page, render};

#[cfg(test)]
mod tests;

/// Whether its screens exist. Only a built layout is offered; a member's
/// choice of one that is not built opens Classic.
pub const BUILT: bool = true;

/// The Board.
pub const PATH: &str = "/ui/work/board";

/// Where a moved card is posted.
pub const MOVE_PATH: &str = "/ui/work/board/move";

/// The cards a column shows at most.
pub const CARDS: usize = 30;

/// Why a drop on Done today is refused.
pub const DONE_WORDS: &str = "Done today takes no cards. Open the case to decide.";

/// Why a move is refused when the board the member sees is not the board
/// cairn has.
pub const STALE_WORDS: &str = "That card is where it was, or the board has changed since it loaded. Reload the board to see where the cases are now.";

/// Its routes, chained onto `r`.
pub fn routes(r: Router<UiState>) -> Router<UiState> {
    r.route(PATH, get(board)).route(MOVE_PATH, post(move_card))
}

/// One column of the board.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Column {
    /// Open or queued, and no one holds it.
    New,
    /// Claimed by the member.
    Mine,
    /// Escalated.
    Escalated,
    /// Closed today (read-only).
    Done,
}

impl Column {
    /// The columns, left to right.
    pub const ALL: [Self; 4] = [Self::New, Self::Mine, Self::Escalated, Self::Done];

    /// Its id (`data-sort-id`, and the move's `item_group`).
    #[must_use]
    pub fn id(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Mine => "mine",
            Self::Escalated => "escalated",
            Self::Done => "done",
        }
    }

    /// The column an id names.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.id() == s)
    }

    /// Its heading.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::New => "New",
            Self::Mine => "Mine",
            Self::Escalated => "Escalated",
            Self::Done => "Done today",
        }
    }

    /// What it says when it is empty.
    fn empty(self) -> &'static str {
        match self {
            Self::New => "Nothing new is waiting.",
            Self::Mine => "No case is claimed by you.",
            Self::Escalated => "Nothing is escalated.",
            Self::Done => "Nothing closed yet today.",
        }
    }
}

/// The column of an open case: Escalated when a report of it is escalated,
/// else Mine when the member holds one, else New when no one holds any;
/// `None` (not on the board) when another member holds it.
#[must_use]
pub fn column_of(escalated: bool, mine: bool, claimed: bool) -> Option<Column> {
    if escalated {
        Some(Column::Escalated)
    } else if mine {
        Some(Column::Mine)
    } else if !claimed {
        Some(Column::New)
    } else {
        None
    }
}

/// What moving a card from `from` to `to` does: claim (New to Mine),
/// escalate (any open column to Escalated) or end the claim (Mine to New);
/// anything else is refused, with why.
///
/// # Errors
///
/// The words of a move the board does not make.
pub fn move_action(from: Column, to: Column) -> Result<ActionId, &'static str> {
    match (from, to) {
        (_, Column::Done) => Err(DONE_WORDS),
        (Column::Done, _) => Err("A case done today stays done. Open it to change anything."),
        (Column::New, Column::Mine) => Ok(ActionId::Assign),
        (Column::New | Column::Mine, Column::Escalated) => Ok(ActionId::Escalate),
        (Column::Mine, Column::New) => Ok(ActionId::Unassign),
        (Column::Escalated, Column::New | Column::Mine) => {
            Err("An escalated case stays escalated here. Open it to decide.")
        }
        (Column::New, Column::New)
        | (Column::Mine, Column::Mine)
        | (Column::Escalated, Column::Escalated) => Err(STALE_WORDS),
    }
}

/// The posted cards and the column each is in now: each `item` with the
/// `item_group` after it, as the reordering script sends them.
#[must_use]
pub fn posted_cards(pairs: &[(String, String)]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut item: Option<&str> = None;
    for (k, v) in pairs {
        match k.as_str() {
            "item" => item = Some(v.as_str()),
            "item_group" => {
                if let Some(i) = item.take() {
                    out.push((i.to_owned(), v.clone()));
                }
            }
            _ => {}
        }
    }
    out
}

/// The one card that changed column: its key, where cairn has it
/// (`current`, by key) and where it was dropped. Cards cairn no longer has
/// on the board are left out.
///
/// # Errors
///
/// [`STALE_WORDS`] when no card, or more than one, changed column, or one
/// was dropped where no column is.
pub fn moved(
    cards: &[(String, String)],
    current: &HashMap<String, Column>,
) -> Result<(String, Column, Column), &'static str> {
    let mut found = None;
    for (key, group) in cards {
        let Some(&from) = current.get(key) else {
            continue;
        };
        let Some(to) = Column::parse(group) else {
            return Err(STALE_WORDS);
        };
        if to == from {
            continue;
        }
        if found.is_some() {
            return Err(STALE_WORDS);
        }
        found = Some((key.clone(), from, to));
    }
    found.ok_or(STALE_WORDS)
}

/// The open cases of `index` in `queue` (every queue when `None`) that are
/// on the board, each with its column, in list order.
fn placed(index: &CaseIndex, queue: Option<i32>) -> Vec<(usize, Column)> {
    index
        .facts()
        .iter()
        .enumerate()
        .filter(|(_, f)| queue.is_none_or(|q| f.queues.contains(&q)))
        .filter_map(|(i, f)| column_of(f.escalated, f.mine, index.claimed(i)).map(|c| (i, c)))
        .collect()
}

/// The queue a link names: a number, else every queue.
fn queue_of(s: &str) -> Option<i32> {
    s.trim().parse().ok()
}

/// The board of `queue`.
#[must_use]
pub fn link(queue: Option<i32>) -> String {
    match queue {
        Some(n) => format!("{PATH}?queue={n}"),
        None => PATH.to_owned(),
    }
}

/// The board's query.
#[derive(Debug, Default, Deserialize)]
pub struct BoardQuery {
    /// One queue's id, or empty for every queue the member sees.
    #[serde(default)]
    pub queue: String,
}

/// One card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardView {
    /// Its id on the board: the case's key, or for a card done today
    /// `d:` and its report.
    pub key: String,
    /// What the card is called when a move is announced.
    pub label: String,
    /// Where it opens.
    pub open: String,
    /// The account's DID (shown as its handle).
    pub did: String,
    /// The account's avatar, or empty.
    pub avatar: String,
    /// The post's text, or what the case is.
    pub text: String,
    /// The main reason, short.
    pub reason: String,
    /// How long it has waited, or empty (done).
    pub age: String,
    /// A report is past its priority target.
    pub overdue: bool,
}

/// One column as the page shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnView {
    /// Its id.
    pub id: &'static str,
    /// Its heading.
    pub name: &'static str,
    /// Read-only (Done today): its cards have no handle.
    pub done: bool,
    /// Its cards.
    pub cards: Vec<CardView>,
    /// Its cases in all.
    pub total: u32,
    /// Cases past the cards shown.
    pub more: u32,
    /// What it says when it is empty.
    pub empty: &'static str,
}

/// What a card says when the post has no text to show.
fn card_text(s: &CaseSummary) -> String {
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

/// The card of `s` in column `c`.
fn card(s: &CaseSummary, c: Column, now: chrono::DateTime<Utc>) -> CardView {
    let done = c == Column::Done;
    CardView {
        key: if done {
            format!("d:{}", s.anchor_report)
        } else {
            s.key.to_param()
        },
        label: if s.author.name.is_empty() {
            s.account_did.clone()
        } else {
            s.author.name.clone()
        },
        open: if done {
            format!("{REPORTS_PATH}/{}", s.anchor_report)
        } else {
            CaseQuery {
                report: s.anchor_report.to_string(),
                ..CaseQuery::default()
            }
            .link()
        },
        did: s.account_did.clone(),
        avatar: s.author.avatar.clone(),
        text: card_text(s),
        reason: s.top_reason.clone(),
        age: if done {
            String::new()
        } else {
            age(s.oldest_at, now)
        },
        overdue: !done && s.overdue,
    }
}

/// The Board screen.
#[derive(Template)]
#[template(path = "work/board.html")]
pub struct BoardTemplate<'a> {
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
    /// The chosen queue's id, or empty.
    pub queue: String,
    /// The chosen queue's name, or empty.
    pub queue_name: String,
    /// The board over every queue.
    pub all_queues: String,
    /// The columns, left to right.
    pub columns: Vec<ColumnView>,
}

/// The board's own key.
fn keys() -> [KeyHelp; 1] {
    [KeyHelp {
        key: "Space",
        what: "On a card's handle: pick the card up; the arrow keys move it to another column and Space drops it there (Escape puts it back)".to_owned(),
    }]
}

/// `GET /ui/work/board`: the board (see the module docs).
pub async fn board(
    State(st): State<UiState>,
    headers: HeaderMap,
    Query(q): Query<BoardQuery>,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let queue = queue_of(&q.queue);
    let v = Viewer::from(&s);
    // A queue the member may not see is refused here, as on every list.
    let (done, done_total) = match closed_today(&st.pool, v, queue, CARDS).await {
        Ok(d) => d,
        Err(e) => return failed(e),
    };
    let index = match CaseIndex::gather(&st.pool, v).await {
        Ok(i) => i,
        Err(e) => return failed(e),
    };
    let placed = placed(&index, queue);
    let mut totals: HashMap<Column, u32> = HashMap::new();
    let mut which = Vec::new();
    let mut column_by_key: HashMap<CaseKey, Column> = HashMap::new();
    for &(i, c) in &placed {
        let n = totals.entry(c).or_default();
        if (*n as usize) < CARDS {
            which.push(i);
            if let Some(f) = index.facts().get(i) {
                column_by_key.insert(f.key.clone(), c);
            }
        }
        *n += 1;
    }
    let summaries = match index.summaries(&st.pool, v, &which).await {
        Ok(x) => x,
        Err(e) => return failed(e),
    };
    let posts = done
        .iter()
        .chain(&summaries)
        .filter_map(CaseSummary::text_post)
        .collect();
    if let Err(e) = log_rows(&st.pool, &s, posts).await {
        return failed(e);
    }
    let now = Utc::now();
    let columns = Column::ALL
        .into_iter()
        .map(|c| {
            let cards: Vec<CardView> = if c == Column::Done {
                done.iter().map(|d| card(d, c, now)).collect()
            } else {
                summaries
                    .iter()
                    .filter(|sm| column_by_key.get(&sm.key) == Some(&c))
                    .map(|sm| card(sm, c, now))
                    .collect()
            };
            let total = if c == Column::Done {
                done_total
            } else {
                totals.get(&c).copied().unwrap_or(0)
            };
            let shown = u32::try_from(cards.len()).unwrap_or(u32::MAX);
            ColumnView {
                id: c.id(),
                name: c.name(),
                done: c == Column::Done,
                more: total.saturating_sub(shown),
                total,
                cards,
                empty: c.empty(),
            }
        })
        .collect();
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
        &BoardTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            frame: Frame::new("board", false, None, &keys()),
            queue: queue.map(|n| n.to_string()).unwrap_or_default(),
            queue_name,
            all_queues: link(None),
            columns,
        },
    ))
}

/// A refused move, with why (a notice above the board when live).
fn refused(status: StatusCode, why: &str) -> Response {
    no_store(page(status, "refused", why))
}

/// Why the registry did not offer `a` on case `c` to a member holding
/// `role`, in plain words.
fn why_not(a: ActionId, c: &Case, role: Grants) -> &'static str {
    let claim = a == ActionId::Assign;
    let unclaim = a == ActionId::Unassign;
    if !role.has(Permission::CasesTriage) {
        return if claim {
            "Claiming a case needs the cases.triage permission, which your role doesn't have."
        } else if unclaim {
            "Ending a claim needs the cases.triage permission, which your role doesn't have."
        } else {
            "Escalating needs the cases.triage permission, which your role doesn't have."
        };
    }
    if !c.panel.open() {
        return "This labeler can't act on this case here. Open the case to see why.";
    }
    if claim {
        "This case can't be claimed here. Open it to see why."
    } else if unclaim {
        "Only your own claim on the case's main report can be ended here. Open the case to end another."
    } else {
        "This case can't be escalated here. Open it to see why."
    }
}

/// The registry's offers on case `c` for the member of `s`, each going on
/// to `return_to`: its anchor report's.
fn offers_of(s: &Session, c: &Case, return_to: &str) -> Vec<Offer> {
    let key = &c.summary.key;
    let Some(subject) = parse_shown(&key.subject, key.convo.as_deref()) else {
        return Vec::new();
    };
    let Some(anchor) = c.reports.iter().find(|r| r.id == c.summary.anchor_report) else {
        return Vec::new();
    };
    let ctx = CaseCtx {
        subject: &subject,
        me: &s.did,
        csrf: &s.csrf,
        report: Some(ReportCase {
            id: anchor.id,
            offers: Offers::of_status(&anchor.status),
            appeal: key.kind == CaseKind::Appeal,
            claimed_by: anchor.claimed_by.as_deref(),
        }),
        suggested: &[],
        reporter: None,
        return_to: Some(return_to),
    };
    let resolve = registry::resolve_card(&ctx, &c.panel, s.role);
    registry::offers(&ctx, &c.panel, s.role, resolve.as_ref())
}

/// `fields` as a form body.
fn form_body(fields: &[(String, String)]) -> Bytes {
    let mut body = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in fields {
        body.append_pair(k, v);
    }
    Bytes::from(body.finish())
}

/// Posts offer `o` (on report `id`) to the Classic handler it names: its
/// fields as the form body, through that handler's own checks.
async fn send(st: UiState, headers: HeaderMap, o: &Offer, id: i64) -> Response {
    let tail = match o.id {
        ActionId::Assign => "claim",
        ActionId::Unassign => "unclaim",
        ActionId::Escalate => "activity",
        _ => return refused(StatusCode::BAD_REQUEST, STALE_WORDS),
    };
    if o.path != format!("{REPORTS_PATH}/{id}/{tail}") {
        return refused(StatusCode::CONFLICT, STALE_WORDS);
    }
    let body = form_body(&o.fields);
    match o.id {
        ActionId::Assign => report::claim(State(st), headers, Path(id), body).await,
        ActionId::Unassign => report::unclaim(State(st), headers, Path(id), body).await,
        _ => report::activity(State(st), headers, Path(id), body).await,
    }
}

/// `POST /ui/work/board/move` (CSRF): the board as the member left it (the
/// reordering script's `item` and `item_group` fields, and `queue`). The one
/// card that changed column is moved, as the module docs say, through the
/// registry and the Classic handlers; anything else is refused and nothing
/// changes.
pub async fn move_card(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let (s, f) = match report::posted(&st, &headers, &body).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let queue = queue_of(f.get("queue"));
    let index = match CaseIndex::gather(&st.pool, Viewer::from(&s)).await {
        Ok(i) => i,
        Err(e) => return failed(e),
    };
    let current: HashMap<String, Column> = placed(&index, queue)
        .into_iter()
        .filter_map(|(i, c)| index.facts().get(i).map(|x| (x.key.to_param(), c)))
        .collect();
    drop(index);
    let (key, from, to) = match moved(&posted_cards(f.pairs()), &current) {
        Ok(m) => m,
        Err(why) => return refused(StatusCode::CONFLICT, why),
    };
    let action = match move_action(from, to) {
        Ok(a) => a,
        Err(why) => return refused(StatusCode::CONFLICT, why),
    };
    let Some(k) = CaseKey::parse(s.labeler_id, &key) else {
        return refused(StatusCode::CONFLICT, STALE_WORDS);
    };
    let case = match Case::load(&st.pool, &st.panel, &s, &k).await {
        Ok(Some(c)) => c,
        Ok(None) => return refused(StatusCode::CONFLICT, STALE_WORDS),
        Err(e) => return failed(e),
    };
    let offers = offers_of(&s, &case, &link(queue));
    let Some(o) = offers.into_iter().find(|o| o.id == action) else {
        return refused(StatusCode::FORBIDDEN, why_not(action, &case, s.role));
    };
    let id = case.summary.anchor_report;
    tracing::info!(event = "ui_board_move", case = %key, from = from.id(), to = to.id(), by = %s.did);
    send(st, headers, &o, id).await
}
