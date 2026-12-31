//! The Swipe rows layout: the case list at phone size, each row swiped.
//!
//! - **`GET /ui/work/rows?tab=&queue=`** ([`PATH`]): the Inbox's list
//!   ([`CaseQueue`]) as rows at phone size, with the same tabs (All, Mine,
//!   Escalated, Appeals): the account, the post's text, its main reason and
//!   its age. At most [`ROWS`] rows, as each row carries its own actions.
//! - **Swipes** on each row (the swipe script in row mode,
//!   [`super::stack::SCRIPT_PATH`]): left dismisses, right applies the first
//!   suggested label, a long swipe right assigns the case to the member. A
//!   direction does only what the registry offers on the case
//!   ([`registry::offers`], [`row_offers`]); one it doesn't offer does
//!   nothing and says why. With no Assign offered, a long swipe right is a
//!   right swipe.
//! - **The undo window.** A swiped row leaves the list at once, but its
//!   action's own form waits [`registry::SWIPE_UNDO`] behind an Undo toast
//!   before it is posted unchanged. Undo during the hold sends nothing and
//!   puts the row back. Once sent, Undo posts the action's undo
//!   ([`registry::ActionDef::reversible`]): re-opening a dismissed report,
//!   removing a label and re-opening its report, or ending the claim.
//! - **Buttons** for every swipe, folded under each row (`actions.html`):
//!   a press sends at once, and the list comes back without the case.
//! - **A tap** on a row opens its case on its own
//!   ([`super::focus::CASE_PATH`]).
//!
//! What a member may do on a row is the registry's; nothing here decides a
//! permission.

use askama::Template;
use axum::Router;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::get;
use serde::Deserialize;

use super::focus::{self, CaseQuery};
use super::inbox::TabLink;
use super::stack::{self, Swipe, why_not};
use super::{Actions, ActionsTemplate, Frame, Progress, chips};
use crate::auth::roles::Grants;
use crate::error::Error;
use crate::model::subject::Subject;
use crate::ui::actions::ActionPanel;
use crate::ui::case::{
    Case, CaseFilter, CaseKind, CaseQueue, CaseSummary, CaseTab, Viewer, log_rows,
};
use crate::ui::layer::signed_in;
use crate::ui::registry::{self, ActionId, CaseCtx, Offer, ReportCase};
use crate::ui::report::Offers;
use crate::ui::reports::{queue_label, queue_names};
use crate::ui::screens::failed;
use crate::ui::session::Session;
use crate::ui::status::StatusView;
use crate::ui::subject::parse_shown;
use crate::ui::{UiState, no_store, render};

#[cfg(test)]
mod tests;

/// Whether its screens exist. Only a built layout is offered; a member's
/// choice of one that is not built opens Classic.
pub const BUILT: bool = true;

/// The Swipe rows.
pub const PATH: &str = "/ui/work/rows";

/// The rows the list shows at most.
pub const ROWS: usize = 20;

/// The actions a row swipes, in its swipes' order: left, right, far right.
pub const SWIPED: [ActionId; 3] = [ActionId::Dismiss, ActionId::Label(1), ActionId::Assign];

/// Its routes, chained onto `r`.
pub fn routes(r: Router<UiState>) -> Router<UiState> {
    r.route(PATH, get(rows))
}

/// The rows' query.
#[derive(Debug, Default, Deserialize)]
pub struct RowsQuery {
    /// `mine`, `escalated`, `appeals`, or anything else for every case.
    #[serde(default)]
    pub tab: String,
    /// One queue's id, or empty for every queue the member sees.
    #[serde(default)]
    pub queue: String,
}

/// The rows of `tab` and `queue`.
#[must_use]
pub fn link(tab: CaseTab, queue: Option<i32>) -> String {
    let mut q = url::form_urlencoded::Serializer::new(String::new());
    if tab != CaseTab::All {
        q.append_pair("tab", tab.as_str());
    }
    if let Some(n) = queue {
        q.append_pair("queue", &n.to_string());
    }
    let q = q.finish();
    if q.is_empty() {
        PATH.to_owned()
    } else {
        format!("{PATH}?{q}")
    }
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
        href: link(t, queue),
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

/// What a row says when the post has no text to show.
fn row_text(s: &CaseSummary) -> String {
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

/// The value a label offer applies.
fn created(o: &Offer) -> Option<&str> {
    o.fields
        .iter()
        .find(|(k, _)| k == "create")
        .map(|(_, v)| v.as_str())
}

/// `actions.html` for `offers`, or empty for none.
fn rendered(offers: &[Offer]) -> String {
    if offers.is_empty() {
        return String::new();
    }
    ActionsTemplate {
        actions: &Actions::of(offers),
    }
    .render()
    .unwrap_or_default()
}

/// A row's actions: those of `offers` (the registry's on its case) that a
/// row swipes ([`SWIPED`]), in the registry's order, and nothing else.
#[must_use]
pub fn row_offers(offers: &[Offer]) -> Vec<Offer> {
    offers
        .iter()
        .filter(|o| SWIPED.contains(&o.id))
        .cloned()
        .collect()
}

/// The posts that undo `sent` once it has been sent: a dismissal's and a
/// label's as the Card stack's ([`stack::undo_offers`], from `closed`, the
/// offers once the report is closed); an assignment's is ending the claim
/// (from `claimed`, the offers once the member holds it).
#[must_use]
pub fn undo_of(sent: &Offer, closed: &[Offer], claimed: &[Offer]) -> Vec<Offer> {
    if sent.id == ActionId::Assign {
        return claimed
            .iter()
            .filter(|o| o.id == ActionId::Unassign)
            .take(1)
            .cloned()
            .collect();
    }
    stack::undo_offers(sent, closed)
}

/// A row's three swipes on case `c`, from `offers` (the row's,
/// [`row_offers`]), `closed` and `claimed` (for the undo, [`undo_of`]):
/// left, right and far (a long swipe right).
#[must_use]
pub fn swipes(
    offers: &[Offer],
    closed: &[Offer],
    claimed: &[Offer],
    labels_picked: bool,
    c: &Case,
    role: Grants,
) -> Vec<Swipe> {
    let find = |id: ActionId| offers.iter().find(|o| o.id == id);
    [
        ("left", "←", ActionId::Dismiss, "Dismiss"),
        ("right", "→", ActionId::Label(1), "Label"),
        ("far", "→→", ActionId::Assign, "Assign to me"),
    ]
    .into_iter()
    .map(|(dir, arrow, id, word)| match find(id) {
        Some(o) => Swipe {
            dir,
            arrow,
            action: o.id.name(),
            label: if o.id == ActionId::Label(1) {
                o.label.clone()
            } else {
                word.to_owned()
            },
            done: match (o.id, created(o)) {
                (ActionId::Dismiss, _) => "Dismissed".to_owned(),
                (ActionId::Assign, _) => "Assigned to you".to_owned(),
                (_, Some(v)) => format!("Labeled {v}"),
                _ => o.label.clone(),
            },
            why: String::new(),
            undo: rendered(&undo_of(o, closed, claimed)),
        },
        None => Swipe {
            dir,
            arrow,
            action: "",
            label: word.to_owned(),
            done: String::new(),
            why: match dir {
                "far" => String::new(),
                "right" if labels_picked => {
                    "No label is suggested for this case. Open it to pick one.".to_owned()
                }
                _ => why_not(dir, c, role),
            },
            undo: String::new(),
        },
    })
    .collect()
}

/// The registry's offers on `c` for `s`, each going on to `return_to`;
/// the same once its report is closed, and once `s` holds it (for the
/// undo).
async fn offers_of(
    st: &UiState,
    s: &Session,
    c: &Case,
    return_to: &str,
) -> Result<(Vec<Offer>, Vec<Offer>, Vec<Offer>), Error> {
    let key = &c.summary.key;
    let Some(subject) = parse_shown(&key.subject, key.convo.as_deref()) else {
        return Ok((Vec::new(), Vec::new(), Vec::new()));
    };
    let anchor = c.reports.iter().find(|r| r.id == c.summary.anchor_report);
    let suggested = match anchor {
        Some(r) => focus::suggested_labels(&st.pool, s.labeler_id, r.id).await?,
        None => Vec::new(),
    };
    let reporter = match anchor.and_then(|r| Subject::account(&r.reporter).ok()) {
        Some(acct) => {
            let mut conn = st.pool.acquire().await?;
            Some(ActionPanel::offer(&mut conn, s, &acct).await?)
        }
        None => None,
    };
    let appeal = key.kind == CaseKind::Appeal;
    let ctx = |status: Option<&str>, claimed_by| CaseCtx {
        subject: &subject,
        me: &s.did,
        csrf: &s.csrf,
        report: anchor.map(|r| ReportCase {
            id: r.id,
            offers: Offers::of_status(status.unwrap_or(&r.status)),
            appeal,
            claimed_by,
        }),
        suggested: &suggested,
        reporter: reporter.as_ref(),
        return_to: Some(return_to),
    };
    let held = anchor.and_then(|r| r.claimed_by.as_deref());
    let now = ctx(None, held);
    let card = registry::resolve_card(&now, &c.panel, s.role);
    let offers = registry::offers(&now, &c.panel, s.role, card.as_ref());
    let closed = registry::offers(&ctx(Some("closed"), None), &c.panel, s.role, None);
    let claimed = registry::offers(&ctx(None, Some(s.did.as_str())), &c.panel, s.role, None);
    Ok((offers, closed, claimed))
}

/// One row of the list.
#[derive(Debug, Clone)]
pub struct RowView {
    /// The case's key.
    pub key: String,
    /// The case on its own (a tap).
    pub open: String,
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
    /// Its swipes.
    pub swipes: Vec<Swipe>,
    /// Its actions (`actions.html`, [`row_offers`]).
    pub actions: String,
}

/// The Swipe rows screen.
#[derive(Template)]
#[template(path = "work/rows.html")]
pub struct RowsTemplate<'a> {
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
    pub rows: Vec<RowView>,
    /// Cases past the rows shown.
    pub more: u32,
    /// What an empty list says.
    pub empty: &'static str,
    /// How long a swiped action waits, in milliseconds.
    pub hold_ms: u128,
}

/// The row of case `c`, its actions going on to `return_to`.
async fn row_of(st: &UiState, s: &Session, c: &Case, return_to: &str) -> Result<RowView, Error> {
    let (offers, closed, claimed) = offers_of(st, s, c, return_to).await?;
    let picked = offers.iter().any(|o| o.id == ActionId::LabelPick);
    let mine = row_offers(&offers);
    let sm = &c.summary;
    Ok(RowView {
        key: sm.key.to_param(),
        open: CaseQuery {
            report: sm.anchor_report.to_string(),
            ..CaseQuery::default()
        }
        .link(),
        did: sm.account_did.clone(),
        avatar: sm.author.avatar.clone(),
        text: row_text(sm),
        reason: sm.top_reason.clone(),
        age: chips(sm, &[])
            .into_iter()
            .find(|c| c.class == "age")
            .map(|c| c.text)
            .unwrap_or_default(),
        overdue: sm.overdue,
        swipes: swipes(&mine, &closed, &claimed, picked, c, s.role),
        actions: rendered(&mine),
    })
}

/// `GET /ui/work/rows`: the list as swiped rows (see the module docs).
pub async fn rows(
    State(st): State<UiState>,
    headers: HeaderMap,
    Query(q): Query<RowsQuery>,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let tab = CaseTab::parse(&q.tab);
    let queue: Option<i32> = q.queue.trim().parse().ok();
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
    let here = link(tab, queue);
    let mut rows = Vec::new();
    // A row draws the case's excerpt alone, whatever its load read.
    let mut posts = Vec::new();
    for sm in &list.cases {
        let case = match Case::load(&st.pool, &st.panel, &s, &sm.key).await {
            Ok(c) => c,
            Err(e) => return failed(e),
        };
        // A case no longer the member's to see is left out.
        let Some(c) = case else { continue };
        posts.extend(c.summary.text_post());
        match row_of(&st, &s, &c, &here).await {
            Ok(r) => rows.push(r),
            Err(e) => return failed(e),
        }
    }
    if let Err(e) = log_rows(&st.pool, &s, posts).await {
        return failed(e);
    }
    let shown = u32::try_from(list.cases.len()).unwrap_or(u32::MAX);
    let more = list.remaining.saturating_sub(shown);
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
        &RowsTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            frame: Frame::new("rows", true, Some(Progress::of(&list)), &[]),
            tabs: tabs(tab, queue),
            queue_name,
            all_queues: link(tab, None),
            rows,
            more,
            empty: empty_words(tab),
            hold_ms: registry::SWIPE_UNDO.as_millis(),
        },
    ))
}
