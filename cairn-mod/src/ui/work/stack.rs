//! The Card stack layout, the narrow-screen default: one case as a card,
//! swiped.
//!
//! - **`GET /ui/work/stack?queue=&tab=&after=&at=&skip=`** ([`PATH`]): the
//!   list's first case as a card (who and why, the post with its media
//!   veiled), the next two peeking out behind it. The list is Focus's
//!   ([`super::focus::FocusQuery`]): `after` the case just worked, `at` a case
//!   to show first while it is open, `skip` the cases set aside; another
//!   member's viewer claim leaves a case out. A tap on the card opens the
//!   case on its own (`/ui/work/case?report=`).
//! - **Swipes** ([`Swipe`]): left dismisses, right applies the first
//!   suggested label (or opens the label pick when there is none), up
//!   escalates. A direction does only what the registry offers on the case
//!   ([`registry::offers`]); one it doesn't offer does nothing, and the card
//!   says why ([`why_not`]).
//! - **The undo window.** A swiped one-press action is not sent at once:
//!   the script ([`SCRIPT_PATH`]) takes the case off the card (the list
//!   without it, `skip`, a `GET` that writes nothing) and holds the
//!   action's own form for [`registry::SWIPE_UNDO`] behind an Undo toast,
//!   then posts it unchanged. Undo during the hold sends nothing and brings
//!   the case back (`at`). Once sent, Undo posts the action's undo
//!   ([`registry::ActionDef::reversible`]): re-opening a dismissed report,
//!   or removing a label and re-opening its report ([`undo_offers`]).
//! - **Buttons** for every action, the swiped ones included, are
//!   `actions.html`'s, as in every layout: a press sends at once and the
//!   next case swaps in, as in Focus.
//!
//! The swipe script also has a row mode, for lists whose rows swipe.

use askama::Template;
use axum::Router;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;

use super::focus::{self, CaseQuery, FocusQuery};
use super::{Actions, ActionsTemplate, CaseView, Frame, Progress};
use crate::auth::roles::{Grants, Permission};
use crate::error::Error;
use crate::model::events::EventType;
use crate::model::subject::Subject;
use crate::ui::actions::{ACTION_PATH, ActionPanel};
use crate::ui::case::{Case, CaseKey, CaseKind, CaseSummary, Viewer};
use crate::ui::layer::signed_in;
use crate::ui::registry::{self, ActionId, CaseCtx, Method, Offer, ReportCase, Tier, Undo};
use crate::ui::report::Offers;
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

/// The Card stack.
pub const PATH: &str = "/ui/work/stack";

/// Where cairn serves the swipe script.
pub const SCRIPT_PATH: &str = "/ui/static/swipe-2.js";
/// Its subresource-integrity hash (`work/stack.html` carries the same
/// string).
pub const SCRIPT_INTEGRITY: &str =
    "sha384-jjbFje1Mj/jl1tkeXmRMq28xHH8aBsVESrXMqPEGJ/kVIPSoxCfZYboC41mBvwgt";
/// `cairn-mod/static/swipe-2.js`.
pub static SCRIPT: &[u8] = include_bytes!("../../../static/swipe-2.js");

/// The cases peeking out behind the card.
pub const PEEK: usize = 2;

/// Its routes, chained onto `r`.
pub fn routes(r: Router<UiState>) -> Router<UiState> {
    r.route(PATH, get(stack)).route(SCRIPT_PATH, get(script))
}

/// `GET /ui/static/swipe-2.js`: versioned, so cacheable.
pub async fn script() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, crate::ui::assets::IMMUTABLE),
        ],
        SCRIPT,
    )
        .into_response()
}

/// A link to the stack: Focus's list query on this layout's path.
#[must_use]
pub fn link(q: &FocusQuery, skip: &[String], after: Option<&str>, at: Option<&str>) -> String {
    let l = q.link(skip, after, at);
    match l.strip_prefix(focus::FOCUS_PATH) {
        Some(rest) => format!("{PATH}{rest}"),
        None => PATH.to_owned(),
    }
}

/// One swipe direction of the card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Swipe {
    /// `left`, `right` or `up`.
    pub dir: &'static str,
    /// Its arrow, for the hint line.
    pub arrow: &'static str,
    /// The `data-action` of the offered action it does, or empty: none.
    pub action: &'static str,
    /// What the label says while dragging ("Dismiss", "Label: spam").
    pub label: String,
    /// What the toast says once it lands ("Dismissed").
    pub done: String,
    /// Why it does nothing, when nothing is offered.
    pub why: String,
    /// The forms that undo it once sent (`actions.html`), or empty.
    pub undo: String,
}

/// Why the swipe `dir` (`left`, `right`, `up`) does nothing on case `c`
/// for a member holding `role`: the reason the registry left its action
/// out, in plain words.
#[must_use]
pub fn why_not(dir: &str, c: &Case, role: Grants) -> String {
    let triage = role.has(Permission::CasesTriage);
    let appeal = c.summary.key.kind == CaseKind::Appeal;
    let escalated = c
        .reports
        .iter()
        .find(|r| r.id == c.summary.anchor_report)
        .is_some_and(|r| r.status == "escalated");
    let why = if !c.panel.open() {
        "This labeler can't act on this case here. Open the case to see why."
    } else {
        match dir {
            "left" if appeal => {
                "An appeal isn't dismissed. Open it to keep or reverse the decision."
            }
            "left" if !triage => {
                "Dismissing needs the cases.triage permission, which your role doesn't have."
            }
            "left" => "This case can't be dismissed here. Open it to decide.",
            "right" if appeal => {
                "An appeal isn't labeled. Open it to keep or reverse the decision."
            }
            "right" if !c.panel.can_label => "Your role can't apply labels on this labeler.",
            "right" => "No label can be applied to this case.",
            "up" if !triage => {
                "Escalating needs the cases.triage permission, which your role doesn't have."
            }
            "up" if escalated => "This case is already escalated.",
            _ => "This case can't be escalated here.",
        }
    };
    why.to_owned()
}

/// The value a label offer applies.
fn created(o: &Offer) -> Option<&str> {
    o.fields
        .iter()
        .find(|(k, _)| k == "create")
        .map(|(_, v)| v.as_str())
}

/// The subject action form's removal of the label `label` applied: the
/// same subject and record version, `negate` for `create`. Only made from
/// a label offer the registry gave.
fn negate_of(label: &Offer) -> Option<Offer> {
    let value = created(label)?;
    let mut fields: Vec<(String, String)> = label
        .fields
        .iter()
        .filter(|(k, _)| ["csrf", "return_to", "subject", "convo", "cid"].contains(&k.as_str()))
        .cloned()
        .collect();
    fields.push(("action".to_owned(), EventType::Label.action().to_owned()));
    fields.push(("negate".to_owned(), value.to_owned()));
    Some(Offer {
        label: format!("Remove the label {value}"),
        key: None,
        tier: Tier::Case,
        method: Method::Post,
        path: ACTION_PATH.to_owned(),
        fields,
        choices: Vec::new(),
        ..label.clone()
    })
}

/// The posts that undo `sent` once it has been sent, by its
/// [`registry::ActionDef::reversible`]: a dismissal re-opens the report and
/// a label is removed and its report re-opened, each from the offers on the
/// decided case (`closed`, the registry's offers once the report is
/// closed); anything else has none here.
#[must_use]
pub fn undo_offers(sent: &Offer, closed: &[Offer]) -> Vec<Offer> {
    let reopen = closed.iter().find(|o| o.id == ActionId::Reopen).cloned();
    match sent.def.reversible {
        Some(Undo::Reopen) => reopen.into_iter().collect(),
        Some(Undo::Negate) if sent.method == Method::Post && created(sent).is_some() => {
            negate_of(sent).into_iter().chain(reopen).collect()
        }
        Some(
            Undo::Negate
            | Undo::Unassign
            | Undo::Assign
            | Undo::Unmute
            | Undo::UnmuteReporter
            | Undo::Untag
            | Undo::MovesOn
            | Undo::Stays,
        )
        | None => Vec::new(),
    }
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

/// The card's three swipes on case `c`, from `offers` (the registry's on
/// it) and `closed` (its offers once decided, for the undo).
#[must_use]
pub fn swipes(offers: &[Offer], closed: &[Offer], c: &Case, role: Grants) -> Vec<Swipe> {
    let find = |id: ActionId| offers.iter().find(|o| o.id == id);
    let right = find(ActionId::Label(1)).or_else(|| find(ActionId::LabelPick));
    [
        ("left", "←", find(ActionId::Dismiss), "Dismiss"),
        ("right", "→", right, "Label"),
        ("up", "↑", find(ActionId::Escalate), "Escalate"),
    ]
    .into_iter()
    .map(|(dir, arrow, offer, word)| match offer {
        Some(o) => {
            let held = o.def.form == registry::Form::Direct;
            let done = match (o.id, created(o)) {
                (ActionId::Dismiss, _) => "Dismissed".to_owned(),
                (ActionId::Escalate, _) => "Escalated".to_owned(),
                (_, Some(v)) => format!("Labeled {v}"),
                _ => o.label.trim_end_matches('…').to_owned(),
            };
            Swipe {
                dir,
                arrow,
                action: o.id.name(),
                label: if o.id == ActionId::Dismiss {
                    word.to_owned()
                } else {
                    o.label.clone()
                },
                done,
                why: String::new(),
                undo: if held {
                    rendered(&undo_offers(o, closed))
                } else {
                    String::new()
                },
            }
        }
        None => Swipe {
            dir,
            arrow,
            action: "",
            label: word.to_owned(),
            done: String::new(),
            why: why_not(dir, c, role),
            undo: String::new(),
        },
    })
    .collect()
}

/// The registry's offers on `c` for `s`, each going on to `return_to`, and
/// the same once its report is closed (for the undo, going on to `back`).
async fn offers_of(
    st: &UiState,
    s: &Session,
    c: &Case,
    return_to: &str,
    back: &str,
) -> Result<(Vec<Offer>, Vec<Offer>), Error> {
    let key = &c.summary.key;
    let Some(subject) = parse_shown(&key.subject, key.convo.as_deref()) else {
        return Ok((Vec::new(), Vec::new()));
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
    let ctx = |status: Option<&str>, to| CaseCtx {
        subject: &subject,
        me: &s.did,
        csrf: &s.csrf,
        report: anchor.map(|r| ReportCase {
            id: r.id,
            offers: Offers::of_status(status.unwrap_or(&r.status)),
            appeal,
            claimed_by: if status.is_some() {
                None
            } else {
                r.claimed_by.as_deref()
            },
        }),
        suggested: &suggested,
        reporter: reporter.as_ref(),
        return_to: Some(to),
    };
    let now = ctx(None, return_to);
    let card = registry::resolve_card(&now, &c.panel, s.role);
    let offers = registry::offers(&now, &c.panel, s.role, card.as_ref());
    let decided = ctx(Some("closed"), back);
    let closed = registry::offers(&decided, &c.panel, s.role, None);
    Ok((offers, closed))
}

/// The Card stack screen.
#[derive(Template)]
#[template(path = "work/stack.html")]
pub struct StackTemplate<'a> {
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
    /// The case on the card, or `None`: the empty state.
    pub current: Option<CaseView<'a>>,
    /// The report the viewer claim is made on.
    pub anchor: i64,
    /// The cases peeking out behind it.
    pub peek: Vec<CaseView<'a>>,
    /// Its swipes.
    pub swipes: Vec<Swipe>,
    /// Its actions.
    pub actions: Actions,
    /// How long a swiped action waits, in milliseconds.
    pub hold_ms: u128,
    /// The case on its own (a tap).
    pub open: String,
    /// The list without the case (where a swipe goes).
    pub away: String,
    /// The list with the case first (an undo during the hold).
    pub back: String,
    /// The empty state's words.
    pub empty: String,
}

/// Everything one stack screen shows, before it is rendered.
struct Shown {
    case: Option<Case>,
    peek: Vec<CaseSummary>,
    progress: Progress,
    actions: Actions,
    swipes: Vec<Swipe>,
    away: String,
    back: String,
    empty: String,
}

/// The stack of list `q` for `s`.
async fn shown(st: &UiState, s: &Session, q: &FocusQuery) -> Result<Shown, Error> {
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
    let (current, peek, scan) = match current {
        Some(c) => {
            let here = c.summary.key.to_param();
            let scan =
                focus::scan_list(pool, v, &base, Some(here.clone()), PEEK, Some(&here)).await?;
            let peek = scan.found.clone();
            (Some(c), peek, scan)
        }
        None => {
            let after = Some(q.after.clone()).filter(|a| !a.is_empty());
            let scan = focus::scan_list(pool, v, &base, after, PEEK + 1, None).await?;
            let mut found = scan.found.iter();
            let mut current = None;
            for c in found.by_ref() {
                if let Some(case) = Case::load(pool, &st.panel, s, &c.key).await? {
                    current = Some(case);
                    break;
                }
            }
            let peek = if current.is_some() {
                found.take(PEEK).cloned().collect()
            } else {
                Vec::new()
            };
            (current, peek, scan)
        }
    };
    let mut shown = Shown {
        case: None,
        peek,
        progress: scan.progress,
        actions: Actions::default(),
        swipes: Vec::new(),
        away: link(q, &q.skip, None, None),
        back: link(q, &q.skip, None, None),
        empty: if q.worked_through(scan.progress) {
            focus::WORKED_THROUGH.to_owned()
        } else {
            focus::empty_words(scan.progress, scan.taken)
        },
    };
    if let Some(c) = current {
        let here = c.summary.key.to_param();
        let return_to = link(&q.worked(&here), &q.skip, Some(&here), None);
        let mut skipped = q.skip.clone();
        skipped.push(here.clone());
        shown.away = link(q, &skipped, None, None);
        shown.back = link(q, &q.skip, None, Some(&here));
        let (mut offers, closed) = offers_of(st, s, &c, &return_to, &shown.back).await?;
        for o in offers.iter_mut().filter(|o| o.id == ActionId::Skip) {
            o.path.clone_from(&shown.away);
        }
        shown.swipes = swipes(&offers, &closed, &c, s.role);
        shown.actions = Actions::of(&offers);
        shown.case = Some(c);
    }
    Ok(shown)
}

/// `GET /ui/work/stack`: the list's next case as a card ([`FocusQuery`]).
pub async fn stack(
    State(st): State<UiState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let q = FocusQuery::parse(raw.as_deref());
    let shown = match shown(&st, &s, &q).await {
        Ok(x) => x,
        Err(e) => return failed(e),
    };
    let status = match StatusView::gather(&st.pool, &st.status).await {
        Ok(v) => v,
        Err(e) => return failed(e.into()),
    };
    if let Some(c) = &shown.case
        && let Err(e) = c.log(&st.pool, &s, false).await
    {
        return failed(e);
    }
    let anchor = shown.case.as_ref().map_or(0, |c| c.summary.anchor_report);
    let open = CaseQuery {
        report: anchor.to_string(),
        ..CaseQuery::default()
    }
    .link();
    let t = StackTemplate {
        status: &status,
        did: &s.did,
        role: s.role.as_str(),
        csrf: &s.csrf,
        frame: Frame::new("stack", true, Some(shown.progress), &[]),
        current: shown.case.as_ref().map(CaseView::of),
        anchor,
        peek: shown.peek.iter().map(CaseView::summary).collect(),
        swipes: shown.swipes.clone(),
        actions: shown.actions.clone(),
        hold_ms: registry::SWIPE_UNDO.as_millis(),
        open,
        away: shown.away.clone(),
        back: shown.back.clone(),
        empty: shown.empty.clone(),
    };
    no_store(render(StatusCode::OK, &t))
}
