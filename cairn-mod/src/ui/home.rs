//! The home screen at `GET /ui`: what needs the member, at a glance.
//!
//! - **One sentence** answers "what needs me" ([`sentence`]): "4 reports
//!   need you, 1 is overdue."
//! - **Urgent work first**, set apart ([`urgent`]): overdue cases, then
//!   escalated cases the member holds, then the member's other claims.
//! - **Lanes** ([`lanes`]): the member's pinned queues on this labeler
//!   first, then Reports, Escalated and Appeals, each with its count and its
//!   first [`TOP`] cases. A lane links into the member's case layout
//!   (`/ui/work`), and a case to its own screen in that layout.
//! - **Pinned labelers** as count chips, each with a switch button (the
//!   switcher's own `POST /ui/labeler`).
//! - **The quiet line**: the status header condensed
//!   ([`StatusView::condense`]): one line while all is well, else only the
//!   problems.
//! - **Elsewhere**: links to the other moderation screens, leaving out the
//!   sections the team hides ([`MORE`]).
//!
//! `GET /ui/home/lanes` ([`LANES_PATH`]) is the screen's body alone, which
//! the screen refreshes every 60 seconds.
//!
//! What counts is the case model's ([`CaseIndex`]): only the cases the
//! member could open, strict-access queues and unseen labelers left out.
//! Nothing here decides a permission.

#[cfg(test)]
mod tests;

use askama::Template;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use sqlx::PgPool;

use super::case::{CaseFacts, CaseIndex, CaseKind, CaseSummary, Viewer, log_rows};
use super::prefs::{self, Layout, Prefs, Section, Viewport, Work};
use super::reports::{queue_label, queue_names};
use super::screens::failed;
use super::session::Session;
use super::status::StatusView;
use super::work::focus::CaseQuery;
use super::work::{WORK_PATH, chips};
use super::{UiState, no_store, render, signed_in};
use crate::auth::roles;
use crate::error::Error;
use crate::model::labeler::umbrae_gate;
use crate::model::queues::QueueAccess;

/// The screen's body alone, refreshed in place.
pub const LANES_PATH: &str = "/ui/home/lanes";
/// The cases a lane shows.
pub const TOP: usize = 3;
/// The urgent cases shown at most.
pub const URGENT: usize = 5;

/// The other screens the home screen links to, each with the section that
/// hides it.
pub const MORE: &[(&str, &str, Section)] = &[
    ("/ui/workspace", "Workspace", Section::Workspace),
    ("/ui/scheduled-actions", "Scheduled", Section::Scheduled),
    ("/ui/analytics", "Analytics", Section::Analytics),
];

/// "1 report" or "4 reports".
fn count_of(n: u32, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

/// The sentence that answers "what needs me": `reports` reports cases and
/// `appeals` appeals waiting, `overdue` of them past their target.
#[must_use]
pub fn sentence(reports: u32, appeals: u32, overdue: u32) -> String {
    let what = match (reports, appeals) {
        (0, 0) => return "Nothing needs you right now.".to_owned(),
        (r, 0) => count_of(r, "report", "reports"),
        (0, a) => count_of(a, "appeal", "appeals"),
        (r, a) => format!(
            "{} and {}",
            count_of(r, "report", "reports"),
            count_of(a, "appeal", "appeals")
        ),
    };
    let verb = if reports + appeals == 1 {
        "needs"
    } else {
        "need"
    };
    match overdue {
        0 => format!("{what} {verb} you."),
        1 => format!("{what} {verb} you, 1 is overdue."),
        n => format!("{what} {verb} you, {n} are overdue."),
    }
}

/// Why a case is urgent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// A report is past its priority target.
    Overdue,
    /// Escalated, and claimed by the member.
    EscalatedToYou,
    /// Claimed by the member.
    Yours,
}

impl Why {
    /// Its words.
    #[must_use]
    pub fn words(self) -> &'static str {
        match self {
            Self::Overdue => "Overdue",
            Self::EscalatedToYou => "Escalated to you",
            Self::Yours => "Yours",
        }
    }
}

/// The urgent cases of `facts` (indexes, each once), most urgent first:
/// every overdue case, then the escalated ones the member holds, then the
/// member's other claims; each group in list order.
#[must_use]
pub fn urgent(facts: &[CaseFacts]) -> Vec<(usize, Why)> {
    let mut out: Vec<(usize, Why)> = Vec::new();
    type Test = fn(&CaseFacts) -> bool;
    let tests: [(Why, Test); 3] = [
        (Why::Overdue, |f| f.overdue),
        (Why::EscalatedToYou, |f| f.escalated && f.mine),
        (Why::Yours, |f| f.mine),
    ];
    for (why, test) in tests {
        for (i, f) in facts.iter().enumerate() {
            if test(f) && !out.iter().any(|(j, _)| *j == i) {
                out.push((i, why));
            }
        }
    }
    out
}

/// Which lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaneKind {
    /// A queue the member pinned.
    Pinned(i32),
    /// Every reports case.
    Reports,
    /// Every escalated case.
    Escalated,
    /// Every appeal.
    Appeals,
}

impl LaneKind {
    /// Whether case `f` is in this lane.
    #[must_use]
    pub fn holds(self, f: &CaseFacts) -> bool {
        match self {
            Self::Pinned(q) => f.queues.contains(&q),
            Self::Reports => f.key.kind == CaseKind::Reports,
            Self::Escalated => f.escalated,
            Self::Appeals => f.key.kind == CaseKind::Appeal,
        }
    }

    /// Its element id and `data-lane`.
    #[must_use]
    pub fn key(self) -> String {
        match self {
            Self::Pinned(q) => format!("queue-{q}"),
            Self::Reports => "reports".to_owned(),
            Self::Escalated => "escalated".to_owned(),
            Self::Appeals => "appeals".to_owned(),
        }
    }

    /// Where it opens: the member's case layout, on its tab and queue.
    #[must_use]
    pub fn href(self) -> String {
        match self {
            Self::Pinned(q) => format!("{WORK_PATH}?queue={q}"),
            Self::Reports => WORK_PATH.to_owned(),
            Self::Escalated => format!("{WORK_PATH}?tab=escalated"),
            Self::Appeals => format!("{WORK_PATH}?tab=appeals"),
        }
    }

    /// What it says when empty.
    #[must_use]
    pub fn empty(self) -> &'static str {
        match self {
            Self::Pinned(_) => "Nothing is waiting here.",
            Self::Reports => "No reports are waiting.",
            Self::Escalated => "Nothing is escalated.",
            Self::Appeals => "No appeals are waiting.",
        }
    }
}

/// The lanes for `pinned` (the member's pinned queues here, in their
/// order), then Reports, Escalated and Appeals: each with its cases in
/// `facts` (indexes, in list order).
#[must_use]
pub fn lanes(facts: &[CaseFacts], pinned: &[i32]) -> Vec<(LaneKind, Vec<usize>)> {
    pinned
        .iter()
        .map(|q| LaneKind::Pinned(*q))
        .chain([LaneKind::Reports, LaneKind::Escalated, LaneKind::Appeals])
        .map(|k| {
            let hits = facts
                .iter()
                .enumerate()
                .filter(|(_, f)| k.holds(f))
                .map(|(i, _)| i)
                .collect();
            (k, hits)
        })
        .collect()
}

/// One case as a lane lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaseLine {
    /// The account's DID (shown as its handle).
    pub did: String,
    /// Its avatar, or empty.
    pub avatar: String,
    /// The post's text, or what the case is.
    pub text: String,
    /// The main reason, short.
    pub reason: String,
    /// How long it has waited.
    pub age: String,
    /// Why it is urgent, or empty.
    pub why: &'static str,
    /// Overdue.
    pub overdue: bool,
    /// Its own screen in the member's layout.
    pub href: String,
}

/// One lane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lane {
    /// Its element id.
    pub key: String,
    /// Its name.
    pub name: String,
    /// A pinned queue's.
    pub pinned: bool,
    /// Its cases in all.
    pub count: u32,
    /// The first [`TOP`].
    pub cases: Vec<CaseLine>,
    /// Cases past those shown.
    pub more: u32,
    /// Where it opens.
    pub href: String,
    /// What it says when empty.
    pub empty: &'static str,
}

/// A pinned labeler's chip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelerChip {
    /// Its id (the switch form's value).
    pub id: i64,
    /// Its name.
    pub name: String,
    /// The cases waiting there for the member.
    pub count: u32,
    /// The labeler selected now.
    pub current: bool,
}

/// The home screen's body.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Home {
    /// The one sentence.
    pub sentence: String,
    /// The urgent cases, most urgent first.
    pub urgent: Vec<CaseLine>,
    /// Urgent cases past those shown.
    pub urgent_more: u32,
    /// The pinned labelers.
    pub labelers: Vec<LabelerChip>,
    /// The lanes, pinned queues first.
    pub lanes: Vec<Lane>,
    /// The other screens' links: `(path, name)`.
    pub more: Vec<(&'static str, &'static str)>,
}

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// What a line says when the post has no text to show.
fn line_text(s: &CaseSummary) -> String {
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

/// Case `s`'s own screen in layout `w`: Classic's report screen, else the
/// case on its own.
#[must_use]
pub fn case_href(w: Work, s: &CaseSummary) -> String {
    if w == Work::Wide(Layout::Classic) {
        return format!("/ui/reports/{}", s.anchor_report);
    }
    CaseQuery {
        report: s.anchor_report.to_string(),
        ..CaseQuery::default()
    }
    .link()
}

fn line_of(w: Work, s: &CaseSummary, why: Option<Why>) -> CaseLine {
    CaseLine {
        did: s.account_did.clone(),
        avatar: s.author.avatar.clone(),
        text: line_text(s),
        reason: s.top_reason.clone(),
        age: chips(s, &[])
            .into_iter()
            .find(|c| c.class == "age")
            .map(|c| c.text)
            .unwrap_or_default(),
        why: why.map_or("", Why::words),
        overdue: s.overdue,
        href: case_href(w, s),
    }
}

/// The member's pinned queues on their labeler that they may see, in their
/// order, with their names.
async fn pinned_queues(
    pool: &PgPool,
    s: &Session,
    pins: &[prefs::Pin],
) -> Result<Vec<(i32, String)>, Error> {
    let access = QueueAccess::for_caller(pool, &s.did, s.role).await?;
    let ids: Vec<i32> = pins
        .iter()
        .filter(|p| p.labeler_id == s.labeler_id)
        .filter_map(|p| p.queue_id)
        .filter(|q| access.can_access(*q))
        .collect();
    let names = queue_names(pool, &ids).await?;
    Ok(ids
        .into_iter()
        .map(|q| (q, queue_label(&names, q)))
        .collect())
}

/// The member's pinned labelers they still hold a role on and see, each
/// with the cases waiting there for them (`here` on the selected one).
async fn pinned_labelers(
    pool: &PgPool,
    s: &Session,
    pins: &[prefs::Pin],
    here: u32,
) -> Result<Vec<LabelerChip>, Error> {
    let mut out = Vec::new();
    for p in pins.iter().filter(|p| p.queue_id.is_none()) {
        let mut conn = pool.acquire().await?;
        if !umbrae_gate::sees(&mut conn, &s.did, p.labeler_id).await? {
            continue;
        }
        let Some(role) = roles::grants_on(&mut conn, &s.did, p.labeler_id).await? else {
            continue;
        };
        let name: Option<String> = sqlx::query_scalar(
            "SELECT display_name FROM labeler WHERE id = $1 AND state <> 'deleted'",
        )
        .bind(p.labeler_id)
        .fetch_optional(&mut *conn)
        .await?;
        drop(conn);
        let Some(name) = name else { continue };
        let current = p.labeler_id == s.labeler_id;
        let waiting = if current {
            here
        } else {
            let v = Viewer {
                did: &s.did,
                role,
                labeler_id: p.labeler_id,
                umbrae: None,
                kryphocron: None,
            };
            count(CaseIndex::gather(pool, v).await?.facts().len())
        };
        out.push(LabelerChip {
            id: p.labeler_id,
            name,
            count: waiting,
            current,
        });
    }
    Ok(out)
}

impl Home {
    /// The home screen's body for `s`, its links into layout `w` and
    /// leaving out what `prefs` hides.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn gather(pool: &PgPool, s: &Session, w: Work, prefs: &Prefs) -> Result<Self, Error> {
        // Every layer's cases, or the one layer the menu's link under Home
        // asks for.
        let seen = super::layer::on(s, super::layer::asked_of_page());
        let v = Viewer::from(&seen);
        let index = CaseIndex::gather(pool, v).await?;
        let facts = index.facts();
        let pins = prefs::pins(pool, &s.did).await?;
        let queues = pinned_queues(pool, s, &pins).await?;
        let pinned: Vec<i32> = queues.iter().map(|(q, _)| *q).collect();
        let urgent = urgent(facts);
        let lanes = lanes(facts, &pinned);

        // Every case shown, summarized once.
        let mut shown: Vec<usize> = urgent.iter().take(URGENT).map(|(i, _)| *i).collect();
        for (_, hits) in &lanes {
            for &i in hits.iter().take(TOP) {
                if !shown.contains(&i) {
                    shown.push(i);
                }
            }
        }
        let summaries = index.summaries(pool, v, &shown).await?;
        let posts = summaries
            .iter()
            .filter_map(CaseSummary::text_post)
            .collect();
        log_rows(pool, s, posts).await?;
        let summary_of = |i: usize| {
            facts
                .get(i)
                .and_then(|f| summaries.iter().find(|s| s.key == f.key))
        };

        let reports = count(facts.iter().filter(|f| LaneKind::Reports.holds(f)).count());
        let appeals = count(facts.iter().filter(|f| LaneKind::Appeals.holds(f)).count());
        let overdue = count(facts.iter().filter(|f| f.overdue).count());
        let name_of = |k: LaneKind| match k {
            LaneKind::Pinned(q) => queues
                .iter()
                .find(|(id, _)| *id == q)
                .map_or_else(|| format!("#{q}"), |(_, n)| n.clone()),
            LaneKind::Reports => "Reports".to_owned(),
            LaneKind::Escalated => "Escalated".to_owned(),
            LaneKind::Appeals => "Appeals".to_owned(),
        };
        Ok(Self {
            sentence: sentence(reports, appeals, overdue),
            urgent: urgent
                .iter()
                .take(URGENT)
                .filter_map(|(i, why)| summary_of(*i).map(|sm| line_of(w, sm, Some(*why))))
                .collect(),
            urgent_more: count(urgent.len().saturating_sub(URGENT)),
            labelers: pinned_labelers(pool, s, &pins, count(facts.len())).await?,
            lanes: lanes
                .iter()
                .map(|(k, hits)| Lane {
                    key: k.key(),
                    name: name_of(*k),
                    pinned: matches!(k, LaneKind::Pinned(_)),
                    count: count(hits.len()),
                    cases: hits
                        .iter()
                        .take(TOP)
                        .filter_map(|i| summary_of(*i).map(|sm| line_of(w, sm, None)))
                        .collect(),
                    more: count(hits.len().saturating_sub(TOP)),
                    href: k.href(),
                    empty: k.empty(),
                })
                .collect(),
            more: MORE
                .iter()
                .filter(|(_, _, sec)| !prefs.hides(*sec))
                .map(|(p, n, _)| (*p, *n))
                .collect(),
        })
    }
}

/// The home screen.
#[derive(Template)]
#[template(path = "home.html")]
pub struct HomeTemplate<'a> {
    /// The header, condensed.
    pub status: &'a StatusView,
    /// The member.
    pub did: &'a str,
    /// Its role.
    pub role: &'a str,
    /// The CSRF token.
    pub csrf: &'a str,
    /// The body.
    pub home: &'a Home,
}

/// The screen's body alone ([`LANES_PATH`]).
#[derive(Template)]
#[template(path = "work/lanes.html")]
pub struct LanesTemplate<'a> {
    /// The CSRF token (the labeler switch forms).
    pub csrf: &'a str,
    /// The body.
    pub home: &'a Home,
}

/// The body for `s` on this request's device.
async fn body(st: &UiState, s: &Session, headers: &HeaderMap) -> Result<Home, Error> {
    let p = prefs::current();
    let w = p.work_layout(Viewport::of(headers), false);
    Home::gather(&st.pool, s, w, &p).await
}

/// `GET /ui` for a member whose landing is the home screen (the caller has
/// signed them in and sent the others on).
pub async fn page(st: &UiState, s: &Session, headers: &HeaderMap) -> Response {
    let home = match body(st, s, headers).await {
        Ok(h) => h,
        Err(e) => return failed(e),
    };
    let status = match StatusView::gather(&st.pool, &st.status).await {
        Ok(v) => v.condense(),
        Err(e) => return failed(e.into()),
    };
    no_store(render(
        StatusCode::OK,
        &HomeTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            home: &home,
        },
    ))
}

/// `GET /ui/home/lanes`: the body alone, for the refresh.
pub async fn lanes_partial(State(st): State<UiState>, headers: HeaderMap) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    match body(&st, &s, &headers).await {
        Ok(home) => no_store(render(
            StatusCode::OK,
            &LanesTemplate {
                csrf: &s.csrf,
                home: &home,
            },
        )),
        Err(e) => failed(e),
    }
}
