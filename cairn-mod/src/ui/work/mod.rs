//! The case layouts: the screens a member works cases in, one per layout,
//! all under [`WORK_PATH`].
//!
//! - **`GET /ui/work`** ([`dispatch`]) sends the member to their own
//!   layout on this device ([`super::prefs::Prefs::work_layout`]): on a
//!   narrow screen their narrow layout (the Card stack unless they chose
//!   another, or `same`), else their wide one; `?force=wide` asks for the
//!   wide one there. A layout that is not built, or one the team hides, opens
//!   Classic, the Reports screen.
//! - **Each layout** is its own module ([`focus`], [`inbox`], [`board`],
//!   [`wall`], [`thread`], [`stack`], [`rows`], [`thumb`]) with its own
//!   templates under `templates/work/` and its own stylesheet
//!   (`static/work/<layout>.css`, [`super::assets::work_css_href`]). Its
//!   `BUILT` says whether it is offered ([`built`]); its `routes` are
//!   chained here.
//! - **What every layout shares:** the case view-model
//!   ([`super::case`]), the action registry ([`super::registry`]), the
//!   frame (`work/frame.html`: the case screens' page, with the progress
//!   bar, the shortcuts help and the keyboard script, [`keys`]) and the
//!   partials: `case_head.html` (who and why: the account and the chips,
//!   [`chips`]), `case_body.html` (the post, its media veiled, the ids
//!   folded away), `story.html` (the history in plain sentences),
//!   `progress.html`, `keys_help.html` ([`help`]) and `actions.html`.
//! - **Only `actions.html` renders actions**, and it renders exactly the
//!   offers it is given ([`Actions::of`]): no layout decides what a member
//!   may do. Each action is one element carrying `data-action`.
//!
//! A layout's page template extends `work/frame.html` and carries the
//! fields every screen does (`status`, `did`, `role`, `csrf`) plus `frame`
//! ([`Frame`]); it fills the `work` block. The case partials read the
//! case from `view` ([`CaseView`]) and `actions.html` from `actions`
//! ([`Actions`]): a layout keeps them as fields, or binds `view` in a
//! loop over a list's cases.

pub mod board;
pub mod focus;
pub mod inbox;
pub mod keys;
pub mod rows;
pub mod similar;
pub mod stack;
pub mod thread;
pub mod thumb;
pub mod wall;

#[cfg(test)]
mod tests;

use axum::Router;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
use axum::routing::get;
use chrono::{DateTime, Utc};
use serde::Deserialize;

use super::case::story::{StoryLine, for_how_long, short_reason};
use super::case::{Case, CaseQueue, CaseSummary};
use super::prefs::{self, Layout, NarrowLayout, Viewport, Work};
use super::preview::Preview;
use super::registry::{self, DEFS, Form, Method, Offer, Tier};
use super::{UiState, no_store, see_other, signed_in};

/// Where a member's case layout opens.
pub const WORK_PATH: &str = "/ui/work";

/// Whether any case layout is built. With none built, nothing of them is
/// offered: no menu item, no landing choice, no shortcuts switch.
pub const ANY_BUILT: bool = focus::BUILT
    || inbox::BUILT
    || board::BUILT
    || wall::BUILT
    || thread::BUILT
    || stack::BUILT
    || rows::BUILT
    || thumb::BUILT;

/// Whether layout `w`'s screens exist. Classic (and `same`, which is the
/// wide layout) always do.
#[must_use]
pub fn built(w: Work) -> bool {
    match w {
        Work::Wide(Layout::Classic) | Work::Narrow(NarrowLayout::Same) => true,
        Work::Wide(Layout::Focus) => focus::BUILT,
        Work::Wide(Layout::Inbox) => inbox::BUILT,
        Work::Wide(Layout::Board) => board::BUILT,
        Work::Wide(Layout::Wall) => wall::BUILT,
        Work::Wide(Layout::Thread) => thread::BUILT,
        Work::Narrow(NarrowLayout::Stack) => stack::BUILT,
        Work::Narrow(NarrowLayout::Rows) => rows::BUILT,
        Work::Narrow(NarrowLayout::Thumb) => thumb::BUILT,
    }
}

/// Whether the menu shows its Work item: when a layout is built.
#[must_use]
pub fn offered() -> bool {
    ANY_BUILT
}

/// The case layouts' routes, chained onto `r`: [`WORK_PATH`], the
/// shortcuts script, the layouts' stylesheets, then each layout's own.
pub fn routes(r: Router<UiState>) -> Router<UiState> {
    let r = r
        .route(WORK_PATH, get(dispatch))
        .route(keys::SCRIPT_PATH, get(keys::script))
        .route("/ui/static/work/{file}", get(super::assets::work_css));
    let r = focus::routes(r);
    let r = inbox::routes(r);
    let r = board::routes(r);
    let r = wall::routes(r);
    let r = thread::routes(r);
    let r = stack::routes(r);
    let r = rows::routes(r);
    thumb::routes(r)
}

/// `/ui/work`'s query: `force=wide` for the wide layout on a narrow
/// screen; `queue` and `tab` go on to the layout.
#[derive(Debug, Default, Deserialize)]
pub struct WorkQuery {
    /// `wide`: the wide layout, whatever the screen.
    #[serde(default)]
    pub force: String,
    /// The queue to open.
    pub queue: Option<String>,
    /// The tab to open.
    pub tab: Option<String>,
}

/// Where `/ui/work` sends a member whose layout here is `w`: Classic's
/// Reports screen as is; a case layout with the query's queue and tab.
#[must_use]
pub fn target(w: Work, q: &WorkQuery) -> String {
    let path = w.path();
    if !path.starts_with(WORK_PATH) {
        return path.to_owned();
    }
    let mut s = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in [("queue", &q.queue), ("tab", &q.tab)] {
        if let Some(v) = v.as_deref().filter(|v| !v.is_empty()) {
            s.append_pair(k, v);
        }
    }
    let query = s.finish();
    if query.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{query}")
    }
}

/// `GET /ui/work`: a `303` to the member's layout on this device
/// ([`target`]).
pub async fn dispatch(
    State(st): State<UiState>,
    headers: HeaderMap,
    Query(q): Query<WorkQuery>,
) -> Response {
    if let Err(r) = signed_in(&st.pool, &headers).await {
        return r;
    }
    let w = prefs::current().work_layout(Viewport::of(&headers), q.force == "wide");
    no_store(see_other(&target(w, &q)))
}

/// How far through the list the member is today.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Progress {
    /// Reports the member closed today in the list's queues.
    pub done: u32,
    /// Cases left in the list.
    pub remaining: u32,
}

impl Progress {
    /// A list's progress.
    #[must_use]
    pub fn of(q: &CaseQueue) -> Self {
        Self {
            done: q.done_today_by_me,
            remaining: q.remaining,
        }
    }

    /// Done and left together (the bar's length).
    #[must_use]
    pub fn total(&self) -> u32 {
        self.done.saturating_add(self.remaining)
    }
}

/// One line of the shortcuts help.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyHelp {
    /// The key, as written on the buttons.
    pub key: &'static str,
    /// What it does.
    pub what: String,
}

/// The shortcuts help: the suggested labels' number keys, each action's
/// key from the registry (one line per key: "d" dismisses a report and
/// keeps an appeal's decision), then the list and dialog keys, then
/// `extra`, a layout's own.
#[must_use]
pub fn help(extra: &[KeyHelp]) -> Vec<KeyHelp> {
    let mut out = vec![KeyHelp {
        key: "1 2 3",
        what: "Apply the first, second or third suggested label".to_owned(),
    }];
    for d in DEFS {
        let Some(key) = d.key else { continue };
        match out.iter_mut().find(|k| k.key == key) {
            Some(k) => {
                k.what.push_str(" / ");
                k.what.push_str(d.label);
            }
            None => out.push(KeyHelp {
                key,
                what: d.label.to_owned(),
            }),
        }
    }
    for (key, what) in [
        ("j k", "The next or previous case in a list"),
        ("?", "These shortcuts"),
        ("Esc", "Close an open form or this list"),
    ] {
        out.push(KeyHelp {
            key,
            what: what.to_owned(),
        });
    }
    out.extend(extra.iter().cloned());
    out
}

/// What the frame of a case screen shows besides the case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// The layout's name (`focus`, `stack`, …): its class and stylesheet.
    pub layout: &'static str,
    /// Its stylesheet's path, or empty.
    pub css: &'static str,
    /// A narrow-screen layout: the foot links to the wide one.
    pub narrow: bool,
    /// The progress bar, for a layout working through a list.
    pub progress: Option<Progress>,
    /// The shortcuts help ([`help`]).
    pub keys: Vec<KeyHelp>,
}

impl Frame {
    /// The frame of layout `layout`, with the layout's own keys `extra`.
    #[must_use]
    pub fn new(
        layout: &'static str,
        narrow: bool,
        progress: Option<Progress>,
        extra: &[KeyHelp],
    ) -> Self {
        Self {
            layout,
            css: super::assets::work_css_href(layout).unwrap_or_default(),
            narrow,
            progress,
            keys: help(extra),
        }
    }
}

/// A choice field of an action's short form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pick {
    /// The field's name.
    pub name: &'static str,
    /// Its label.
    pub legend: &'static str,
    /// Several may be ticked (checkboxes, else one select).
    pub many: bool,
    /// One must be picked.
    pub required: bool,
    /// The first, empty option's words, or empty for none.
    pub blank: &'static str,
    /// The values offered, each with its words.
    pub options: Vec<(String, String)>,
}

/// A text field of an action's short form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TextField {
    /// The field's name.
    pub name: &'static str,
    /// Its label.
    pub label: &'static str,
    /// Several lines (a textarea).
    pub long: bool,
}

/// One action as `actions.html` renders it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionView {
    /// `data-action`: the action's name ([`registry::ActionId::name`]).
    pub name: &'static str,
    /// The button's words.
    pub label: String,
    /// The short form's submit button's words.
    pub submit: String,
    /// The key, or empty.
    pub key: &'static str,
    /// `direct` (one press posts), `fields` (opens a short form) or `nav`
    /// (a link).
    pub form: &'static str,
    /// Its tier's name: `primary`, `more` or `case`.
    pub tier: &'static str,
    /// The first of its tier (the tier's row opens before it).
    pub starts: bool,
    /// The last of its tier (the row closes after it).
    pub ends: bool,
    /// Where it posts or links.
    pub path: String,
    /// Its fixed fields (hidden inputs).
    pub fields: Vec<(String, String)>,
    /// The short form's choices.
    pub picks: Vec<Pick>,
    /// The short form's text fields.
    pub texts: Vec<TextField>,
    /// What the short form says before its submit, behind a required
    /// confirmation (a divert's, a revocation's); empty for the others.
    pub confirm: Vec<String>,
    /// The words beside that confirmation's checkbox, the offer's own.
    pub confirm_check: &'static str,
    /// Destructive.
    pub danger: bool,
    /// A link to the next case of the same layout: swapped in, no load.
    pub swap: bool,
}

/// The actions of one case, as `actions.html` renders them: the offers it
/// is given, each once, by tier, and nothing else.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Actions {
    /// Every action, primary first, then the "more" row, then the full
    /// case's.
    pub list: Vec<ActionView>,
}

/// `actions.html` on its own (a layout includes it with `actions` in
/// scope).
#[derive(askama::Template)]
#[template(path = "work/actions.html")]
pub struct ActionsTemplate<'a> {
    /// The actions.
    pub actions: &'a Actions,
}

const fn tier_name(t: Tier) -> &'static str {
    match t {
        Tier::Primary => "primary",
        Tier::More => "more",
        Tier::Case => "case",
    }
}

const fn tier_rank(t: Tier) -> u8 {
    match t {
        Tier::Primary => 0,
        Tier::More => 1,
        Tier::Case => 2,
    }
}

/// A choice value's words.
fn choice_label(name: &str, value: &str) -> String {
    match (name, value) {
        ("outcome", "post_removed") => "Remove the post".to_owned(),
        ("outcome", "account_suspended") => "Suspend the account".to_owned(),
        ("outcome", "account_takedown") => "Take the account down".to_owned(),
        ("duration" | "suspend_duration", "0") => "Permanent".to_owned(),
        ("duration" | "suspend_duration", h) => h.parse::<i32>().map_or_else(
            |_| h.to_owned(),
            |h| for_how_long(Some(h)).trim_start_matches("for ").to_owned(),
        ),
        (_, v) => v.to_owned(),
    }
}

/// The choice fields of `o`, by field name in the order they first come.
fn picks(o: &Offer) -> Vec<Pick> {
    let mut out: Vec<Pick> = Vec::new();
    for (name, value) in &o.choices {
        let opt = (value.clone(), choice_label(name, value));
        if let Some(p) = out.iter_mut().find(|p| p.name == *name) {
            p.options.push(opt);
            continue;
        }
        let (legend, many, required, blank) = match *name {
            "create" => ("Labels", true, false, ""),
            "outcome" => ("What to do", false, false, ""),
            "suspend_duration" => ("Suspension length", false, false, ""),
            "policy" => ("Policy", false, true, "pick one"),
            "severity" => ("Severity (sets the strikes)", false, false, "none"),
            // A permanent mute is picked, never the form's first choice.
            "duration" if o.id == registry::ActionId::MuteReporter => {
                ("Duration", false, true, "pick one")
            }
            "duration" => ("Duration", false, false, ""),
            "status" => ("Status", false, true, "pick one"),
            "access" => ("Access", false, false, "leave unset"),
            other => (other, false, false, ""),
        };
        out.push(Pick {
            name,
            legend,
            many,
            required,
            blank,
            options: vec![opt],
        });
    }
    out
}

/// The text fields `o`'s short form has, as the Classic form for the same
/// handler names them.
fn texts(o: &Offer) -> Vec<TextField> {
    use registry::ActionId as A;
    const COMMENT: TextField = TextField {
        name: "comment",
        label: "Comment (optional)",
        long: true,
    };
    match o.id {
        A::Comment if o.path.ends_with("/activity") => vec![TextField {
            name: "internal_note",
            label: "Note",
            long: true,
        }],
        // The revocation's event requires its comment.
        A::Comment | A::RevokeCredentials => vec![TextField {
            label: "Comment",
            ..COMMENT
        }],
        A::Tag => vec![
            TextField {
                name: "add",
                label: "Add tags",
                long: false,
            },
            COMMENT,
        ],
        A::LabelPick
        | A::Takedown
        | A::ReverseTakedown
        | A::Mute
        | A::MuteReporter
        | A::AppealReverse
        | A::Divert => vec![COMMENT],
        // The lexicon requires the comment of both.
        A::AgeOverride | A::AgePurge => vec![TextField {
            label: "Comment (required)",
            ..COMMENT
        }],
        A::Label(_)
        | A::Dismiss
        | A::Escalate
        | A::Assign
        | A::Unassign
        | A::Reopen
        | A::AppealKeep
        | A::Skip
        | A::Open => Vec::new(),
    }
}

impl Actions {
    /// The actions of `offers` (a case's [`registry::offers`]), each once,
    /// grouped by tier in their given order.
    #[must_use]
    pub fn of(offers: &[Offer]) -> Self {
        let mut sorted: Vec<&Offer> = offers.iter().collect();
        sorted.sort_by_key(|o| tier_rank(o.tier));
        let mut list: Vec<ActionView> = sorted
            .iter()
            .map(|o| {
                let form = if o.method == Method::Get {
                    "nav"
                } else if o.def.form == Form::Fields {
                    "fields"
                } else {
                    "direct"
                };
                ActionView {
                    name: o.id.name(),
                    label: o.label.clone(),
                    submit: o.label.trim_end_matches('…').to_owned(),
                    key: o.key.unwrap_or_default(),
                    form,
                    tier: tier_name(o.tier),
                    starts: false,
                    ends: false,
                    path: o.path.clone(),
                    fields: o.fields.clone(),
                    picks: if form == "fields" {
                        picks(o)
                    } else {
                        Vec::new()
                    },
                    texts: if form == "fields" {
                        texts(o)
                    } else {
                        Vec::new()
                    },
                    confirm: o.confirm.clone(),
                    confirm_check: o.confirm_check,
                    danger: o.def.danger,
                    swap: o.method == Method::Get && registry::is_work(&o.path),
                }
            })
            .collect();
        let tiers: Vec<&str> = list.iter().map(|a| a.tier).collect();
        for (i, a) in list.iter_mut().enumerate() {
            a.starts = i == 0 || tiers[i - 1] != a.tier;
            a.ends = tiers.get(i + 1) != Some(&a.tier);
        }
        Self { list }
    }
}

/// What the case partials read (`case_head.html`, `case_body.html`,
/// `story.html`): a full case's, or a list row's summary alone.
#[derive(Debug, Clone, Copy)]
pub struct CaseView<'a> {
    /// The summary.
    pub s: &'a CaseSummary,
    /// The labels in force (none for a summary alone).
    pub labels: &'a [String],
    /// The Post card, or `None`: the summary's excerpt and media instead.
    pub post: Option<&'a Preview>,
    /// The history (none for a summary alone).
    pub story: &'a [StoryLine],
}

impl<'a> CaseView<'a> {
    /// A full case's view.
    #[must_use]
    pub fn of(c: &'a Case) -> Self {
        Self {
            s: &c.summary,
            labels: &c.labels_in_force,
            post: c.post.as_ref(),
            story: &c.story,
        }
    }

    /// A list row's view: its summary alone.
    #[must_use]
    pub fn summary(s: &'a CaseSummary) -> Self {
        Self {
            s,
            labels: &[],
            post: None,
            story: &[],
        }
    }
}

/// One chip of a case's head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chip {
    /// Its kind, as a class (`reason`, `overdue`, `label`, …).
    pub class: &'static str,
    /// Its words.
    pub text: String,
}

/// "5 min", "3 h", "2 days": how long ago `t` was.
fn age(t: DateTime<Utc>, now: DateTime<Utc>) -> String {
    let m = (now - t).num_minutes().max(0);
    if m < 60 {
        format!("{m} min")
    } else if m < 48 * 60 {
        format!("{} h", m / 60)
    } else {
        format!("{} days", m / (24 * 60))
    }
}

fn plural(n: impl Into<i64>, one: &str, many: &str) -> String {
    let n = n.into();
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

/// The chips of a case's head (`case_head.html`): overdue first, then the
/// `no-action` tag, the reports and their reasons, the account's strikes, the labels in force
/// (`labels`), its state, who holds it, and its age.
#[must_use]
pub fn chips(s: &CaseSummary, labels: &[String]) -> Vec<Chip> {
    chips_at(s, labels, Utc::now())
}

/// [`chips`] at `now`.
#[must_use]
pub fn chips_at(s: &CaseSummary, labels: &[String], now: DateTime<Utc>) -> Vec<Chip> {
    let chip = |class, text: String| Chip { class, text };
    let mut out = Vec::new();
    if s.overdue {
        out.push(chip("overdue", "Overdue".to_owned()));
    }
    if s.no_action {
        out.push(chip("no-action", "Tagged no-action".to_owned()));
    }
    if !s.layer.is_empty() {
        out.push(chip("layer", s.layer.to_owned()));
    }
    let mut reports = plural(s.report_count, "report", "reports");
    if s.reporter_count > 1 && s.reporter_count != s.report_count {
        reports.push_str(&format!(
            " from {}",
            plural(s.reporter_count, "account", "accounts")
        ));
    }
    out.push(chip("reports", reports));
    for (reason, n) in &s.reasons {
        let mut text = short_reason(reason);
        if *n > 1 {
            text.push_str(&format!(" ×{n}"));
        }
        out.push(chip("reason", text));
    }
    if s.strikes_total > 0 {
        let mut text = plural(s.strikes_total, "prior strike", "prior strikes");
        if s.strikes_active > 0 && s.strikes_active < s.strikes_total {
            text.push_str(&format!(" ({} active)", s.strikes_active));
        }
        out.push(chip("strikes", text));
    }
    for l in labels {
        out.push(chip("label", l.clone()));
    }
    if s.takendown {
        out.push(chip("state", "Taken down".to_owned()));
    }
    if s.muted {
        out.push(chip("state", "Muted".to_owned()));
    }
    if let Some(by) = &s.claimed_by {
        out.push(chip("claimed", format!("Claimed by {by}")));
    }
    if !s.viewers.is_empty() {
        out.push(chip(
            "viewing",
            format!("Also open for {}", s.viewers.join(", ")),
        ));
    }
    out.push(chip("age", age(s.oldest_at, now)));
    out
}
