//! The Activity screen (`GET /ui/activity`, with `cases.view`): the selected
//! labeler's moderation events, newest first, so that an action a team
//! member takes from a client shows up here without anyone looking its
//! subject up. It is also the labeler's event log (it replaced the Events
//! screen).
//!
//! - **What it lists.** The team's actions: every action but
//!   `modEventReport` and the hosting events, on every layer of the labeler: public, its
//!   kryphocron identity's and its Umbrae layer's, read together as Home,
//!   Reports and Queue read them ([`super::layer`]), each card marked with
//!   its layer where the labeler has more than one. A row of a labeler the
//!   member does not see is never read
//!   ([`crate::model::labeler::umbrae_gate::sees_sql`]). `?layer=` narrows
//!   the list to one layer, as on the other lists.
//! - **Show.** `?show=reports,hosting` (either word, or both; the Show
//!   boxes send `show` once per box) adds the reports and the hosting
//!   changes. A Type filter lists the type it names whatever Show says.
//! - **Filters.** `subject` (a handle or DID also matches its records'
//!   events), `type`, `by`, and under "More filters" `reason`, `label`
//!   (added), `tag` (added), `comment`, `batch`, `tool`, `age`,
//!   `undelivered`; the ones in use show as chips that remove them. One
//!   query serves every choice (`moderation::activity_rows`).
//! - **Batch page** (`GET /ui/activity/batch/<batchId>`): the screen
//!   filtered by a workspace batch, linked from each event of one.
//! - **Old addresses.** `GET /ui/events?…` answers `303` to this screen with
//!   its filters and `show=reports,hosting` (the Events screen listed
//!   everything); `GET /ui/events/batch/<batchId>` to the batch page.
//! - **Add to workspace** on each card, coming back to this page.
//! - **Each card**: the action as a pill, who did it (shown by handle),
//!   when, what changed (labels, tags, duration, policies) as chips, the
//!   comment, and the subject: its account, its post's excerpt and media
//!   (veiled), linking to its subject screen. An event written through the
//!   direct moderation methods carries a "from a client" pill
//!   (`moderation_event.from_client`).
//! - **Layouts.** The cards follow the member's case layout on this device
//!   ([`super::prefs::Prefs::work_layout`]) with that layout's stylesheet:
//!   the Media wall as a grid of tiles, the Thread lens as one column of
//!   messages, the Board as four columns by kind of action ([`Shape`]);
//!   Classic, Focus, Inbox and the narrow-screen layouts as a column of
//!   cards ([`Laid`], `templates/event_cards.html`).
//! - **Paging.** [`PAGE`] events a page; `?before=<event id>` is the cursor.
//!   The older page swaps in with htmx (`HX-Request`: the results alone).

#![deny(clippy::wildcard_enum_match_arm)]

use std::collections::HashMap;

use askama::Template;
use axum::extract::{Path, Query, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;
use sqlx::PgPool;

use super::case::{Content, MediaRef, drawn};
use super::prefs::{Layout, NarrowLayout, Viewport, Work};
use super::preview::{Author, Viewing};
use super::screens::{
    ActiveFilter, EventLine, ReasonOption, TypeOption, active_filters, age_options, clear_all,
    event_line, failed, href, is_swap, reason_name, reason_options,
};
use super::session::Session;
use super::status::StatusView;
use super::{UiState, layer, no_store, page, render};
use crate::auth::privacy::Privacy;
use crate::auth::roles::Permission;
use crate::error::Error;
use crate::model::events::EventType;
use crate::model::openings::{self, How};
use crate::xrpc::moderation::{
    self, ActivityFilters, ActivityShow, EVENT_TYPES, EventRow, HOSTING_TYPES, Params,
    UiEventFilters,
};

pub(crate) mod filters;

/// Where the screen is served.
pub const ACTIVITY_PATH: &str = "/ui/activity";
/// Where a batch's page is served, under it.
pub const BATCH_PATH: &str = "/ui/activity/batch";
/// Events a page.
pub const PAGE: i64 = 50;

/// The screen's query: the filters and the cursor (`show` is read from the
/// raw query, [`show_of`]).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ActivityForm {
    /// A DID or handle (its account and records) or an at-URI.
    pub subject: String,
    /// A short event type (`modEventTakedown`).
    #[serde(rename = "type")]
    pub kind: String,
    /// The creator's DID or handle.
    pub by: String,
    /// A report reason token.
    pub reason: String,
    /// An added label.
    pub label: String,
    /// An added tag.
    pub tag: String,
    /// Comment text (`a||b` = either).
    pub comment: String,
    /// A batch id.
    pub batch: String,
    /// A `modTool` name.
    pub tool: String,
    /// "Email not delivered" (a screen filter only).
    pub undelivered: String,
    /// An age-assurance state (`queryEvents`' `ageAssuranceState`).
    pub age: String,
    /// The cursor: events older than this id.
    pub before: String,
}

/// The Show words of a raw query: every `show` value, each a
/// comma-separated list of `reports` and `hosting`.
#[must_use]
pub fn show_of(raw: Option<&str>) -> ActivityShow {
    let mut show = ActivityShow::default();
    for (k, v) in url::form_urlencoded::parse(raw.unwrap_or("").as_bytes()) {
        if k != "show" {
            continue;
        }
        for w in v.split(',') {
            match w.trim() {
                "reports" => show.reports = true,
                "hosting" => show.hosting = true,
                _ => {}
            }
        }
    }
    show
}

/// `show` as the screen's links carry it, or empty.
#[must_use]
pub const fn show_param(show: ActivityShow) -> &'static str {
    match (show.reports, show.hosting) {
        (true, true) => "reports,hosting",
        (true, false) => "reports",
        (false, true) => "hosting",
        (false, false) => "",
    }
}

/// A filter's chip: its name and shown value, a reason by its name in
/// `reasons`; none for `show` and the layer.
fn chip(reasons: &[ReasonOption]) -> impl Fn(&str, &str) -> Option<(&'static str, String)> + '_ {
    move |key, v| {
        let name = match key {
            "subject" => "Subject",
            "type" => "Type",
            "by" => "By",
            "reason" => "Reason",
            "label" => "Label added",
            "tag" => "Tag added",
            "comment" => "Comment",
            "batch" => "Batch",
            "tool" => "Tool",
            "undelivered" => "Email not delivered",
            "age" => "Age assurance",
            _ => return None,
        };
        let value = match key {
            "undelivered" => String::new(),
            "reason" => reason_name(reasons, v),
            _ => v.to_owned(),
        };
        Some((name, value))
    }
}

impl ActivityForm {
    /// The filters, Show and the layer as query pairs (the cursor left out).
    fn pairs<'a>(&'a self, show: &'a str, layer: &'a str) -> [(&'static str, &'a str); 13] {
        [
            ("subject", &self.subject),
            ("type", &self.kind),
            ("by", &self.by),
            ("reason", &self.reason),
            ("label", &self.label),
            ("tag", &self.tag),
            ("comment", &self.comment),
            ("batch", &self.batch),
            ("tool", &self.tool),
            ("undelivered", &self.undelivered),
            ("age", &self.age),
            ("show", show),
            (layer::PARAM, layer),
        ]
    }

    /// Whether a filter folded under "More filters" is in use.
    fn more_in_use(&self) -> bool {
        self.pairs("", "")
            .iter()
            .any(|(k, v)| !matches!(*k, "subject" | "type" | "by") && !v.is_empty())
    }

    /// Whether any filter is in use.
    fn any_in_use(&self) -> bool {
        self.pairs("", "").iter().any(|(_, v)| !v.is_empty())
    }

    /// The filters as `queryEvents` parameters.
    fn params(&self) -> Params {
        let mut p = Vec::new();
        for (k, v) in [
            ("subject", &self.subject),
            ("types", &self.kind),
            ("createdBy", &self.by),
            ("reportTypes", &self.reason),
            ("addedLabels", &self.label),
            ("addedTags", &self.tag),
            ("comment", &self.comment),
            ("batchId", &self.batch),
            ("modTool", &self.tool),
            ("ageAssuranceState", &self.age),
        ] {
            if !v.is_empty() {
                p.push((k.to_owned(), v.clone()));
            }
        }
        // A DID: its account's events and its records'.
        if self.subject.starts_with("did:") {
            p.push(("includeAllUserRecords".to_owned(), "true".to_owned()));
        }
        Params::from_pairs(p)
    }
}

/// A batch's page.
#[must_use]
pub fn batch_href(batch: &str) -> String {
    let enc: String = url::form_urlencoded::byte_serialize(batch.as_bytes()).collect();
    format!("{BATCH_PATH}/{}", enc.replace('+', "%20"))
}

/// How the cards are laid out, from the member's case layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    /// A column of cards (Classic, Focus, Inbox, the narrow layouts).
    Cards,
    /// A grid of tiles (the Media wall).
    Wall,
    /// One column of messages (the Thread lens).
    Thread,
    /// Four columns by kind of action (the Board).
    Board,
}

impl Shape {
    /// The shape for case layout `w`.
    #[must_use]
    pub const fn of(w: Work) -> Self {
        match w {
            Work::Wide(Layout::Wall) => Self::Wall,
            Work::Wide(Layout::Thread) => Self::Thread,
            Work::Wide(Layout::Board) => Self::Board,
            Work::Wide(Layout::Classic | Layout::Focus | Layout::Inbox)
            | Work::Narrow(
                NarrowLayout::Stack | NarrowLayout::Rows | NarrowLayout::Thumb | NarrowLayout::Same,
            ) => Self::Cards,
        }
    }

    /// Its name, as the template and the page's class read it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cards => "cards",
            Self::Wall => "wall",
            Self::Thread => "thread",
            Self::Board => "board",
        }
    }

    /// The layout stylesheet it uses, or empty.
    #[must_use]
    pub fn css(self) -> &'static str {
        match self {
            Self::Cards => "",
            Self::Wall | Self::Thread | Self::Board => {
                super::assets::work_css_href(self.as_str()).unwrap_or_default()
            }
        }
    }
}

/// One event as a card.
#[derive(Debug, Clone)]
pub struct Card {
    /// The event.
    pub line: EventLine,
    /// Its stored action (`modEventComment`, …).
    pub action: String,
    /// Its layer's name, where the labeler has more than one; else empty.
    pub layer: &'static str,
    /// The subject screen.
    pub href: String,
    /// What the subject is: "the post", "the account", ….
    pub what: &'static str,
    /// The subject's account DID (shown by its handle).
    pub account: String,
    /// The account's name and avatar.
    pub author: Author,
    /// The post's excerpt, or empty.
    pub excerpt: String,
    /// The post's first images and videos, veiled.
    pub media: Vec<MediaRef>,
    /// The post they are from, when cairn shows its content.
    pub post: Option<String>,
}

impl Card {
    /// The post whose content the card draws in `shape`: the Thread lens and
    /// the Board draw no media, and on the Media wall and the Board the event's
    /// comment takes the excerpt's place.
    fn opened(&self, shape: Shape) -> Option<String> {
        let commented = !self.line.comment.is_empty();
        let (text, media) = match shape {
            Shape::Cards => (true, true),
            Shape::Wall => (!commented, true),
            Shape::Thread => (true, false),
            Shape::Board => (!commented, false),
        };
        drawn(
            self.post.as_deref(),
            if text { &self.excerpt } else { "" },
            if media { &self.media } else { &[] },
        )
    }
}

/// One Board column.
#[derive(Debug, Clone)]
pub struct Column {
    /// Its heading.
    pub name: &'static str,
    /// Its cards, newest first.
    pub cards: Vec<Card>,
}

/// The Board's columns.
const COLUMNS: [&str; 4] = [
    "Labels and tags",
    "Enforcement",
    "Review and notes",
    "Other",
];

/// Which Board column action `action` goes in (an index into [`COLUMNS`]).
fn column_of(action: &str) -> usize {
    let Some(kind) = EventType::from_action(action) else {
        return 3;
    };
    match kind {
        EventType::Label | EventType::Tag => 0,
        EventType::Takedown
        | EventType::ReverseTakedown
        | EventType::Mute
        | EventType::Unmute
        | EventType::MuteReporter
        | EventType::UnmuteReporter
        | EventType::ScheduleTakedown
        | EventType::CancelScheduledTakedown
        | EventType::RevokeAccountCredentials
        | EventType::Divert => 1,
        EventType::Report
        | EventType::Acknowledge
        | EventType::Escalate
        | EventType::Comment
        | EventType::ResolveAppeal
        | EventType::PriorityScore
        | EventType::Email => 2,
        EventType::AgeAssurance
        | EventType::AgeAssuranceOverride
        | EventType::AgeAssurancePurge
        | EventType::Account
        | EventType::Identity
        | EventType::Record => 3,
    }
}

fn columns(cards: &[Card]) -> Vec<Column> {
    let mut out: Vec<Column> = COLUMNS
        .iter()
        .map(|&name| Column {
            name,
            cards: Vec::new(),
        })
        .collect();
    for c in cards {
        out[column_of(&c.action)].cards.push(c.clone());
    }
    out
}

/// The cards of `rows` for session `s`: each subject's content read once, and
/// what they draw in `shape` logged ([`openings`]).
async fn cards_of(
    pool: &PgPool,
    s: &Session,
    rows: &[EventRow],
    shape: Shape,
) -> Result<Vec<Card>, sqlx::Error> {
    let privacy = Privacy::of(Some(s.role));
    let mut conn = pool.acquire().await?;
    let viewing = Viewing::of(&mut conn, &s.did).await?;
    let mut read: HashMap<String, Content> = HashMap::new();
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let subject = r.key.view_subject(&r.meta);
        let key = subject.to_param();
        let (author, excerpt, media, post) = if let Some(c) = read.get(&key) {
            c.clone()
        } else {
            let c = super::case::content(&mut conn, &subject, viewing).await?;
            read.insert(key, c.clone());
            c
        };
        out.push(Card {
            line: event_line(r, privacy),
            action: r.action.clone(),
            layer: layer::mark(&subject),
            href: super::nav::subject_link(&subject),
            what: super::case::what(&subject),
            account: subject.did().to_owned(),
            author,
            excerpt,
            media,
            post,
        });
    }
    let posts = out.iter().filter_map(|c| c.opened(shape)).collect();
    openings::show(&mut conn, &s.did, How::List, None, posts).await?;
    Ok(out)
}

/// Event rows as cards in the member's case layout on this device, as the
/// Activity screen lists them (`templates/event_cards.html`).
#[derive(Debug, Clone)]
pub struct Laid {
    /// The shape.
    pub shape: Shape,
    /// The cards, in the rows' order.
    pub cards: Vec<Card>,
    /// The Board's columns (empty for another shape).
    pub columns: Vec<Column>,
}

impl Laid {
    /// `rows` laid out for session `s` and this request's device.
    ///
    /// # Errors
    ///
    /// Reading a subject's content, or logging it, failed.
    pub async fn of(
        pool: &PgPool,
        s: &Session,
        rows: &[EventRow],
        headers: &HeaderMap,
    ) -> Result<Self, sqlx::Error> {
        let shape = Shape::of(super::prefs::current().work_layout(Viewport::of(headers), false));
        let cards = cards_of(pool, s, rows, shape).await?;
        let columns = if shape == Shape::Board {
            columns(&cards)
        } else {
            Vec::new()
        };
        Ok(Self {
            shape,
            cards,
            columns,
        })
    }
}

/// The results section (the htmx swap target).
#[derive(Template)]
#[template(path = "activity_rows.html")]
pub struct ActivityRowsTemplate<'a> {
    /// The shape's name ([`Shape::as_str`]).
    pub shape: &'static str,
    /// The Add to workspace form's return page (this page).
    pub add: &'a str,
    /// The CSRF token (Add to workspace).
    pub csrf: &'a str,
    /// The cards, newest first.
    pub cards: &'a [Card],
    /// The Board's columns (empty for another shape).
    pub columns: &'a [Column],
    /// The filters in use.
    pub active: &'a [ActiveFilter],
    /// The screen with no filter (Show and the layer kept).
    pub clear_all: &'a str,
    /// A filter is in use (the empty list's words).
    pub filtered: bool,
    /// The first page (the empty list's words).
    pub first: bool,
    /// The older page's link.
    pub next: Option<String>,
    /// The filters in use as the save form carries them; empty when none is.
    pub save: Vec<(&'static str, &'a str)>,
    /// The member's saved filters; none on a batch's own page.
    pub saved: Vec<filters::Saved>,
}

/// The Activity screen.
#[derive(Template)]
#[template(path = "activity.html")]
pub struct ActivityTemplate<'a> {
    /// The header.
    pub status: &'a StatusView,
    /// The member.
    pub did: &'a str,
    /// Its role.
    pub role: &'a str,
    /// The CSRF token (sign-out form, Add to workspace).
    pub csrf: &'a str,
    /// The current filters.
    pub filter: &'a ActivityForm,
    /// The type select.
    pub types: Vec<TypeOption>,
    /// The reason select.
    pub reasons: Vec<ReasonOption>,
    /// The age-assurance state select.
    pub ages: Vec<TypeOption>,
    /// "More filters" starts open (one of its filters is in use).
    pub more_open: bool,
    /// Show: the reports.
    pub show_reports: bool,
    /// Show: the hosting changes.
    pub show_hosting: bool,
    /// The layer the list is narrowed to, or empty.
    pub layer: &'static str,
    /// The batch page's id, or empty.
    pub batch_page: &'a str,
    /// The layout stylesheet, or empty.
    pub css: &'static str,
    /// The shape's name ([`Shape::as_str`]).
    pub shape: &'static str,
    /// The Add to workspace form's return page (this page).
    pub add: &'a str,
    /// The cards, newest first.
    pub cards: &'a [Card],
    /// The Board's columns (empty for another shape).
    pub columns: &'a [Column],
    /// The filters in use.
    pub active: &'a [ActiveFilter],
    /// The screen with no filter (Show and the layer kept).
    pub clear_all: &'a str,
    /// A filter is in use.
    pub filtered: bool,
    /// The first page.
    pub first: bool,
    /// The older page's link.
    pub next: Option<String>,
    /// The filters in use as the save form carries them; empty when none is.
    pub save: Vec<(&'static str, &'a str)>,
    /// The member's saved filters; none on a batch's own page.
    pub saved: Vec<filters::Saved>,
}

/// `GET /ui/activity`.
pub async fn activity(
    State(st): State<UiState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
    Query(f): Query<ActivityForm>,
) -> Response {
    screen(&st, &headers, f, show_of(raw.as_deref()), "").await
}

/// `GET /ui/activity/batch/<batchId>`: the screen filtered by a workspace
/// batch.
pub async fn batch(
    State(st): State<UiState>,
    headers: HeaderMap,
    Path(batch): Path<String>,
    RawQuery(raw): RawQuery,
    Query(mut f): Query<ActivityForm>,
) -> Response {
    f.batch.clone_from(&batch);
    screen(&st, &headers, f, show_of(raw.as_deref()), &batch).await
}

/// `GET /ui/events`: the Events screen's address, `303` to this screen with
/// its filters, the reports and hosting changes shown.
pub async fn events(Query(f): Query<ActivityForm>) -> Response {
    let pairs = f.pairs("reports,hosting", "");
    Redirect::to(&href(ACTIVITY_PATH, &pairs)).into_response()
}

/// `GET /ui/events/batch/<batchId>`: `303` to the batch page.
pub async fn events_batch(Path(batch): Path<String>) -> Response {
    let to = href(&batch_href(&batch), &[("show", "reports,hosting")]);
    Redirect::to(&to).into_response()
}

async fn screen(
    st: &UiState,
    headers: &HeaderMap,
    mut f: ActivityForm,
    show: ActivityShow,
    batch_page: &str,
) -> Response {
    // Every layer of the labeler, or the one `?layer=` names.
    let s = match layer::signed_in(&st.pool, headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if !s.role.has(Permission::CasesView) {
        return no_store(page(
            StatusCode::FORBIDDEN,
            "refused",
            "Activity needs the cases.view permission on this labeler.",
        ));
    }
    // A handle typed as the subject or the creator: its DID.
    for v in [&mut f.subject, &mut f.by] {
        if let Some(did) = super::handles::account_input(&st.flows, v.as_str()).await {
            *v = did;
        }
    }
    let filters = ActivityFilters {
        show,
        params: f.params(),
        // The log lists purged age-assurance attempts too, as purged.
        ui: UiEventFilters {
            email_not_delivered: !f.undelivered.is_empty(),
            include_purged: true,
            hosting_types: true,
        },
    };
    let before = f.before.trim().parse::<i64>().ok();
    let found =
        moderation::activity_rows(&st.pool, &s.rows(), &s.did, &filters, before, PAGE + 1).await;
    let mut rows = match found {
        Ok(r) => r,
        Err(e) => return failed(e),
    };
    let more = rows.len() > usize::try_from(PAGE).unwrap_or(usize::MAX);
    rows.truncate(usize::try_from(PAGE).unwrap_or(usize::MAX));
    let laid = match Laid::of(&st.pool, &s, &rows, headers).await {
        Ok(l) => l,
        Err(e) => return Error::from(e).into_response(),
    };
    let layer = layer::asked().as_str();
    let base = if batch_page.is_empty() {
        ACTIVITY_PATH.to_owned()
    } else {
        batch_href(batch_page)
    };
    let pairs = f.pairs(show_param(show), layer);
    let page_of = |before: &str| {
        let mut p = pairs.to_vec();
        p.push(("before", before));
        href(&base, &p)
    };
    let next = rows
        .last()
        .filter(|_| more)
        .map(|r| page_of(&r.id.to_string()));
    let here = page_of(&f.before);
    let reasons = reason_options(st, &f.reason);
    let active = active_filters(ACTIVITY_PATH, &pairs, chip(&reasons));
    let clear = clear_all(ACTIVITY_PATH, &pairs, chip(&reasons));
    let first = before.is_none();
    let filtered = f.any_in_use();
    // Every filter in use, Show and the layer; not on a batch's own page.
    let save: Vec<(&'static str, &str)> = pairs
        .iter()
        .filter(|(_, v)| batch_page.is_empty() && !v.is_empty())
        .copied()
        .collect();
    // In the part a swap replaces, so "in use" follows the filters.
    let saved = if batch_page.is_empty() {
        let now = href("", &pairs);
        match filters::list(st, &s, now.trim_start_matches('?')).await {
            Ok(v) => v,
            Err(e) => return Error::from(e).into_response(),
        }
    } else {
        Vec::new()
    };
    if is_swap(headers) {
        return no_store(render(
            StatusCode::OK,
            &ActivityRowsTemplate {
                shape: laid.shape.as_str(),
                add: &here,
                csrf: &s.csrf,
                cards: &laid.cards,
                columns: &laid.columns,
                active: &active,
                clear_all: &clear,
                filtered,
                first,
                next,
                save,
                saved,
            },
        ));
    }
    let status = match StatusView::gather(&st.pool, &st.status).await {
        Ok(v) => v,
        Err(e) => return Error::from(e).into_response(),
    };
    let types = EVENT_TYPES
        .into_iter()
        .chain(HOSTING_TYPES)
        .map(|t| TypeOption {
            value: t,
            selected: t == f.kind,
        })
        .collect();
    no_store(render(
        StatusCode::OK,
        &ActivityTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            filter: &f,
            types,
            reasons,
            ages: age_options(&f.age),
            more_open: f.more_in_use(),
            show_reports: show.reports,
            show_hosting: show.hosting,
            layer,
            batch_page,
            css: laid.shape.css(),
            shape: laid.shape.as_str(),
            add: &here,
            cards: &laid.cards,
            columns: &laid.columns,
            active: &active,
            clear_all: &clear,
            filtered,
            first,
            next,
            save,
            saved,
        },
    ))
}
