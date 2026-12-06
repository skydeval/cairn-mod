//! The Activity screen (`GET /ui/activity`, with `cases.view`): the selected
//! labeler's recent moderation events, newest first, so that an action a
//! team member takes from a client shows up here without anyone looking its
//! subject up.
//!
//! - **What it lists.** Every action but `modEventReport` (reports have
//!   their own lists) and the hosting events, on every layer of the labeler: public, its
//!   kryphocron identity's and its Umbrae layer's, read together as Home,
//!   Reports and Queue read them ([`super::layer`]), each card marked with
//!   its layer where the labeler has more than one. A row of a labeler the
//!   member does not see is never read
//!   ([`crate::model::labeler::umbrae_gate::sees_sql`]). `?layer=` narrows
//!   the list to one layer, as on the other lists.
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
//!   cards. The Events screen lists its events the same way ([`Laid`],
//!   `templates/event_cards.html`).
//! - **Paging.** [`PAGE`] events a page; `?before=<event id>` is the cursor.
//!   The older page swaps in with htmx (`HX-Request`: the results alone).

#![deny(clippy::wildcard_enum_match_arm)]

use std::collections::HashMap;

use askama::Template;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use sqlx::PgPool;

use super::case::MediaRef;
use super::prefs::{Layout, NarrowLayout, Viewport, Work};
use super::preview::{Author, Viewing};
use super::screens::{EventLine, event_line, href, is_swap};
use super::session::Session;
use super::status::StatusView;
use super::{UiState, layer, no_store, page, render};
use crate::auth::privacy::Privacy;
use crate::auth::roles::Permission;
use crate::error::Error;
use crate::model::events::EventType;
use crate::xrpc::moderation::{self, EventRow};

/// Where the screen is served.
pub const ACTIVITY_PATH: &str = "/ui/activity";
/// Events a page.
pub const PAGE: i64 = 50;

/// The screen's query.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ActivityQuery {
    /// The cursor: events older than this id.
    pub before: String,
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

/// The cards of `rows` for session `s`: each subject's content read once.
async fn cards_of(pool: &PgPool, s: &Session, rows: &[EventRow]) -> Result<Vec<Card>, sqlx::Error> {
    let privacy = Privacy::of(Some(s.role));
    let mut conn = pool.acquire().await?;
    let viewing = Viewing::of(&mut conn, &s.did).await?;
    let mut read: HashMap<String, (Author, String, Vec<MediaRef>)> = HashMap::new();
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let subject = r.key.view_subject(&r.meta);
        let key = subject.to_param();
        let (author, excerpt, media) = if let Some(c) = read.get(&key) {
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
        });
    }
    Ok(out)
}

/// Event rows as cards in the member's case layout on this device, as the
/// Activity and Events screens list them (`templates/event_cards.html`).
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
    /// Reading a subject's content failed.
    pub async fn of(
        pool: &PgPool,
        s: &Session,
        rows: &[EventRow],
        headers: &HeaderMap,
    ) -> Result<Self, sqlx::Error> {
        let cards = cards_of(pool, s, rows).await?;
        let shape = Shape::of(super::prefs::current().work_layout(Viewport::of(headers), false));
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
    /// The Add to workspace form's return page; empty: no form.
    pub add: &'a str,
    /// The CSRF token (Add to workspace).
    pub csrf: &'a str,
    /// The cards, newest first.
    pub cards: &'a [Card],
    /// The Board's columns (empty for another shape).
    pub columns: &'a [Column],
    /// The first page (the empty list's words).
    pub first: bool,
    /// The older page's link.
    pub next: Option<String>,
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
    /// The CSRF token (sign-out form).
    pub csrf: &'a str,
    /// The layout stylesheet, or empty.
    pub css: &'static str,
    /// The shape's name ([`Shape::as_str`]).
    pub shape: &'static str,
    /// The Add to workspace form's return page; empty: no form.
    pub add: &'a str,
    /// The cards, newest first.
    pub cards: &'a [Card],
    /// The Board's columns (empty for another shape).
    pub columns: &'a [Column],
    /// The first page.
    pub first: bool,
    /// The older page's link.
    pub next: Option<String>,
}

/// `GET /ui/activity`.
pub async fn activity(
    State(st): State<UiState>,
    headers: HeaderMap,
    Query(q): Query<ActivityQuery>,
) -> Response {
    // Every layer of the labeler, or the one `?layer=` names.
    let s = match layer::signed_in(&st.pool, &headers).await {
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
    let before = q.before.trim().parse::<i64>().ok();
    let mut rows =
        match moderation::activity_rows(&st.pool, &s.rows(), &s.did, before, PAGE + 1).await {
            Ok(r) => r,
            Err(e) => return Error::from(e).into_response(),
        };
    let more = rows.len() > usize::try_from(PAGE).unwrap_or(usize::MAX);
    rows.truncate(usize::try_from(PAGE).unwrap_or(usize::MAX));
    let laid = match Laid::of(&st.pool, &s, &rows, &headers).await {
        Ok(l) => l,
        Err(e) => return Error::from(e).into_response(),
    };
    let next = rows.last().filter(|_| more).map(|r| {
        href(
            ACTIVITY_PATH,
            &[
                (layer::PARAM, layer::asked().as_str()),
                ("before", &r.id.to_string()),
            ],
        )
    });
    let first = before.is_none();
    if is_swap(&headers) {
        return no_store(render(
            StatusCode::OK,
            &ActivityRowsTemplate {
                shape: laid.shape.as_str(),
                add: "",
                csrf: &s.csrf,
                cards: &laid.cards,
                columns: &laid.columns,
                first,
                next,
            },
        ));
    }
    let status = match StatusView::gather(&st.pool, &st.status).await {
        Ok(v) => v,
        Err(e) => return Error::from(e).into_response(),
    };
    no_store(render(
        StatusCode::OK,
        &ActivityTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            css: laid.shape.css(),
            shape: laid.shape.as_str(),
            add: "",
            cards: &laid.cards,
            columns: &laid.columns,
            first,
            next,
        },
    ))
}
