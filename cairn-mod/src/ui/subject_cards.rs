//! Subject cards: the Reports, Queue and Workspace screens list their rows as the
//! Work screen's case cards, in the member's case layout on this device
//! ([`Laid`], `templates/subject_cards.html`), as the Activity
//! screen lists events ([`super::activity::Shape`]).
//!
//! - **Each card** shows its subject by avatar, handle and excerpt, media
//!   veiled (`case::content`, read once per subject a page), never
//!   by a raw DID (the subject's id is under the card's IDs). The screen
//!   gives the rest ([`Row`]): its state, layer, reason and tags as chips,
//!   its facts (age, report count, reporter, claims) in a line, the screen
//!   it opens and its Board column.
//! - **Layouts.** A column of cards (Classic, Focus, Inbox, the narrow
//!   layouts), the Media wall's tiles, the Thread lens's messages, or the
//!   Board's columns, which each screen names ([`Laid::of`]).

use std::collections::HashMap;

use axum::http::HeaderMap;
use sqlx::PgPool;

use super::activity::Shape;
use super::case::{Content, MediaRef, drawn};
use super::prefs::Viewport;
use super::preview::{Author, Viewing};
use super::session::Session;
use crate::model::openings::{self, How};
use crate::model::subject::Subject;

/// One chip on a card: a state, layer, reason, queue or tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chip {
    /// Its classes (`state amber`, `layer`, `reason`, `tag`).
    pub class: &'static str,
    /// Its words.
    pub text: String,
}

impl Chip {
    /// A chip of class `class`.
    #[must_use]
    pub fn new(class: &'static str, text: impl Into<String>) -> Self {
        Self {
            class,
            text: text.into(),
        }
    }
}

/// One fact in a card's line: "reported 2h ago", "by @alice".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fact {
    /// Its class (`age`, `reporter`, `claimed`).
    pub class: &'static str,
    /// The words before it, or empty.
    pub label: &'static str,
    /// The fact.
    pub text: String,
}

impl Fact {
    /// A fact of class `class`.
    #[must_use]
    pub fn new(class: &'static str, label: &'static str, text: impl Into<String>) -> Self {
        Self {
            class,
            label,
            text: text.into(),
        }
    }
}

/// What a screen says of one row, before its subject is read.
#[derive(Debug, Clone)]
pub struct Row {
    /// The card's id (`data-card`): a report id, a subject.
    pub id: String,
    /// The subject.
    pub subject: Subject,
    /// The screen the card opens.
    pub href: String,
    /// The words of its link ("Open report 12").
    pub open: String,
    /// How long ago, shortly ("2h").
    pub age: String,
    /// Its chips, the state first.
    pub chips: Vec<Chip>,
    /// Its facts.
    pub facts: Vec<Fact>,
    /// A record's clear fields, summarized, or empty.
    pub fields: String,
    /// Its Board column (an index into [`Laid::of`]'s `columns`).
    pub column: usize,
    /// The Workspace's card: a select box for the run form and Remove (its
    /// form `rm-<id>`) in place of Add to workspace.
    pub pick: bool,
}

/// One card.
#[derive(Debug, Clone)]
pub struct Card {
    /// The screen's row.
    pub row: Row,
    /// The subject as a parameter (Add to workspace, the IDs).
    pub subject: String,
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
    /// the Board draw no media.
    fn opened(&self, shape: Shape) -> Option<String> {
        let media = match shape {
            Shape::Cards | Shape::Wall => self.media.as_slice(),
            Shape::Thread | Shape::Board => &[],
        };
        drawn(self.post.as_deref(), &self.excerpt, media)
    }
}

/// One Board column.
#[derive(Debug, Clone)]
pub struct Column {
    /// Its heading.
    pub name: &'static str,
    /// Its cards, in the list's order.
    pub cards: Vec<Card>,
}

/// Rows as cards in the member's case layout on this device.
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
    /// `rows` read for session `s` and laid out for this request's device;
    /// on the Board in columns `names`. What the cards draw is logged
    /// ([`openings`]).
    ///
    /// # Errors
    ///
    /// Reading a subject's content, or logging it, failed.
    pub async fn of(
        pool: &PgPool,
        s: &Session,
        rows: Vec<Row>,
        names: &[&'static str],
        headers: &HeaderMap,
    ) -> Result<Self, sqlx::Error> {
        let mut conn = pool.acquire().await?;
        let viewing = Viewing::of(&mut conn, &s.did).await?;
        let mut read: HashMap<String, Content> = HashMap::new();
        let mut cards = Vec::with_capacity(rows.len());
        for row in rows {
            let subject = row.subject.to_param();
            let (author, excerpt, media, post) = if let Some(c) = read.get(&subject) {
                c.clone()
            } else {
                let c = super::case::content(&mut conn, &row.subject, viewing).await?;
                read.insert(subject.clone(), c.clone());
                c
            };
            cards.push(Card {
                account: row.subject.did().to_owned(),
                subject,
                row,
                author,
                excerpt,
                media,
                post,
            });
        }
        let shape = Shape::of(super::prefs::current().work_layout(Viewport::of(headers), false));
        let posts = cards.iter().filter_map(|c| c.opened(shape)).collect();
        openings::show(&mut conn, &s.did, How::List, None, posts).await?;
        let columns = if shape == Shape::Board {
            let mut out: Vec<Column> = names
                .iter()
                .map(|&name| Column {
                    name,
                    cards: Vec::new(),
                })
                .collect();
            let last = out.len().saturating_sub(1);
            for c in &cards {
                if let Some(col) = out.get_mut(c.row.column.min(last)) {
                    col.cards.push(c.clone());
                }
            }
            out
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
