//! Per-member preferences and the team's defaults: how cairn's screens
//! open and look for each member.
//!
//! - **Per member, not per session or labeler.** A member's choices
//!   (`ui_preference`, keyed by DID) follow them across labelers and
//!   devices. Pinned labelers and queues (`ui_pin`) are per labeler, because
//!   a queue belongs to one.
//! - **Resolution** ([`Prefs::resolve`]), field by field: the member's own
//!   choice, else the selected labeler's team default, else the instance's,
//!   else the built-in ([`Prefs::default`]). Sections the team hides are
//!   the union of the labeler's and the instance's.
//! - **Who sets the team's defaults** (`ui_team_default`): a holder of
//!   `instance.members` sets the instance-wide row; a holder of
//!   `reports.manage` on a labeler sets that labeler's. A labeler's row
//!   applies only to sessions on that labeler.
//! - **Hidden sections are presentation only** ([`Section`]): the menu item
//!   goes away; the routes stay, and access stays with roles.
//! - **On every page** ([`scope`]): the request's preferences are read once
//!   from its session and kept for the request, so `base.html` writes
//!   `data-density`, `data-keys` and `data-veil` on `<html>` ([`density`],
//!   [`keys`], [`veil`]) and the menu leaves out hidden sections
//!   ([`hidden`]).
//! - **Narrow screens** ([`Viewport`]): the server cannot see the window's
//!   width, so [`SCRIPT_PATH`] keeps a per-device `cairn_vw` cookie;
//!   before it exists, `Sec-CH-UA-Mobile: ?1` counts as narrow.
//!   [`Prefs::work_layout`] picks the narrow layout there unless the member
//!   chose `same`.
//! - **Routes:** `GET`/`POST` [`PREFS_PATH`] (any signed-in member, their
//!   own row; the screen's Look section posts to
//!   [`super::appearance::LOOK_PATH`]), `POST` [`SWITCH_PATH`] (the
//!   layout switcher on every case layout and on Classic's Reports screen,
//!   [`switcher`]), `GET`/`POST` [`TEAM_DEFAULTS_PATH`] (Configure → Team
//!   defaults) and the viewport script. The forms are plain posts, not
//!   live: a saved choice changes the menu and the page itself.
//! - **Only what works is offered:** a layout, landing page or setting
//!   whose screen or effect is not built is neither shown nor
//!   accepted by the forms ([`Layout::built`], [`NarrowLayout::built`],
//!   [`Landing::built`], [`DENSITY_SHIPPED`], [`KEYS_SHIPPED`],
//!   [`VEIL_SHIPPED`]); a field not offered keeps its stored value.

use axum::body::Bytes;
use axum::extract::{Query, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde::Deserialize;
use sqlx::PgPool;

use super::actions::Fields;
use super::status::StatusView;
use super::{UiState, csrf_field, csrf_refusal, no_store, page, render, see_other, signed_in};
use crate::auth::roles::{self, Permission};
use crate::model::labeler::umbrae_gate;

/// The member's own preferences screen (its form posts here too).
pub const PREFS_PATH: &str = "/ui/preferences";
/// Configure → Team defaults (its form posts here too).
pub const TEAM_DEFAULTS_PATH: &str = "/ui/configure/team-defaults";
/// The per-device width cookie [`SCRIPT_PATH`] keeps.
pub const VIEWPORT_COOKIE: &str = "cairn_vw";
/// Where cairn serves the viewport script.
pub const SCRIPT_PATH: &str = "/ui/static/viewport-1.js";
/// Its subresource-integrity hash (`screen.html` carries the same string).
pub const SCRIPT_INTEGRITY: &str =
    "sha384-gCUJSIyTH8ux9HZHipd0BDPbzbiOZMjZ9pQY6FDueSFYZzP5IFpwGGpRyTyw3S5d";
/// `cairn-mod/static/viewport-1.js`.
pub static SCRIPT: &[u8] = include_bytes!("../../static/viewport-1.js");

/// Whether the compact density changes anything: its styles are the
/// case layouts' (`.work`), so the choice is offered when one is built.
pub const DENSITY_SHIPPED: bool = super::work::ANY_BUILT;
/// Whether the keyboard shortcuts work anywhere: they act on the case
/// layouts, so the switch is offered when one is built.
pub const KEYS_SHIPPED: bool = super::work::ANY_BUILT;
/// Whether post media is blurred until shown, so the choice to see it clear
/// ([`veil`], `<html data-veil>`) is offered.
pub const VEIL_SHIPPED: bool = true;

/// A closed set of stored names: an enum with its every value, each value's
/// name and the parse back.
macro_rules! named {
    ($(#[$m:meta])* $name:ident { $($(#[$vm:meta])* $v:ident = $s:literal),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum $name {
            $($(#[$vm])* $v),+
        }

        impl $name {
            /// Every value, in the screen's order.
            pub const ALL: &'static [Self] = &[$(Self::$v),+];

            /// The stored name (the form's value).
            #[must_use]
            pub fn as_str(self) -> &'static str {
                match self {
                    $(Self::$v => $s),+
                }
            }

            /// From a stored name; `None` when unknown.
            #[must_use]
            pub fn parse(s: &str) -> Option<Self> {
                Self::ALL.iter().copied().find(|v| v.as_str() == s)
            }
        }
    };
}

named! {
    /// The layout a member works cases in on a wide screen.
    Layout {
        /// The Queue, Reports and report screens.
        Classic = "classic",
        /// One case at a time.
        Focus = "focus",
        /// A list beside the open case.
        Inbox = "inbox",
        /// Columns of cards.
        Board = "board",
        /// A grid of media.
        Wall = "wall",
        /// The conversation around a post.
        Thread = "thread",
    }
}

impl Layout {
    /// Whether its screens are built. Only a built layout is offered, and
    /// a stored choice of one that is not built opens Classic.
    #[must_use]
    pub fn built(self) -> bool {
        super::work::built(Work::Wide(self))
    }

    /// The screen's label.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Classic => "Classic",
            Self::Focus => "Focus",
            Self::Inbox => "Inbox",
            Self::Board => "Board",
            Self::Wall => "Media wall",
            Self::Thread => "Thread lens",
        }
    }

    /// Its one-line description.
    #[must_use]
    pub fn about(self) -> &'static str {
        match self {
            Self::Classic => "The Reports list and a full page for each report.",
            Self::Focus => "One case at a time, the next one right after you act.",
            Self::Inbox => "A list of cases beside the open one.",
            Self::Board => "New, mine, escalated and done, as columns of cards.",
            Self::Wall => "Many cases' media at once, acted on together.",
            Self::Thread => "The reported post inside its conversation.",
        }
    }

    /// The section that hides it (`None`: it cannot be hidden).
    #[must_use]
    pub fn section(self) -> Option<Section> {
        match self {
            Self::Board => Some(Section::Board),
            Self::Wall => Some(Section::Wall),
            _ => None,
        }
    }
}

named! {
    /// The layout a member works cases in on a narrow screen.
    NarrowLayout {
        /// One case as a card, swiped.
        Stack = "stack",
        /// Rows that swipe.
        Rows = "rows",
        /// One case with its actions at the bottom.
        Thumb = "thumb",
        /// The wide-screen layout everywhere.
        Same = "same",
    }
}

impl NarrowLayout {
    /// Whether it is built (`same` always is).
    #[must_use]
    pub fn built(self) -> bool {
        super::work::built(Work::Narrow(self))
    }

    /// The screen's label.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Stack => "Card stack",
            Self::Rows => "Swipe rows",
            Self::Thumb => "Thumb-zone case",
            Self::Same => "The same as on a wide screen",
        }
    }

    /// Its one-line description.
    #[must_use]
    pub fn about(self) -> &'static str {
        match self {
            Self::Stack => "One case as a card; swipe it to act.",
            Self::Rows => "The case list at phone size; swipe a row to act.",
            Self::Thumb => "One case, its actions within reach of your thumb.",
            Self::Same => "Your wide-screen layout on every device.",
        }
    }
}

named! {
    /// How tightly a screen is laid out.
    Density {
        /// The default spacing.
        Comfortable = "comfortable",
        /// Less space between rows and cards.
        Compact = "compact",
    }
}

impl Density {
    /// The screen's label.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Comfortable => "Comfortable",
            Self::Compact => "Compact",
        }
    }

    /// Its one-line description.
    #[must_use]
    pub fn about(self) -> &'static str {
        match self {
            Self::Comfortable => "Room between rows and cards.",
            Self::Compact => "More on the screen at once.",
        }
    }
}

named! {
    /// The screen signing in (and `/ui`) opens.
    Landing {
        /// The home screen.
        Home = "home",
        /// The member's case layout.
        Work = "work",
        /// The Reports screen.
        Reports = "reports",
        /// The Queue screen.
        Queue = "queue",
    }
}

impl Landing {
    /// Whether its screen exists: the case layout when one is built.
    #[must_use]
    pub fn built(self) -> bool {
        !matches!(self, Self::Work) || super::work::ANY_BUILT
    }

    /// The screen's label.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Home => "Home",
            Self::Work => "Your case layout",
            Self::Reports => "Reports",
            Self::Queue => "Queue",
        }
    }

    /// Its one-line description.
    #[must_use]
    pub fn about(self) -> &'static str {
        match self {
            Self::Home => "cairn's home screen.",
            Self::Work => "Straight into the cases, in your layout.",
            Self::Reports => "The list of reports.",
            Self::Queue => "The list of open and escalated subjects.",
        }
    }

    /// Where `/ui` sends a member who lands here: `None` for the home
    /// screen itself (and for a landing whose screen is not built).
    #[must_use]
    pub fn redirect(self) -> Option<&'static str> {
        match self {
            Self::Home => None,
            Self::Work => super::work::ANY_BUILT.then_some(super::work::WORK_PATH),
            Self::Reports => Some(super::reports::REPORTS_PATH),
            Self::Queue => Some("/ui/queue"),
        }
    }
}

named! {
    /// A part of the UI the team can hide from its members' menus.
    Section {
        /// The Queues screen.
        Queues = "queues",
        /// The Events screen, now part of Activity: kept so a stored
        /// choice still reads, never offered.
        Events = "events",
        /// The Scheduled screen.
        Scheduled = "scheduled",
        /// The Workspace screen.
        Workspace = "workspace",
        /// The Analytics screen.
        Analytics = "analytics",
        /// The message templates screen.
        Templates = "templates",
        /// The Outbox screen.
        Outbox = "outbox",
        /// Configure → Link safety.
        Safelink = "safelink",
        /// An Umbrae labeler's Audiences page.
        Audiences = "audiences",
        /// The Board layout.
        Board = "board",
        /// The Media wall layout.
        Wall = "wall",
    }
}

impl Section {
    /// Whether hiding it changes anything: the sections with a menu item
    /// or tab (Board and Wall when their layout is built; Audiences and
    /// Events have none). The others are kept when stored and not offered.
    #[must_use]
    pub fn offered(self) -> bool {
        !matches!(self, Self::Audiences | Self::Events)
            && (!matches!(self, Self::Board) || super::work::board::BUILT)
            && (!matches!(self, Self::Wall) || super::work::wall::BUILT)
    }

    /// The screen's label.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Queues => "Queues",
            Self::Events => "Events",
            Self::Scheduled => "Scheduled",
            Self::Workspace => "Workspace",
            Self::Analytics => "Analytics",
            Self::Templates => "Templates",
            Self::Outbox => "Outbox",
            Self::Safelink => "Link safety",
            Self::Audiences => "Audiences",
            Self::Board => "Board",
            Self::Wall => "Media wall",
        }
    }
}

/// One set of stored choices: a member's row, or a team default's (whose
/// `keys` and `veil_classic` are always `None`). `None` is "not set".
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Choices {
    /// The wide-screen layout.
    pub layout: Option<Layout>,
    /// The narrow-screen layout.
    pub narrow_layout: Option<NarrowLayout>,
    /// The density.
    pub density: Option<Density>,
    /// The landing screen.
    pub landing: Option<Landing>,
    /// Keyboard shortcuts on (member only).
    pub keys: Option<bool>,
    /// Post media blurred until shown (member only).
    pub veil_classic: Option<bool>,
}

/// A team default row: its choices and the sections it hides.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TeamDefault {
    /// The defaults.
    pub choices: Choices,
    /// The sections hidden from the menus.
    pub hidden: Vec<Section>,
}

/// A member's preferences, resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prefs {
    /// The wide-screen layout.
    pub layout: Layout,
    /// The narrow-screen layout.
    pub narrow_layout: NarrowLayout,
    /// The density.
    pub density: Density,
    /// The landing screen.
    pub landing: Landing,
    /// Keyboard shortcuts on.
    pub keys: bool,
    /// Post media blurred until shown.
    pub veil_classic: bool,
    /// The sections hidden from the menus, in [`Section::ALL`] order.
    pub hidden: Vec<Section>,
}

impl Default for Prefs {
    /// The built-ins: Classic, the card stack on narrow screens,
    /// comfortable, the home screen, keys on, media blurred.
    fn default() -> Self {
        Self {
            layout: Layout::Classic,
            narrow_layout: NarrowLayout::Stack,
            density: Density::Comfortable,
            landing: Landing::Home,
            keys: true,
            veil_classic: true,
            hidden: Vec::new(),
        }
    }
}

/// How wide the device's window is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Viewport {
    /// 820px or less.
    Narrow,
    /// Wider.
    Wide,
}

impl Viewport {
    /// From the request: the [`VIEWPORT_COOKIE`]; without it,
    /// `Sec-CH-UA-Mobile: ?1` is narrow and anything else wide.
    #[must_use]
    pub fn of(headers: &HeaderMap) -> Self {
        let cookie = headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(';'))
            .filter_map(|c| c.trim().split_once('='))
            .find(|(k, _)| *k == VIEWPORT_COOKIE)
            .map(|(_, v)| v.trim());
        match cookie {
            Some("narrow") => Self::Narrow,
            Some("wide") => Self::Wide,
            _ => {
                let mobile = headers
                    .get("sec-ch-ua-mobile")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v.trim() == "?1");
                if mobile { Self::Narrow } else { Self::Wide }
            }
        }
    }
}

/// The layout a member's cases open in on one device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Work {
    /// A wide-screen layout.
    Wide(Layout),
    /// A narrow-screen layout (never [`NarrowLayout::Same`]).
    Narrow(NarrowLayout),
}

impl Work {
    /// Its screen: Classic is the Reports screen; the others live under
    /// `/ui/work/`.
    #[must_use]
    pub fn path(self) -> &'static str {
        match self {
            Self::Wide(Layout::Classic) => super::reports::REPORTS_PATH,
            Self::Wide(Layout::Focus) => "/ui/work/focus",
            Self::Wide(Layout::Inbox) => "/ui/work/inbox",
            Self::Wide(Layout::Board) => "/ui/work/board",
            Self::Wide(Layout::Wall) => "/ui/work/wall",
            Self::Wide(Layout::Thread) => "/ui/work/thread",
            Self::Narrow(NarrowLayout::Stack) => "/ui/work/stack",
            Self::Narrow(NarrowLayout::Rows) => "/ui/work/rows",
            Self::Narrow(NarrowLayout::Thumb) => "/ui/work/thumb",
            // Not a layout of its own: the wide one's screen, Classic's.
            Self::Narrow(NarrowLayout::Same) => super::reports::REPORTS_PATH,
        }
    }
}

impl Prefs {
    /// `member`'s choices over the labeler's team default over the
    /// instance's over the built-ins, field by field; the hidden sections
    /// are both rows' together.
    #[must_use]
    pub fn resolve(member: &Choices, labeler: &TeamDefault, instance: &TeamDefault) -> Self {
        let b = Self::default();
        let (l, i) = (&labeler.choices, &instance.choices);
        Self {
            layout: member.layout.or(l.layout).or(i.layout).unwrap_or(b.layout),
            narrow_layout: member
                .narrow_layout
                .or(l.narrow_layout)
                .or(i.narrow_layout)
                .unwrap_or(b.narrow_layout),
            density: member
                .density
                .or(l.density)
                .or(i.density)
                .unwrap_or(b.density),
            landing: member
                .landing
                .or(l.landing)
                .or(i.landing)
                .unwrap_or(b.landing),
            keys: member.keys.unwrap_or(b.keys),
            veil_classic: member.veil_classic.unwrap_or(b.veil_classic),
            hidden: Section::ALL
                .iter()
                .copied()
                .filter(|s| labeler.hidden.contains(s) || instance.hidden.contains(s))
                .collect(),
        }
    }

    /// Whether `s` is hidden.
    #[must_use]
    pub fn hides(&self, s: Section) -> bool {
        self.hidden.contains(&s)
    }

    /// The layout the preferences pick on `viewport`, built or not: on a
    /// narrow screen the narrow layout unless it is `same` or the member
    /// asked for the wide one (`force_wide`); else the wide layout.
    #[must_use]
    pub fn choose(&self, viewport: Viewport, force_wide: bool) -> Work {
        if viewport == Viewport::Narrow && !force_wide && self.narrow_layout != NarrowLayout::Same {
            Work::Narrow(self.narrow_layout)
        } else {
            Work::Wide(self.layout)
        }
    }

    /// [`Self::choose`], falling back to what exists: a narrow layout not
    /// built gives the wide one; a wide one not built (or hidden by the
    /// team) gives Classic.
    #[must_use]
    pub fn work_layout(&self, viewport: Viewport, force_wide: bool) -> Work {
        self.work_layout_in(viewport, force_wide, super::work::built)
    }

    /// [`Self::work_layout`], with `built` saying which layouts exist.
    #[must_use]
    pub fn work_layout_in(
        &self,
        viewport: Viewport,
        force_wide: bool,
        built: impl Fn(Work) -> bool,
    ) -> Work {
        let wide = |l: Layout| {
            if built(Work::Wide(l)) && !l.section().is_some_and(|s| self.hides(s)) {
                Work::Wide(l)
            } else {
                Work::Wide(Layout::Classic)
            }
        };
        match self.choose(viewport, force_wide) {
            Work::Narrow(n) if built(Work::Narrow(n)) => Work::Narrow(n),
            Work::Narrow(_) => wide(self.layout),
            Work::Wide(l) => wide(l),
        }
    }

    /// `did`'s preferences on labeler `labeler_id`.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn for_member(
        pool: &PgPool,
        did: &str,
        labeler_id: i64,
    ) -> Result<Self, sqlx::Error> {
        let row: Option<Row> =
            sqlx::query_as(&layers_sql("SELECT $1::text AS did, $2::bigint AS lab"))
                .bind(did)
                .bind(labeler_id)
                .fetch_optional(pool)
                .await?;
        Ok(row.map(Row::prefs).unwrap_or_default())
    }

    /// The preferences of the session whose token hashes to `token_hash`,
    /// on its labeler (a retired or deleted one counts as the primary, as
    /// [`super::session::standing`] has it); the built-ins without one.
    async fn for_session(pool: &PgPool, token_hash: &[u8]) -> Result<Self, sqlx::Error> {
        let row: Option<Row> = sqlx::query_as(&layers_sql(
            "SELECT s.did,
                    CASE WHEN l.state IN ('retired', 'deleted') THEN 1 ELSE s.labeler_id END AS lab
             FROM ui_session s LEFT JOIN labeler l ON l.id = s.labeler_id
             WHERE s.token_hash = $1 AND s.expires_at > clock_timestamp()",
        ))
        .bind(token_hash)
        .fetch_optional(pool)
        .await?;
        Ok(row.map(Row::prefs).unwrap_or_default())
    }
}

/// The three layers of one member on one labeler, `key` naming them
/// (`did`, `lab`).
fn layers_sql(key: &str) -> String {
    format!(
        "WITH k AS ({key})
         SELECT p.layout AS m_layout, p.narrow_layout AS m_narrow, p.density AS m_density,
                p.landing AS m_landing, p.keys AS m_keys, p.veil_classic AS m_veil,
                d.layout AS l_layout, d.narrow_layout AS l_narrow, d.density AS l_density,
                d.landing AS l_landing, d.hidden_sections AS l_hidden,
                i.layout AS i_layout, i.narrow_layout AS i_narrow, i.density AS i_density,
                i.landing AS i_landing, i.hidden_sections AS i_hidden
         FROM k
         LEFT JOIN ui_preference p ON p.member_did = k.did
         LEFT JOIN ui_team_default d ON d.labeler_id = k.lab
         LEFT JOIN ui_team_default i ON i.labeler_id IS NULL"
    )
}

#[derive(sqlx::FromRow)]
struct Row {
    m_layout: Option<String>,
    m_narrow: Option<String>,
    m_density: Option<String>,
    m_landing: Option<String>,
    m_keys: Option<bool>,
    m_veil: Option<bool>,
    l_layout: Option<String>,
    l_narrow: Option<String>,
    l_density: Option<String>,
    l_landing: Option<String>,
    l_hidden: Option<Vec<String>>,
    i_layout: Option<String>,
    i_narrow: Option<String>,
    i_density: Option<String>,
    i_landing: Option<String>,
    i_hidden: Option<Vec<String>>,
}

/// Stored names as choices; an unknown name is "not set".
fn choices(
    layout: Option<&str>,
    narrow: Option<&str>,
    density: Option<&str>,
    landing: Option<&str>,
) -> Choices {
    Choices {
        layout: layout.and_then(Layout::parse),
        narrow_layout: narrow.and_then(NarrowLayout::parse),
        density: density.and_then(Density::parse),
        landing: landing.and_then(Landing::parse),
        keys: None,
        veil_classic: None,
    }
}

fn sections(names: &[String]) -> Vec<Section> {
    Section::ALL
        .iter()
        .copied()
        .filter(|s| names.iter().any(|n| n == s.as_str()))
        .collect()
}

impl Row {
    fn prefs(self) -> Prefs {
        let member = Choices {
            keys: self.m_keys,
            veil_classic: self.m_veil,
            ..choices(
                self.m_layout.as_deref(),
                self.m_narrow.as_deref(),
                self.m_density.as_deref(),
                self.m_landing.as_deref(),
            )
        };
        let labeler = TeamDefault {
            choices: choices(
                self.l_layout.as_deref(),
                self.l_narrow.as_deref(),
                self.l_density.as_deref(),
                self.l_landing.as_deref(),
            ),
            hidden: sections(&self.l_hidden.unwrap_or_default()),
        };
        let instance = TeamDefault {
            choices: choices(
                self.i_layout.as_deref(),
                self.i_narrow.as_deref(),
                self.i_density.as_deref(),
                self.i_landing.as_deref(),
            ),
            hidden: sections(&self.i_hidden.unwrap_or_default()),
        };
        Prefs::resolve(&member, &labeler, &instance)
    }
}

type ChoiceRow = (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<bool>,
    Option<bool>,
);

/// `did`'s own choices, as stored (none set without a row).
///
/// # Errors
///
/// A database error.
pub async fn member_choices(pool: &PgPool, did: &str) -> Result<Choices, sqlx::Error> {
    let row: Option<ChoiceRow> = sqlx::query_as(
        "SELECT layout, narrow_layout, density, landing, keys, veil_classic
         FROM ui_preference WHERE member_did = $1",
    )
    .bind(did)
    .fetch_optional(pool)
    .await?;
    Ok(
        row.map_or_else(Choices::default, |(l, n, d, g, k, v)| Choices {
            keys: k,
            veil_classic: v,
            ..choices(l.as_deref(), n.as_deref(), d.as_deref(), g.as_deref())
        }),
    )
}

/// Save `c` as `did`'s own choices (its row only).
///
/// # Errors
///
/// A database error.
pub async fn save_member(pool: &PgPool, did: &str, c: &Choices) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO ui_preference (member_did, layout, narrow_layout, density, landing, keys,
                                    veil_classic, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, clock_timestamp())
         ON CONFLICT (member_did) DO UPDATE
           SET layout = EXCLUDED.layout, narrow_layout = EXCLUDED.narrow_layout,
               density = EXCLUDED.density, landing = EXCLUDED.landing, keys = EXCLUDED.keys,
               veil_classic = EXCLUDED.veil_classic, updated_at = EXCLUDED.updated_at",
    )
    .bind(did)
    .bind(c.layout.map(Layout::as_str))
    .bind(c.narrow_layout.map(NarrowLayout::as_str))
    .bind(c.density.map(Density::as_str))
    .bind(c.landing.map(Landing::as_str))
    .bind(c.keys)
    .bind(c.veil_classic)
    .execute(pool)
    .await?;
    Ok(())
}

type TeamRow = (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Vec<String>,
);

/// The team default of labeler `labeler` (`None`: the instance's), as
/// stored (nothing set without a row).
///
/// # Errors
///
/// A database error.
pub async fn team_default(pool: &PgPool, labeler: Option<i64>) -> Result<TeamDefault, sqlx::Error> {
    let row: Option<TeamRow> = sqlx::query_as(
        "SELECT layout, narrow_layout, density, landing, hidden_sections
         FROM ui_team_default WHERE coalesce(labeler_id, -1) = coalesce($1, -1)",
    )
    .bind(labeler)
    .fetch_optional(pool)
    .await?;
    Ok(
        row.map_or_else(TeamDefault::default, |(l, n, d, g, h)| TeamDefault {
            choices: choices(l.as_deref(), n.as_deref(), d.as_deref(), g.as_deref()),
            hidden: sections(&h),
        }),
    )
}

/// Save `t` as labeler `labeler`'s team default (`None`: the instance's),
/// written by `by`. The caller has checked the permission
/// ([`may_set_team_default`]).
///
/// # Errors
///
/// A database error.
pub async fn save_team_default(
    pool: &PgPool,
    labeler: Option<i64>,
    t: &TeamDefault,
    by: &str,
) -> Result<(), sqlx::Error> {
    let hidden: Vec<&str> = t.hidden.iter().map(|s| s.as_str()).collect();
    sqlx::query(
        "INSERT INTO ui_team_default (labeler_id, layout, narrow_layout, density, landing,
                                      hidden_sections, updated_by, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, clock_timestamp())
         ON CONFLICT ((coalesce(labeler_id, -1))) DO UPDATE
           SET layout = EXCLUDED.layout, narrow_layout = EXCLUDED.narrow_layout,
               density = EXCLUDED.density, landing = EXCLUDED.landing,
               hidden_sections = EXCLUDED.hidden_sections, updated_by = EXCLUDED.updated_by,
               updated_at = EXCLUDED.updated_at",
    )
    .bind(labeler)
    .bind(t.choices.layout.map(Layout::as_str))
    .bind(t.choices.narrow_layout.map(NarrowLayout::as_str))
    .bind(t.choices.density.map(Density::as_str))
    .bind(t.choices.landing.map(Landing::as_str))
    .bind(&hidden)
    .bind(by)
    .execute(pool)
    .await?;
    Ok(())
}

/// Whether `did` may set the team default of labeler `labeler` (`None`:
/// the instance's): `instance.members` for the instance's row,
/// `reports.manage` on that labeler for a labeler's.
///
/// # Errors
///
/// A database error.
pub async fn may_set_team_default(
    pool: &PgPool,
    did: &str,
    labeler: Option<i64>,
) -> Result<bool, sqlx::Error> {
    let mut conn = pool.acquire().await?;
    Ok(match labeler {
        None => roles::instance_grants(&mut conn, did)
            .await?
            .is_some_and(|g| g.has(Permission::InstanceMembers)),
        Some(id) => {
            let exists: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM labeler WHERE id = $1 AND state <> 'deleted')",
            )
            .bind(id)
            .fetch_one(&mut *conn)
            .await?;
            exists
                && umbrae_gate::sees(&mut conn, did, id).await?
                && roles::grants_on(&mut conn, did, id)
                    .await?
                    .is_some_and(|g| g.has(Permission::ReportsManage))
        }
    })
}

/// A pinned labeler (`queue_id` `None`) or queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pin {
    /// The labeler.
    pub labeler_id: i64,
    /// The queue on it, or `None` for the labeler itself.
    pub queue_id: Option<i32>,
}

/// `did`'s pins, labeler by labeler, each labeler's in their order:
/// labelers and live queues (a deleted queue's pin is left out).
///
/// # Errors
///
/// A database error.
pub async fn pins(pool: &PgPool, did: &str) -> Result<Vec<Pin>, sqlx::Error> {
    let rows: Vec<(i64, Option<i32>)> = sqlx::query_as(
        "SELECT p.labeler_id, p.queue_id FROM ui_pin p
         JOIN labeler l ON l.id = p.labeler_id AND l.state <> 'deleted'
         LEFT JOIN report_queue q ON q.id = p.queue_id
         WHERE p.member_did = $1 AND (p.queue_id IS NULL OR q.deleted_at IS NULL)
         ORDER BY p.labeler_id, p.position",
    )
    .bind(did)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(labeler_id, queue_id)| Pin {
            labeler_id,
            queue_id,
        })
        .collect())
}

/// Replace `did`'s pins on labeler `labeler` with `pinned`, in order
/// (`None`: the labeler itself). A queue not on that labeler is left out.
/// Its pins on other labelers stay.
///
/// # Errors
///
/// A database error.
pub async fn set_pins(
    pool: &PgPool,
    did: &str,
    labeler: i64,
    pinned: &[Option<i32>],
) -> Result<(), sqlx::Error> {
    let mut tx = crate::db::begin(pool).await?;
    sqlx::query("DELETE FROM ui_pin WHERE member_did = $1 AND labeler_id = $2")
        .bind(did)
        .bind(labeler)
        .execute(&mut *tx)
        .await?;
    for (position, queue) in (0i32..).zip(pinned) {
        sqlx::query(
            "INSERT INTO ui_pin (member_did, labeler_id, queue_id, position, created_at)
             SELECT $1, l.id, $3, $4, clock_timestamp() FROM labeler l
             WHERE l.id = $2
               AND ($3::int IS NULL
                    OR EXISTS (SELECT 1 FROM report_queue q WHERE q.id = $3 AND q.labeler_id = $2))
             ON CONFLICT DO NOTHING",
        )
        .bind(did)
        .bind(labeler)
        .bind(*queue)
        .bind(position)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await
}

tokio::task_local! {
    /// The preferences of the request being answered.
    static CURRENT: Prefs;
}

/// The middleware every `/ui` route runs under: the request's preferences,
/// read once from its session (the built-ins without one, and for the
/// static files and media, which render no page), for [`density`],
/// [`keys`] and [`hidden`]. A failed read is logged and gives the
/// built-ins: the page still renders.
pub async fn scope(pool: PgPool, req: Request, next: Next) -> Response {
    let path = req.uri().path();
    let renders = !path.starts_with("/ui/static/") && !path.starts_with("/ui/media/");
    let token = super::session::token_of(req.headers()).filter(|_| renders);
    let hash = token.as_deref().map(super::session::token_hash);
    let prefs = match &hash {
        Some(h) => Prefs::for_session(&pool, h).await.unwrap_or_else(|e| {
            tracing::warn!(event = "ui_prefs_read_failed", error = %crate::error::Error::from(e));
            Prefs::default()
        }),
        None => Prefs::default(),
    };
    SESSION
        .scope(hash, CURRENT.scope(prefs, next.run(req)))
        .await
}

tokio::task_local! {
    /// The session token's hash of the request being answered (a page that
    /// renders), for the header's per-member banners.
    static SESSION: Option<Vec<u8>>;
}

/// The request's session token hash, when it carries one (none outside a
/// request).
#[must_use]
pub fn session_hash() -> Option<Vec<u8>> {
    SESSION.try_with(Clone::clone).ok().flatten()
}

/// The request's preferences, or the built-ins outside a request (a
/// template rendered on its own).
#[must_use]
pub fn current() -> Prefs {
    CURRENT.try_with(Clone::clone).unwrap_or_default()
}

/// `<html data-density>`: the request's density.
#[must_use]
pub fn density() -> &'static str {
    CURRENT
        .try_with(|p| p.density)
        .unwrap_or(Density::Comfortable)
        .as_str()
}

/// `<html data-keys>`: `on` or `off`.
#[must_use]
pub fn keys() -> &'static str {
    if CURRENT.try_with(|p| p.keys).unwrap_or(true) {
        "on"
    } else {
        "off"
    }
}

/// `<html data-veil>`: `on` (post media blurred until shown, the default)
/// or `off` (the member sees it clear). Avatars are never blurred.
#[must_use]
pub fn veil() -> &'static str {
    if CURRENT.try_with(|p| p.veil_classic).unwrap_or(true) {
        "on"
    } else {
        "off"
    }
}

/// Whether the menu leaves out section `key` ([`Section`]'s names) for
/// this request.
#[must_use]
pub fn hidden(key: &str) -> bool {
    Section::parse(key).is_some_and(|s| CURRENT.try_with(|p| p.hides(s)).unwrap_or(false))
}

/// `GET /ui/static/viewport-1.js`: versioned, so cacheable.
pub async fn script() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, super::assets::IMMUTABLE),
        ],
        SCRIPT,
    )
        .into_response()
}

/// The preferences routes, chained onto `r`.
pub fn routes(r: axum::Router<UiState>) -> axum::Router<UiState> {
    r.route(PREFS_PATH, get(screen).post(save))
        .route(SWITCH_PATH, axum::routing::post(switch))
        .route(TEAM_DEFAULTS_PATH, get(team_screen).post(team_save))
        .route(SCRIPT_PATH, get(script))
}

/// One radio or checkbox choice.
#[derive(Debug)]
pub struct Opt {
    /// The field's value (empty: "not set").
    pub value: &'static str,
    /// Its label.
    pub label: String,
    /// Its one-line description.
    pub about: &'static str,
    /// Whether it is the current one.
    pub checked: bool,
}

/// One fieldset of choices; an empty one is not shown.
#[derive(Debug)]
pub struct Group {
    /// The field's name.
    pub name: &'static str,
    /// Its legend.
    pub legend: &'static str,
    /// The choices.
    pub opts: Vec<Opt>,
}

/// The choices of one field: "not set" first (labelled `unset`), then each
/// offered value. Empty (not shown) when fewer than two values are offered,
/// as there is nothing to choose.
fn group<T: Copy + PartialEq>(
    name: &'static str,
    legend: &'static str,
    unset: String,
    offered: &[T],
    current: Option<T>,
    show: impl Fn(T) -> (&'static str, &'static str, &'static str),
) -> Group {
    let mut opts = Vec::new();
    if offered.len() >= 2 {
        opts.push(Opt {
            value: "",
            label: unset,
            about: "",
            checked: current.is_none(),
        });
        for v in offered {
            let (value, label, about) = show(*v);
            opts.push(Opt {
                value,
                label: label.to_owned(),
                about,
                checked: current == Some(*v),
            });
        }
    }
    Group { name, legend, opts }
}

fn built_layouts() -> Vec<Layout> {
    Layout::ALL.iter().copied().filter(|l| l.built()).collect()
}

fn built_narrow() -> Vec<NarrowLayout> {
    NarrowLayout::ALL
        .iter()
        .copied()
        .filter(|l| l.built())
        .collect()
}

fn built_landings() -> Vec<Landing> {
    Landing::ALL.iter().copied().filter(|l| l.built()).collect()
}

fn densities() -> Vec<Density> {
    if DENSITY_SHIPPED {
        Density::ALL.to_vec()
    } else {
        Vec::new()
    }
}

/// The four choices a member and a team default share, with "not set"
/// labelled after what it falls back to (`fallback`).
fn shared_groups(c: &Choices, fallback: &Prefs, unset: &str) -> Vec<Group> {
    vec![
        group(
            "landing",
            "Open on",
            format!("{unset} ({})", fallback.landing.label()),
            &built_landings(),
            c.landing,
            |v| (v.as_str(), v.label(), v.about()),
        ),
        group(
            "layout",
            "Case layout",
            format!("{unset} ({})", fallback.layout.label()),
            &built_layouts(),
            c.layout,
            |v| (v.as_str(), v.label(), v.about()),
        ),
        group(
            "narrow_layout",
            "On a narrow screen",
            format!("{unset} ({})", fallback.narrow_layout.label()),
            &built_narrow(),
            c.narrow_layout,
            |v| (v.as_str(), v.label(), v.about()),
        ),
        group(
            "density",
            "Density",
            format!("{unset} ({})", fallback.density.label()),
            &densities(),
            c.density,
            |v| (v.as_str(), v.label(), v.about()),
        ),
    ]
}

fn switch_group(
    name: &'static str,
    legend: &'static str,
    shipped: bool,
    current: Option<bool>,
    builtin: bool,
    (on, off): (&'static str, &'static str),
) -> Group {
    let offered: &[bool] = if shipped { &[true, false] } else { &[] };
    let unset = format!(
        "The default ({})",
        if builtin { on } else { off }.to_lowercase()
    );
    group(name, legend, unset, offered, current, |v| {
        if v { ("on", on, "") } else { ("off", off, "") }
    })
}

/// The member's preferences screen, in three sections: Look (the theme,
/// kept per device, [`super::appearance`]), Layout and Start on (the
/// member's row). Each section is its own form, so saving one never
/// touches another's fields.
#[derive(askama::Template)]
#[template(path = "prefs.html")]
pub struct PrefsTemplate<'a> {
    /// The header.
    pub status: &'a StatusView,
    /// The member.
    pub did: &'a str,
    /// Its role.
    pub role: &'a str,
    /// The CSRF token (sign-out and the forms).
    pub csrf: &'a str,
    /// The section just saved (`look`, `layout`, `start`), `all` after a
    /// save of the whole row, else empty.
    pub saved: &'static str,
    /// The Look section's choices.
    pub look: super::appearance::Look,
    /// The Layout section's fieldsets (the empty ones are left out).
    pub layout_groups: Vec<Group>,
    /// The Start on section's fieldsets.
    pub start_groups: Vec<Group>,
}

/// A part of the member's row that one form saves ([`save`]'s `section`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    /// No `section`: every field, as the one form before the sections did.
    All,
    /// The Layout section.
    Layout,
    /// The Start on section.
    Start,
}

impl Part {
    /// From the form's `section`; `None` when unknown.
    fn parse(s: &str) -> Option<Self> {
        match s {
            "" => Some(Self::All),
            "layout" => Some(Self::Layout),
            "start" => Some(Self::Start),
            _ => None,
        }
    }

    /// Whether field `name` is in this part.
    fn has(self, name: &str) -> bool {
        match self {
            Self::All => true,
            Self::Layout => LAYOUT_FIELDS.contains(&name),
            Self::Start => START_FIELDS.contains(&name),
        }
    }
}

/// The Layout section's fields.
const LAYOUT_FIELDS: [&str; 5] = ["layout", "narrow_layout", "density", "keys", "veil_classic"];
/// The Start on section's fields.
const START_FIELDS: [&str; 1] = ["landing"];

/// A screen's query: `saved` after a save; on Team defaults, the row shown
/// (`scope=instance`, or `labeler`).
#[derive(Debug, Deserialize)]
pub struct PrefsQuery {
    saved: Option<String>,
    #[serde(default)]
    scope: String,
    labeler: Option<i64>,
}

/// `GET /ui/preferences`.
pub async fn screen(
    State(st): State<UiState>,
    headers: HeaderMap,
    Query(q): Query<PrefsQuery>,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let r = async {
        let mine = member_choices(&st.pool, &s.did).await?;
        // What "not set" gives: the team's defaults over the built-ins.
        let team = Prefs::for_member(&st.pool, "", s.labeler_id).await?;
        let status = StatusView::gather(&st.pool, &st.status).await?;
        Ok::<_, sqlx::Error>((mine, team, status))
    }
    .await;
    let (mine, team, status) = match r {
        Ok(v) => v,
        Err(e) => return crate::error::Error::from(e).into_response(),
    };
    let mut groups = shared_groups(&mine, &team, "The team's default");
    groups.push(switch_group(
        "keys",
        "Keyboard shortcuts",
        KEYS_SHIPPED,
        mine.keys,
        team.keys,
        ("On", "Off"),
    ));
    groups.push(switch_group(
        "veil_classic",
        "Media in posts",
        VEIL_SHIPPED,
        mine.veil_classic,
        team.veil_classic,
        ("Blurred until you show it", "Shown"),
    ));
    groups.retain(|g| !g.opts.is_empty());
    let (start_groups, layout_groups): (Vec<Group>, Vec<Group>) = groups
        .into_iter()
        .partition(|g| START_FIELDS.contains(&g.name));
    let saved = match q.saved.as_deref() {
        None => "",
        Some("look") => "look",
        Some("layout") => "layout",
        Some("start") => "start",
        Some(_) => "all",
    };
    no_store(render(
        StatusCode::OK,
        &PrefsTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            saved,
            look: super::appearance::Look::of(super::appearance::Theme::from_cookie(&headers)),
            layout_groups,
            start_groups,
        },
    ))
}

/// The refusal of a value a form does not offer.
pub const UNKNOWN_CHOICE: &str = "Unknown preference choice.";

/// `name`'s value over `current`: kept when the form does not offer the
/// field (`offered` empty), "not set" when empty, else one of `offered`.
fn pick<T: Copy + PartialEq>(
    f: &Fields,
    name: &str,
    offered: &[T],
    parse: impl Fn(&str) -> Option<T>,
    current: Option<T>,
) -> Result<Option<T>, ()> {
    if offered.len() < 2 {
        return Ok(current);
    }
    let v = f.get(name).trim();
    if v.is_empty() {
        return Ok(None);
    }
    parse(v).filter(|t| offered.contains(t)).map(Some).ok_or(())
}

fn on_off(v: &str) -> Option<bool> {
    match v {
        "on" => Some(true),
        "off" => Some(false),
        _ => None,
    }
}

/// The four shared fields of a form over `c`.
fn shared_fields(f: &Fields, c: &Choices) -> Result<Choices, ()> {
    Ok(Choices {
        landing: pick(f, "landing", &built_landings(), Landing::parse, c.landing)?,
        layout: pick(f, "layout", &built_layouts(), Layout::parse, c.layout)?,
        narrow_layout: pick(
            f,
            "narrow_layout",
            &built_narrow(),
            NarrowLayout::parse,
            c.narrow_layout,
        )?,
        density: pick(f, "density", &densities(), Density::parse, c.density)?,
        keys: c.keys,
        veil_classic: c.veil_classic,
    })
}

fn refused_choice() -> Response {
    no_store(page(StatusCode::BAD_REQUEST, "refused", UNKNOWN_CHOICE))
}

/// The member's row after form `f` saves part `part` over `c`: each field
/// of the part from the form ([`pick`]), every other field as stored.
fn member_fields(f: &Fields, part: Part, c: &Choices) -> Result<Choices, ()> {
    fn only<T>(on: bool, offered: Vec<T>) -> Vec<T> {
        if on { offered } else { Vec::new() }
    }
    let switches = || vec![true, false];
    let has = |name: &str| part.has(name);
    Ok(Choices {
        landing: pick(
            f,
            "landing",
            &only(has("landing"), built_landings()),
            Landing::parse,
            c.landing,
        )?,
        layout: pick(
            f,
            "layout",
            &only(has("layout"), built_layouts()),
            Layout::parse,
            c.layout,
        )?,
        narrow_layout: pick(
            f,
            "narrow_layout",
            &only(has("narrow_layout"), built_narrow()),
            NarrowLayout::parse,
            c.narrow_layout,
        )?,
        density: pick(
            f,
            "density",
            &only(has("density"), densities()),
            Density::parse,
            c.density,
        )?,
        keys: pick(
            f,
            "keys",
            &only(has("keys") && KEYS_SHIPPED, switches()),
            on_off,
            c.keys,
        )?,
        veil_classic: pick(
            f,
            "veil_classic",
            &only(has("veil_classic") && VEIL_SHIPPED, switches()),
            on_off,
            c.veil_classic,
        )?,
    })
}

/// `POST /ui/preferences` (CSRF): the member's own row, from the fields
/// the screen offers; a field it does not offer keeps its stored value.
/// `section` (`layout` or `start`) names the one section the form saves:
/// the other sections' fields keep their stored values, and the answer goes
/// back to that section. Without it, every offered field is saved.
pub async fn save(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(r) = csrf_refusal(&s, &headers, csrf_field(&body).as_deref()) {
        return r;
    }
    let f = Fields::parse(&body);
    let section = f.get("section").trim().to_owned();
    let Some(part) = Part::parse(&section) else {
        return refused_choice();
    };
    let current = match member_choices(&st.pool, &s.did).await {
        Ok(c) => c,
        Err(e) => return crate::error::Error::from(e).into_response(),
    };
    let Ok(next) = member_fields(&f, part, &current) else {
        return refused_choice();
    };
    if let Err(e) = save_member(&st.pool, &s.did, &next).await {
        return crate::error::Error::from(e).into_response();
    }
    tracing::info!(event = "ui_prefs_saved", did = %s.did, section = %section);
    let back = match part {
        Part::All => format!("{PREFS_PATH}?saved=1"),
        _ => format!("{PREFS_PATH}?saved={section}#{section}"),
    };
    no_store(see_other(&back))
}

/// Where the case layouts' switcher posts.
pub const SWITCH_PATH: &str = "/ui/preferences/layout";

/// One layout in the switcher.
#[derive(Debug)]
pub struct SwitchOpt {
    /// Its name (the button's value).
    pub value: &'static str,
    /// Its label.
    pub label: &'static str,
    /// The layout the page is in.
    pub current: bool,
}

/// The layout switcher in a case layout's header (and on Classic's Reports
/// screen): the layout the page is in, and the others a press switches to.
#[derive(Debug)]
pub struct Switcher {
    /// The field it sets: `layout` on a wide-screen layout, `narrow_layout`
    /// on a narrow-screen one.
    pub field: &'static str,
    /// The current layout's label.
    pub label: &'static str,
    /// The layouts offered, the current one among them.
    pub opts: Vec<SwitchOpt>,
    /// The page it is on, for the queue and tab to carry over.
    pub return_to: String,
}

/// The switcher of the page in layout `from` (a [`Layout`] or
/// [`NarrowLayout`] name): only built layouts, and on a wide screen none
/// the team hides; `None` when there is no other layout to switch to.
#[must_use]
pub fn switcher(from: impl AsRef<str>) -> Option<Switcher> {
    let from = from.as_ref();
    let hidden = |l: Layout| l.section().is_some_and(|s| current().hides(s));
    let (field, label, opts): (_, _, Vec<SwitchOpt>) = if let Some(at) = Layout::parse(from) {
        let opts = built_layouts()
            .into_iter()
            .filter(|l| *l == at || !hidden(*l))
            .map(|l| SwitchOpt {
                value: l.as_str(),
                label: l.label(),
                current: l == at,
            })
            .collect();
        ("layout", at.label(), opts)
    } else {
        let at = NarrowLayout::parse(from)?;
        let opts = built_narrow()
            .into_iter()
            .map(|l| SwitchOpt {
                value: l.as_str(),
                label: if l == NarrowLayout::Same {
                    "Your wide-screen layout"
                } else {
                    l.label()
                },
                current: l == at,
            })
            .collect();
        ("narrow_layout", at.label(), opts)
    };
    (opts.len() >= 2).then(|| Switcher {
        field,
        label,
        opts,
        return_to: super::nav::here(),
    })
}

/// `POST /ui/preferences/layout` (CSRF): `layout` or `narrow_layout`, one
/// built layout, checked as the preferences save checks it, and
/// `return_to`, checked by [`super::nav::return_to`]. Saves that one field
/// of the member's row and lands in the new layout, with the queue and tab
/// of `return_to` carried over. "Not set", an unknown layout or one not
/// built is refused, and nothing is saved.
pub async fn switch(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(r) = csrf_refusal(&s, &headers, csrf_field(&body).as_deref()) {
        return r;
    }
    let f = Fields::parse(&body);
    let current_row = match member_choices(&st.pool, &s.did).await {
        Ok(c) => c,
        Err(e) => return crate::error::Error::from(e).into_response(),
    };
    // The new layout over the request's resolved preferences, for where
    // the answer lands.
    let mut p = current();
    let (next, viewport) = if f.get("layout").trim().is_empty() {
        match pick(
            &f,
            "narrow_layout",
            &built_narrow(),
            NarrowLayout::parse,
            None,
        ) {
            Ok(Some(n)) => {
                p.narrow_layout = n;
                let row = Choices {
                    narrow_layout: Some(n),
                    ..current_row
                };
                (row, Viewport::Narrow)
            }
            _ => return refused_choice(),
        }
    } else {
        match pick(&f, "layout", &built_layouts(), Layout::parse, None) {
            Ok(Some(l)) => {
                p.layout = l;
                let row = Choices {
                    layout: Some(l),
                    ..current_row
                };
                (row, Viewport::Wide)
            }
            _ => return refused_choice(),
        }
    };
    if let Err(e) = save_member(&st.pool, &s.did, &next).await {
        return crate::error::Error::from(e).into_response();
    }
    tracing::info!(event = "ui_layout_switched", did = %s.did);
    // Land in the new layout as `/ui/work` would open it, on the kind of
    // screen the switch was made for (a layout the team hides opens
    // Classic).
    let w = p.work_layout(viewport, false);
    let from = super::nav::return_to(f.get(super::nav::RETURN_TO)).unwrap_or_default();
    let query = from.split_once('?').map_or("", |(_, q)| q);
    let query = query.split('#').next().unwrap_or_default();
    let mut q = super::work::WorkQuery::default();
    for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
        match &*k {
            "queue" => q.queue = Some(v.into_owned()),
            "tab" => q.tab = Some(v.into_owned()),
            _ => {}
        }
    }
    no_store(see_other(&super::work::target(w, &q)))
}

/// A labeler in the Team defaults selector.
#[derive(Debug)]
pub struct LabelerRow {
    /// Its id.
    pub id: i64,
    /// Its name.
    pub name: String,
    /// The one shown.
    pub current: bool,
}

/// One hidden-section checkbox.
#[derive(Debug)]
pub struct SectionBox {
    /// The section's name (the value).
    pub value: &'static str,
    /// Its label.
    pub label: &'static str,
    /// Hidden by this row.
    pub checked: bool,
}

/// Configure → Team defaults.
#[derive(askama::Template)]
#[template(path = "team_defaults.html")]
pub struct TeamDefaultsTemplate<'a> {
    /// The header.
    pub status: &'a StatusView,
    /// The member.
    pub did: &'a str,
    /// Its role.
    pub role: &'a str,
    /// The CSRF token (sign-out and the form).
    pub csrf: &'a str,
    /// Just saved.
    pub saved: bool,
    /// The instance-wide row is the one shown.
    pub instance: bool,
    /// The labeler shown (when not the instance's row).
    pub labeler_name: String,
    /// The form's scope field: `instance` or the labeler id.
    pub scope: String,
    /// The labelers whose rows the member may see here.
    pub labelers: Vec<LabelerRow>,
    /// Whether the member may change the row shown.
    pub edit: bool,
    /// The fieldsets offered.
    pub groups: Vec<Group>,
    /// The hidden-section checkboxes.
    pub sections: Vec<SectionBox>,
}

/// The labelers the member sees, by id.
async fn seen_labelers(pool: &PgPool, did: &str) -> Result<Vec<(i64, String)>, sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT l.id, l.display_name FROM labeler l
         WHERE l.state <> 'deleted' AND l.hidden_at IS NULL AND {}
         ORDER BY l.id",
        umbrae_gate::sees_sql("l", "$1")
    ))
    .bind(did)
    .fetch_all(pool)
    .await
}

/// The row a Team defaults request names: `scope=instance` is the
/// instance's (`None`), else `labeler`, else the session's labeler.
fn named_row(scope: &str, labeler: Option<i64>, session_labeler: i64) -> Option<i64> {
    if scope == "instance" {
        None
    } else {
        Some(labeler.unwrap_or(session_labeler))
    }
}

/// `GET /ui/configure/team-defaults`: one row (the session's labeler's
/// unless the query names another, or the instance's), editable by a
/// member who may set it, read only otherwise.
pub async fn team_screen(
    State(st): State<UiState>,
    headers: HeaderMap,
    Query(q): Query<PrefsQuery>,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let row = named_row(&q.scope, q.labeler, s.labeler_id);
    let r = async {
        let seen = seen_labelers(&st.pool, &s.did).await?;
        let edit = may_set_team_default(&st.pool, &s.did, row).await?;
        let stored = team_default(&st.pool, row).await?;
        // What "not set" gives: for a labeler's row, the instance's over
        // the built-ins; for the instance's, the built-ins.
        let fallback = match row {
            Some(_) => {
                let i = team_default(&st.pool, None).await?;
                Prefs::resolve(&Choices::default(), &TeamDefault::default(), &i)
            }
            None => Prefs::default(),
        };
        let status = StatusView::gather(&st.pool, &st.status).await?;
        Ok::<_, sqlx::Error>((seen, edit, stored, fallback, status))
    }
    .await;
    let (seen, edit, stored, fallback, status) = match r {
        Ok(v) => v,
        Err(e) => return crate::error::Error::from(e).into_response(),
    };
    // A labeler the member does not see is answered as an unknown one.
    let labeler_name = match row {
        Some(id) => match seen.iter().find(|(l, _)| *l == id) {
            Some((_, name)) => name.clone(),
            None => {
                return no_store(page(StatusCode::NOT_FOUND, "not found", "No such labeler."));
            }
        },
        None => String::new(),
    };
    let unset = if row.is_some() {
        "Not set: the instance's default"
    } else {
        "Not set: cairn's default"
    };
    let mut groups = shared_groups(&stored.choices, &fallback, unset);
    groups.retain(|g| !g.opts.is_empty());
    no_store(render(
        StatusCode::OK,
        &TeamDefaultsTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            saved: q.saved.is_some(),
            instance: row.is_none(),
            labeler_name,
            scope: row.map_or_else(|| "instance".to_owned(), |id| id.to_string()),
            labelers: seen
                .into_iter()
                .map(|(id, name)| LabelerRow {
                    current: row == Some(id),
                    id,
                    name,
                })
                .collect(),
            edit,
            groups,
            sections: Section::ALL
                .iter()
                .copied()
                .filter(|x| x.offered())
                .map(|x| SectionBox {
                    value: x.as_str(),
                    label: x.label(),
                    checked: stored.hidden.contains(&x),
                })
                .collect(),
        },
    ))
}

/// The refusal of a team default the member may not set.
pub const NOT_YOURS: &str = "Setting this row's defaults needs instance.members for the \
     instance-wide row, or reports.manage on the labeler for a labeler's row.";

/// `POST /ui/configure/team-defaults` (CSRF): `scope` (`instance` or a
/// labeler id), the offered choices and `hidden` per hidden section. A
/// section not offered keeps its stored state.
pub async fn team_save(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(r) = csrf_refusal(&s, &headers, csrf_field(&body).as_deref()) {
        return r;
    }
    let f = Fields::parse(&body);
    let row = match f.get("scope").trim() {
        "instance" => None,
        id => match id.parse::<i64>() {
            Ok(id) => Some(id),
            Err(_) => return refused_choice(),
        },
    };
    let r = async {
        if !may_set_team_default(&st.pool, &s.did, row).await? {
            return Ok(None);
        }
        Ok::<_, sqlx::Error>(Some(team_default(&st.pool, row).await?))
    }
    .await;
    let current = match r {
        Ok(Some(c)) => c,
        Ok(None) => {
            tracing::warn!(event = "ui_team_default_refused", did = %s.did, labeler = ?row);
            return no_store(page(StatusCode::FORBIDDEN, "refused", NOT_YOURS));
        }
        Err(e) => return crate::error::Error::from(e).into_response(),
    };
    let Ok(choices) = shared_fields(&f, &current.choices) else {
        return refused_choice();
    };
    let named = f.all("hidden");
    let mut hidden = Vec::new();
    for n in &named {
        match Section::parse(n) {
            Some(x) if x.offered() => {}
            _ => return refused_choice(),
        }
    }
    for x in Section::ALL.iter().copied() {
        let on = if x.offered() {
            named.iter().any(|n| n == x.as_str())
        } else {
            current.hidden.contains(&x)
        };
        if on {
            hidden.push(x);
        }
    }
    let next = TeamDefault { choices, hidden };
    if let Err(e) = save_team_default(&st.pool, row, &next, &s.did).await {
        return crate::error::Error::from(e).into_response();
    }
    tracing::info!(event = "ui_team_default_saved", did = %s.did, labeler = ?row);
    let back = match row {
        None => format!("{TEAM_DEFAULTS_PATH}?scope=instance&saved=1"),
        Some(id) => format!("{TEAM_DEFAULTS_PATH}?labeler={id}&saved=1"),
    };
    no_store(see_other(&back))
}

#[cfg(test)]
mod tests;
