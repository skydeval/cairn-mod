//! One labeler on three layers: Public, Kryphocron and Umbrae.
//!
//! A moderation labeler's Umbrae layer is a labeler row of its own
//! (`labeler.umbrae_twin_of`), but the screens never ask a member to pick
//! it. A request about one subject, or one report, is carried out on the
//! layer that subject belongs to
//! ([`crate::model::labeler::umbrae_gate::acting_for`]): an Umbrae post or
//! repost on the Umbrae layer, everything else on the labeler itself. The
//! session is seated there for that one request ([`for_subject`],
//! [`for_report`]); `ui_session.labeler_id` does not change.
//!
//! The storage rule is unchanged: what is done to an Umbrae subject is stored
//! on the Umbrae layer's row, never on the labeler's own, whose public API
//! and label stream never carry it. The member's grants are the same on
//! both, since an Umbrae layer's team is its labeler's.
//!
//! **The lists** (Home, Reports, Queue, the case layouts) show every report
//! of the selected labeler in one place: its public, kryphocron and Umbrae
//! layers together, the Umbrae layer's rows read in beside the labeler's
//! own, each row marked with its layer. Nobody switches to a layer. The
//! side menu has a **Kryphocron** and an **Umbrae** link under Home and
//! under Reports, for the layers the labeler has ([`sub_links`]): each
//! shows that layer's reports alone (`?layer=`, [`Layer`]), and Home and
//! Reports themselves show everything. The session never sits on the
//! Umbrae layer's row: Configure, Queues and Templates always act on the
//! labeler.

#![deny(clippy::wildcard_enum_match_arm)]

use axum::http::HeaderMap;
use axum::response::Response;
use sqlx::PgPool;

use super::nav;
use super::session::Session;
use crate::model::labeler::umbrae_gate::{self, Acting};
use crate::model::subject::{Subject, SubjectKind, UmbraeKind};

/// The query parameter that narrows a list to one layer.
pub const PARAM: &str = "layer";

/// A list's layer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Layer {
    /// Every layer of the labeler.
    #[default]
    All,
    /// Accounts and public records.
    Public,
    /// kryphocron posts.
    Kryphocron,
    /// Umbrae posts and reposts.
    Umbrae,
}

impl Layer {
    /// The layer a link names; anything else is [`Layer::All`].
    #[must_use]
    pub fn parse(s: &str) -> Self {
        match s {
            "public" => Self::Public,
            "kryphocron" => Self::Kryphocron,
            "umbrae" => Self::Umbrae,
            _ => Self::All,
        }
    }

    /// Its name in a link (empty for every layer).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "",
            Self::Public => "public",
            Self::Kryphocron => "kryphocron",
            Self::Umbrae => "umbrae",
        }
    }

    /// Its name on the screens.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Public => "Public",
            Self::Kryphocron => "Kryphocron",
            Self::Umbrae => "Umbrae",
        }
    }

    /// The layer `subject` belongs to.
    #[must_use]
    pub fn of(subject: &Subject) -> Self {
        if subject.umbrae_uri().is_some() {
            Self::Umbrae
        } else if subject.is_kryphocron_post() {
            Self::Kryphocron
        } else {
            Self::Public
        }
    }
}

tokio::task_local! {
    /// The layers the selected labeler has beside its public one, for the
    /// request being answered ([`note`]).
    static HAS: std::sync::Mutex<Vec<Layer>>;
}

/// Run `f` (a `/ui` request) with room for its labeler's layers.
pub async fn scope<F: Future>(f: F) -> F::Output {
    HAS.scope(std::sync::Mutex::new(Vec::new()), f).await
}

/// The layers the selected labeler has beside its public one (Kryphocron,
/// Umbrae), as [`note`] found them; none outside a signed-in request.
#[must_use]
pub fn has() -> Vec<Layer> {
    HAS.try_with(|h| h.lock().map(|h| h.clone()).unwrap_or_default())
        .unwrap_or_default()
}

/// Note the layers session `s`'s labeler has, for the side menu's links and
/// the rows' marks: Kryphocron with a kryphocron twin, Umbrae while its
/// Umbrae layer is on and the member sees it.
///
/// # Errors
///
/// A database error.
pub async fn note(pool: &PgPool, s: &Session) -> Result<(), sqlx::Error> {
    let kryphocron: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM labeler_identity
                        WHERE labeler_id = $1 AND side = 'kryphocron')",
    )
    .bind(s.labeler_id)
    .fetch_one(pool)
    .await?;
    let mut found = Vec::new();
    if kryphocron {
        found.push(Layer::Kryphocron);
    }
    if s.umbrae.is_some() {
        found.push(Layer::Umbrae);
    }
    let _ = HAS.try_with(|h| {
        if let Ok(mut h) = h.lock() {
            *h = found;
        }
    });
    Ok(())
}

/// The mark a list row carries for `subject`'s layer; empty where the
/// labeler has its public layer only.
#[must_use]
pub fn mark(subject: &Subject) -> &'static str {
    if has().is_empty() {
        ""
    } else {
        Layer::of(subject).label()
    }
}

/// One layer link of the side menu, under Home or Reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubLink {
    /// The layer's name.
    pub label: &'static str,
    /// The list, narrowed to the layer.
    pub href: String,
    /// The page shown.
    pub current: bool,
}

/// The side menu's layer links under the item at `base` (`/ui`,
/// `/ui/reports`): one per layer the labeler has beside its public one.
/// `on_page` is whether the request is that item's page.
#[must_use]
pub fn sub_links(base: &str, on_page: impl std::borrow::Borrow<bool>) -> Vec<SubLink> {
    let on_page = *on_page.borrow();
    let asked = asked();
    has()
        .into_iter()
        .map(|l| SubLink {
            label: l.label(),
            href: format!("{base}?{PARAM}={}", l.as_str()),
            current: on_page && asked == l,
        })
        .collect()
}

/// The layer the request's `?layer=` names.
#[must_use]
pub fn asked() -> Layer {
    Layer::parse(&nav::layer_param())
}

/// The layer the page a partial belongs to was asked for: the request's
/// own `?layer=`, else its `Referer`'s (a refresh of part of a page).
#[must_use]
pub fn asked_of_page() -> Layer {
    let own = asked();
    if own != Layer::All {
        return own;
    }
    nav::referer()
        .and_then(|r| {
            let query = r.split_once('?')?.1.to_owned();
            url::form_urlencoded::parse(query.as_bytes())
                .find(|(k, _)| k == PARAM)
                .map(|(_, v)| Layer::parse(&v))
        })
        .unwrap_or_default()
}

/// The SQL test that `column` (a `labeler_id`) is labeler `param`'s own row
/// or its Umbrae layer's (`param` a bind such as `$2`): one report or
/// status looked up from a list that reads both.
#[must_use]
pub fn own_rows_sql(column: &str, param: &str) -> String {
    format!(
        "({column} = {param} OR {column} IN (
             SELECT own_t.id FROM labeler own_t
             WHERE own_t.umbrae_twin_of = {param} AND own_t.state = 'active'))"
    )
}

/// Session `s` reading layer `layer` of its labeler: every layer as it is;
/// one the labeler has, narrowed to it (the Umbrae layer seated on that
/// layer's row for the read); one it does not have, every layer.
#[must_use]
pub fn on(s: &Session, layer: Layer) -> Session {
    match layer {
        Layer::All => s.clone(),
        Layer::Public => s.narrowed(false),
        Layer::Kryphocron if has().contains(&Layer::Kryphocron) => s.narrowed(true),
        Layer::Kryphocron => s.clone(),
        Layer::Umbrae => s.umbrae.map_or_else(|| s.clone(), |id| s.seated_on(id)),
    }
}

/// The signed-in session of a list request, reading the layer its
/// `?layer=` names ([`on`]); every layer without one.
///
/// # Errors
///
/// The sign-in redirect or refusal.
pub async fn signed_in(pool: &PgPool, headers: &HeaderMap) -> Result<Session, Response> {
    let s = super::signed_in(pool, headers).await?;
    Ok(on(&s, asked()))
}

/// Which layer carries out session `s`'s work on `subject`.
///
/// # Errors
///
/// A database error.
pub async fn acting(pool: &PgPool, s: &Session, subject: &Subject) -> Result<Acting, sqlx::Error> {
    let mut conn = pool.acquire().await?;
    umbrae_gate::acting_for(&mut conn, s.labeler_id, subject.umbrae_uri().is_some()).await
}

/// Session `s` seated on the layer that carries out its work on `subject`
/// (itself when the subject is its own layer's, and when no layer takes it:
/// the screens then say [`umbrae_gate::NO_UMBRAE_LAYER`]).
///
/// # Errors
///
/// A database error.
pub async fn for_subject(
    pool: &PgPool,
    s: &Session,
    subject: &Subject,
) -> Result<Session, sqlx::Error> {
    Ok(match acting(pool, s, subject).await? {
        Acting::Other(id) => s.seated_on(id),
        Acting::Same | Acting::NoLayer => s.clone(),
    })
}

/// Session `s` seated on report `id`'s labeler when that is the other layer
/// of the session's labeler (its Umbrae layer, or the labeler an Umbrae
/// layer belongs to); `s` itself otherwise, so another labeler's report
/// stays not found.
///
/// # Errors
///
/// A database error.
pub async fn for_report(pool: &PgPool, s: &Session, id: i64) -> Result<Session, sqlx::Error> {
    if !umbrae_gate::SUPPORTED {
        return Ok(s.clone());
    }
    let other: Option<i64> = sqlx::query_scalar(
        "SELECT r.labeler_id FROM report r JOIN labeler rl ON rl.id = r.labeler_id
         WHERE r.id = $1 AND r.labeler_id <> $2 AND rl.state = 'active'
           AND (rl.umbrae_twin_of = $2
                OR rl.id = (SELECT me.umbrae_twin_of FROM labeler me WHERE me.id = $2))",
    )
    .bind(id)
    .bind(s.labeler_id)
    .fetch_optional(pool)
    .await?;
    Ok(other.map_or_else(|| s.clone(), |id| s.seated_on(id)))
}

/// What kind of subject `subject` is, for a log line: never its URI or DID.
pub fn subject_kind(subject: &Subject) -> &'static str {
    match subject.kind() {
        SubjectKind::Account => "account",
        SubjectKind::Record(_) if subject.is_kryphocron_post() => "kryphocron_post",
        SubjectKind::Record(_) => "record",
        SubjectKind::Message { .. } => "message",
        SubjectKind::Convo { .. } => "conversation",
        SubjectKind::Umbrae(h) => match h.kind() {
            Some(UmbraeKind::Post) => "umbrae_post",
            Some(UmbraeKind::Repost) => "umbrae_repost",
            None => "umbrae_record",
        },
    }
}
