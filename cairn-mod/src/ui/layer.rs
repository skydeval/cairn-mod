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
//! **The lists** (Reports, Queue, the case layouts) read every layer of the
//! selected labeler together, each row marked with its layer, or one layer
//! at a time: **All**, **Public**, **Kryphocron**, **Umbrae** ([`Layer`]). A
//! layer the labeler does not have is not offered, and a labeler with one
//! layer shows no choice. The choice is a cookie ([`COOKIE`], set by
//! `GET /ui/layer`), so it holds across the lists, their filters and their
//! pages; only the lists read it ([`signed_in`]). The session itself never
//! sits on the Umbrae layer's row: Configure, Queues and Templates always
//! act on the labeler.

#![deny(clippy::wildcard_enum_match_arm)]

use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use sqlx::PgPool;

use super::session::Session;
use super::{UiState, nav, no_store, see_other};
use crate::model::labeler::umbrae_gate::{self, Acting};
use crate::model::subject::{HiddenKind, Subject, SubjectKind};

/// `GET /ui/layer?layer=&to=`: choose the lists' layer.
pub const LAYER_PATH: &str = "/ui/layer";
/// The cookie holding the lists' layer.
pub const COOKIE: &str = "cairn_layer";

/// A list's layer sub-category.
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
    /// The layer a link or the cookie names; anything else is
    /// [`Layer::All`].
    #[must_use]
    pub fn parse(s: &str) -> Self {
        match s {
            "public" => Self::Public,
            "kryphocron" => Self::Kryphocron,
            "umbrae" => Self::Umbrae,
            _ => Self::All,
        }
    }

    /// Its name in a link and in the cookie.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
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
        if subject.hidden_uri().is_some() {
            Self::Umbrae
        } else if subject.is_private_post() {
            Self::Kryphocron
        } else {
            Self::Public
        }
    }
}

/// One layer tab above a list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayerTab {
    /// The layer's name.
    pub label: &'static str,
    /// The link that chooses it and comes back.
    pub href: String,
    /// The layer shown.
    pub current: bool,
}

tokio::task_local! {
    /// The layer tabs of the list being answered.
    static TABS: std::sync::Mutex<Vec<LayerTab>>;
}

/// Run `f` (a `/ui` request) with room for its list's layer tabs.
pub async fn scope<F: Future>(f: F) -> F::Output {
    TABS.scope(std::sync::Mutex::new(Vec::new()), f).await
}

/// The layer tabs of the list being answered: empty outside a list, and
/// for a labeler with one layer.
#[must_use]
pub fn tabs() -> Vec<LayerTab> {
    TABS.try_with(|t| t.lock().map(|t| t.clone()).unwrap_or_default())
        .unwrap_or_default()
}

/// The mark a list row carries for `subject`'s layer; empty where the
/// labeler has one layer ([`tabs`]).
#[must_use]
pub fn mark(subject: &Subject) -> &'static str {
    let layered = TABS
        .try_with(|t| t.lock().is_ok_and(|t| !t.is_empty()))
        .unwrap_or(false);
    if layered {
        Layer::of(subject).label()
    } else {
        ""
    }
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

/// The layer the request's cookie names.
#[must_use]
pub fn chosen(headers: &HeaderMap) -> Layer {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|c| c.trim().split_once('='))
        .find(|(k, _)| *k == COOKIE)
        .map_or(Layer::All, |(_, v)| Layer::parse(v))
}

/// Session `s` reading layer `layer` of its labeler: every layer as it is,
/// one of the labeler's own two narrowed to it, the Umbrae layer seated on
/// that layer's row (as it is, when the labeler has none).
#[must_use]
pub fn on(s: &Session, layer: Layer) -> Session {
    match layer {
        Layer::All => s.clone(),
        Layer::Public => s.narrowed(false),
        Layer::Kryphocron => s.narrowed(true),
        Layer::Umbrae => s.umbrae.map_or_else(|| s.clone(), |id| s.seated_on(id)),
    }
}

/// The layers session `s`'s labeler has, in tab order; one entry (All)
/// when it has only its public layer.
///
/// # Errors
///
/// A database error.
pub async fn offered(pool: &PgPool, s: &Session) -> Result<Vec<Layer>, sqlx::Error> {
    let kryphocron: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM labeler_identity
                        WHERE labeler_id = $1 AND side = 'private')",
    )
    .bind(s.labeler_id)
    .fetch_one(pool)
    .await?;
    let mut out = vec![Layer::All];
    if kryphocron || s.umbrae.is_some() {
        out.push(Layer::Public);
    }
    if kryphocron {
        out.push(Layer::Kryphocron);
    }
    if s.umbrae.is_some() {
        out.push(Layer::Umbrae);
    }
    Ok(out)
}

/// Session `s` for a list: on the layer the request's cookie chooses, when
/// its labeler has that layer (else every layer), with the list's tabs
/// noted for the page ([`tabs`]).
///
/// # Errors
///
/// A database error.
pub async fn for_list(
    pool: &PgPool,
    s: &Session,
    headers: &HeaderMap,
) -> Result<Session, sqlx::Error> {
    let offered = offered(pool, s).await?;
    let want = chosen(headers);
    let layer = if offered.contains(&want) {
        want
    } else {
        Layer::All
    };
    let here = nav::here();
    let made: Vec<LayerTab> = if offered.len() > 1 {
        offered
            .iter()
            .map(|l| LayerTab {
                label: l.label(),
                href: super::screens::href(
                    LAYER_PATH,
                    &[("layer", l.as_str()), ("to", here.as_str())],
                ),
                current: *l == layer,
            })
            .collect()
    } else {
        Vec::new()
    };
    let _ = TABS.try_with(|t| {
        if let Ok(mut t) = t.lock() {
            *t = made;
        }
    });
    Ok(on(s, layer))
}

/// The signed-in session of a list request, on its layer ([`for_list`]).
///
/// # Errors
///
/// The sign-in redirect or refusal, or a database error's page.
pub async fn signed_in(pool: &PgPool, headers: &HeaderMap) -> Result<Session, Response> {
    let s = super::signed_in(pool, headers).await?;
    for_list(pool, &s, headers)
        .await
        .map_err(|e| crate::error::Error::from(e).into_response())
}

/// `GET /ui/layer`'s query.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct LayerQuery {
    /// The layer to show.
    pub layer: String,
    /// The list to go back to.
    pub to: String,
}

/// `GET /ui/layer?layer=&to=`: note the lists' layer in a cookie and go
/// back to the list. It changes what the member's own lists show and
/// nothing else, so it is a link.
pub async fn choose(
    State(st): State<UiState>,
    headers: HeaderMap,
    Query(q): Query<LayerQuery>,
) -> Response {
    if let Err(r) = super::signed_in(&st.pool, &headers).await {
        return r;
    }
    let layer = Layer::parse(&q.layer);
    let to = nav::return_to_or(&q.to, super::reports::REPORTS_PATH);
    let mut r = no_store(see_other(to));
    let cookie = format!(
        "{COOKIE}={}; HttpOnly; Secure; SameSite=Lax; Path=/ui; Max-Age=31536000",
        layer.as_str()
    );
    if let Ok(v) = HeaderValue::from_str(&cookie) {
        r.headers_mut().append(header::SET_COOKIE, v);
    }
    r
}

/// Which layer carries out session `s`'s work on `subject`.
///
/// # Errors
///
/// A database error.
pub async fn acting(pool: &PgPool, s: &Session, subject: &Subject) -> Result<Acting, sqlx::Error> {
    let mut conn = pool.acquire().await?;
    umbrae_gate::acting_for(&mut conn, s.labeler_id, subject.hidden_uri().is_some()).await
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
        SubjectKind::Record(_) if subject.is_private_post() => "kryphocron_post",
        SubjectKind::Record(_) => "record",
        SubjectKind::Message { .. } => "message",
        SubjectKind::Convo { .. } => "conversation",
        SubjectKind::Hidden(h) => match h.kind() {
            Some(HiddenKind::Post) => "hidden_post",
            Some(HiddenKind::Repost) => "hidden_repost",
            None => "hidden_record",
        },
    }
}
