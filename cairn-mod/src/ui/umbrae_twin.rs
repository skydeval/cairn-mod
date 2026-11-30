//! A moderation labeler's Umbrae tab: its Umbrae layer (its Umbrae twin,
//! [`crate::private_labeler::twin`]) turned on or off, its serving apps,
//! communities and audiences, and the sign-in for in-space writes (the
//! twin's kept session, [`super::label_writer`], keyed by the twin's own
//! id). The twin is a labeler row of its own, but no screen lists it as a
//! labeler: it is this tab.
//!
//! Every change needs `labeler.setup` on the labeler and the CSRF token,
//! and is audited on the twin's chain (`umbrae_twin_on`, `umbrae_twin_off`,
//! `umbrae_twin_saved`). Never through the config file.

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use sqlx::PgPool;

use super::actions::Fields;
use super::labelers::{Perm, UmbraeLayerView, may};
use super::{UiState, csrf_field, csrf_refusal, nav, no_store, page, see_other, signed_in};
use crate::error::Error;
use crate::model::labeler::setup::SetupError;
use crate::private_labeler::twin::{self, Settings};

/// The card's one form.
pub const PATH: &str = "/ui/labelers/{id}/umbrae-layer";

/// The routes, beside the labeler screens.
pub fn routes(r: Router<UiState>) -> Router<UiState> {
    r.route(PATH, axum::routing::post(post))
}

fn refused(status: StatusCode, message: &str) -> Response {
    no_store(page(status, "labelers", message))
}

/// Labeler `id`'s Umbrae tab: for a public moderation labeler, its twin's
/// state (or the offer to turn one on); for a twin, its own. `None` for any
/// other labeler.
///
/// # Errors
///
/// A database error.
pub async fn view(pool: &PgPool, id: i64) -> Result<Option<UmbraeLayerView>, sqlx::Error> {
    let mut conn = pool.acquire().await?;
    let row: Option<(String, Option<String>, Option<i64>)> =
        sqlx::query_as("SELECT kind, umbrae_id, umbrae_twin_of FROM labeler WHERE id = $1")
            .bind(id)
            .fetch_optional(&mut *conn)
            .await?;
    let Some((kind, umbrae_id, twin_of)) = row else {
        return Ok(None);
    };
    let parent = match (kind.as_str(), umbrae_id, twin_of) {
        (_, Some(_), Some(p)) => p,
        ("moderation", None, None) => id,
        _ => return Ok(None),
    };
    let mut v = UmbraeLayerView {
        parent,
        ..UmbraeLayerView::default()
    };
    if let Some(t) = twin::of_parent(&mut conn, parent).await? {
        let state: String = sqlx::query_scalar("SELECT state FROM labeler WHERE id = $1")
            .bind(t.id)
            .fetch_one(&mut *conn)
            .await?;
        let communities = twin::communities(&mut conn, t.id).await?;
        drop(conn);
        v.twin = t.id;
        v.on = state == "active";
        v.did.clone_from(&t.did);
        v.apps = twin::allowed_apps(&t.policy).join("\n");
        v.communities = communities
            .iter()
            .map(|c| format!("{} {}", c.app, c.key))
            .collect::<Vec<_>>()
            .join("\n");
        v.writer = super::label_writer::view(pool, t.id).await?;
        let mut conn = pool.acquire().await?;
        v.audiences = crate::private_labeler::store::audiences(&mut conn, t.id)
            .await?
            .into_iter()
            .map(|a| {
                let n = a.members.len();
                (
                    a.name.unwrap_or_else(|| format!("Audience {}", a.rkey)),
                    format!("{n} member{}", if n == 1 { "" } else { "s" }),
                )
            })
            .collect();
    } else {
        drop(conn);
    }
    if super::label_writer::on_locus(pool, parent).await? {
        super::label_writer::LOCUS_NO_UMBRAE.clone_into(&mut v.locus);
    }
    Ok(Some(v))
}

/// `POST /ui/labelers/{id}/umbrae-layer` (CSRF, `labeler.setup`): `op` is
/// `on` (with `apps` and `communities`), `off`, or `save`.
pub async fn post(
    State(st): State<UiState>,
    Path(id): Path<i64>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(r) = csrf_refusal(&s, &headers, csrf_field(&body).as_deref()) {
        return r;
    }
    match may(&st.pool, &s.did, Perm::Setup, id).await {
        Ok(true) => {}
        Ok(false) => {
            return refused(
                StatusCode::FORBIDDEN,
                "This needs the labeler.setup permission.",
            );
        }
        Err(e) => return Error::from(e).into_response(),
    }
    let on = super::labelers::setup_ctx(&st).is_some_and(|p| p.umbrae_host().is_some());
    if !on {
        return refused(
            StatusCode::BAD_REQUEST,
            "Umbrae labelers are off on this instance ([umbrae] enabled).",
        );
    }
    let f = Fields::parse(&body);
    let settings = || -> Result<Settings, String> {
        Ok(Settings {
            apps: twin::parse_apps(f.get("apps"))?,
            communities: twin::parse_communities(f.get("communities"))?,
        })
    };
    let r = match f.get("op") {
        "on" | "save" => match settings() {
            Ok(set) if f.get("op") == "on" => twin::enable(&st.pool, &s.did, id, &set)
                .await
                .map(|_| "umbrae-layer-on"),
            Ok(set) => twin::save(&st.pool, &s.did, id, &set)
                .await
                .map(|()| "saved"),
            Err(why) => return refused(StatusCode::BAD_REQUEST, &why),
        },
        "off" => twin::disable(&st.pool, &s.did, id)
            .await
            .map(|()| "umbrae-layer-off"),
        _ => return refused(StatusCode::BAD_REQUEST, "Unknown change."),
    };
    match r {
        Ok(word) => {
            tracing::debug!(event = "ui_umbrae_layer", labeler_id = id, op = f.get("op"));
            no_store(see_other(&nav::with_outcome(
                &super::labelers::umbrae_tab_path(id),
                word,
            )))
        }
        Err(SetupError::Refused(why)) => refused(StatusCode::BAD_REQUEST, &why),
        Err(e) => {
            tracing::warn!(event = "ui_umbrae_layer_failed", labeler_id = id, error = %e);
            refused(
                StatusCode::INTERNAL_SERVER_ERROR,
                "The Umbrae layer could not be changed.",
            )
        }
    }
}
