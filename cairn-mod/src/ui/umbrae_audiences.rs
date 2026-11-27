//! An Umbrae labeler's Audiences page (a build with Umbrae support only).
//!
//! - `GET /ui/labelers/{id}/audiences`: the labeler's live audiences, each
//!   with its name and members.
//! - `POST /ui/labelers/{id}/audiences` (CSRF, `labeler.setup` on the
//!   labeler): `op` = `save` (`audience` to edit one, else a new one; `name`,
//!   optional; `members`, handles or DIDs, one per line) or `delete`
//!   (`audience`).
//!
//! A member typed as a handle is resolved to its DID at save (it must
//! resolve both ways), and the list is de-duplicated, as the lexicon
//! requires unique members; at most 5,000. A save writes the
//! `tools.umbrae.labelerAudience` record (`crate::private_labeler::settings`);
//! a delete leaves a tombstone, and the audience's labels then show to
//! nobody.

use std::collections::BTreeSet;

use askama::Template;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};

use super::actions::Fields;
use super::labelers::{Perm, may, sub_tabs};
use super::status::StatusView;
use super::{UiState, csrf_field, csrf_refusal, no_store, page, render, see_other, signed_in};
use crate::error::Error;
use crate::model::labeler::setup::SetupError;
use crate::model::labeler::umbrae_gate;
use crate::private_labeler::settings::{self, MAX_MEMBERS};
use crate::private_labeler::store;

/// The page (and its forms' target), with `{id}` the labeler.
pub const AUDIENCES_PATH: &str = "/ui/labelers/{id}/audiences";

/// The page's routes.
pub fn routes(r: axum::Router<UiState>) -> axum::Router<UiState> {
    r.route(AUDIENCES_PATH, axum::routing::get(screen).post(post))
}

fn path_of(id: i64) -> String {
    format!("/ui/labelers/{id}/audiences")
}

/// One audience, as the page shows it.
#[derive(Debug, Clone)]
pub struct AudienceView {
    /// Its id.
    pub id: String,
    /// Its name, or a stand-in.
    pub name: String,
    /// Its name as stored, or empty.
    pub raw_name: String,
    /// Its members, one per line.
    pub members: String,
    /// How many.
    pub count: usize,
}

#[derive(Template)]
#[template(path = "umbrae_audiences.html")]
struct AudiencesTemplate<'a> {
    status: &'a StatusView,
    did: &'a str,
    role: &'a str,
    csrf: &'a str,
    id: i64,
    name: String,
    tabs: Vec<super::labelers::SubTab>,
    action: String,
    audiences: Vec<AudienceView>,
    can_edit: bool,
    /// Whose members the labels show to: `community` for a community
    /// labeler, `Horizon` for any other.
    who: &'static str,
}

fn not_found() -> Response {
    no_store(page(StatusCode::NOT_FOUND, "labelers", "No such labeler."))
}

/// The Umbrae labeler `id` in the registry, if it is one.
fn umbrae_labeler(
    st: &UiState,
    id: i64,
) -> Option<std::sync::Arc<crate::model::labeler::registry::Labeler>> {
    st.flows
        .publisher()
        .and_then(|p| p.registry().entry(id))
        .map(|e| e.labeler.get())
        .filter(|l| umbrae_gate::is_umbrae(l))
}

/// `GET /ui/labelers/{id}/audiences`.
pub async fn screen(
    State(st): State<UiState>,
    Path(id): Path<i64>,
    headers: HeaderMap,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Some(l) = umbrae_labeler(&st, id) else {
        return not_found();
    };
    let gathered = async {
        let status = StatusView::gather(&st.pool, &st.status).await?;
        let can = may(&st.pool, &s.did, Perm::Setup, id).await?;
        let mut c = st.pool.acquire().await?;
        let audiences = store::audiences(&mut c, id).await?;
        let community = umbrae_gate::community_of(&mut c, id).await?.is_some();
        Ok::<_, sqlx::Error>((status, can, audiences, community))
    };
    let (status, can_edit, audiences, community) = match gathered.await {
        Ok(v) => v,
        Err(e) => return Error::from(e).into_response(),
    };
    let audiences = audiences
        .into_iter()
        .map(|a| AudienceView {
            name: a
                .name
                .clone()
                .unwrap_or_else(|| format!("Audience {}", a.rkey)),
            raw_name: a.name.unwrap_or_default(),
            count: a.members.len(),
            members: a.members.join("\n"),
            id: a.rkey,
        })
        .collect();
    no_store(render(
        StatusCode::OK,
        &AudiencesTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            id,
            name: l.display_name.clone(),
            tabs: sub_tabs(&l, "audiences"),
            action: path_of(id),
            audiences,
            can_edit,
            who: if community { "community" } else { "Horizon" },
        },
    ))
}

fn refuse(msg: &str) -> Response {
    no_store(page(StatusCode::BAD_REQUEST, "refused", msg))
}

/// `POST /ui/labelers/{id}/audiences`.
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
    if umbrae_labeler(&st, id).is_none() {
        return not_found();
    }
    match may(&st.pool, &s.did, Perm::Setup, id).await {
        Ok(true) => {}
        Ok(false) => {
            return no_store(page(
                StatusCode::FORBIDDEN,
                "refused",
                "Editing the audiences needs the labeler.setup permission.",
            ));
        }
        Err(e) => return Error::from(e).into_response(),
    }
    let f = Fields::parse(&body);
    let audience = f.text("audience");
    let r = match f.get("op") {
        "save" => {
            let entries: Vec<&str> = f
                .get("members")
                .split(|c: char| c == ',' || c.is_whitespace())
                .map(str::trim)
                .filter(|m| !m.is_empty())
                .collect();
            if entries.len() > MAX_MEMBERS {
                return refuse(&format!("An audience has at most {MAX_MEMBERS} members."));
            }
            let mut members = BTreeSet::new();
            for e in entries {
                match st.flows.account(e).await {
                    Ok(a) => {
                        members.insert(a.did);
                    }
                    Err(_) => {
                        return refuse(&format!(
                            "{e} is not a DID or a handle that resolves to one."
                        ));
                    }
                }
            }
            settings::save_audience(
                &st.pool,
                &s.did,
                id,
                audience.as_deref(),
                f.get("name"),
                &members,
            )
            .await
            .map(|_| ())
        }
        "delete" => match &audience {
            Some(a) => settings::delete_audience(&st.pool, &s.did, id, a).await,
            None => return refuse("Name the audience."),
        },
        _ => return refuse("Unknown action."),
    };
    match r {
        Ok(()) => {
            tracing::debug!(event = "ui_umbrae_audience_saved", labeler_id = id, by = %s.did);
            no_store(see_other(&path_of(id)))
        }
        Err(SetupError::Refused(m)) => refuse(&m),
        Err(e) => {
            tracing::debug!(event = "ui_umbrae_audience_save_failed", labeler_id = id, error = %e);
            no_store(page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "labelers",
                "The change could not be saved.",
            ))
        }
    }
}
