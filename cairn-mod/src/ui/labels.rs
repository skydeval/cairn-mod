//! A labels-only labeler's Labels page.
//!
//! `GET /ui/labelers/{id}/labels?subject=…`, every role: find a subject (a
//! DID or an `app.bsky.*` record URI) and see its labels from this labeler,
//! each with its sources, whether it is in force, suppressed, and the manual
//! expiry.
//!
//! `POST /ui/labelers/{id}/labels` (CSRF), `labels.apply` (moderator and
//! up, until the role table replaces the fixed roles): `op` is `apply`
//! (value, optional expiry in whole hours), `remove` or `restore`
//! ([`crate::model::labels::holding`]). Answers back to the page. On an
//! Umbrae labeler the apply form also takes an audience, and a removed label
//! is applied again rather than restored.

use askama::Template;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::SecondsFormat;

use super::actions::AudienceChoice;
use super::status::StatusView;
use super::{UiState, csrf_field, csrf_refusal, no_store, page, render, see_other, signed_in};
use crate::auth::roles::Permission;
use crate::error::Error;
use crate::model::labeler::umbrae_gate;
use crate::model::labels::holding::{self, HoldError, HoldSubject, Holding};

/// The page (and its form's target), with `{id}` the labeler.
pub const LABELS_PATH: &str = "/ui/labelers/{id}/labels";

fn path_of(id: i64) -> String {
    format!("/ui/labelers/{id}/labels")
}

fn back_to(id: i64, subject: &str) -> String {
    let mut q = url::form_urlencoded::Serializer::new(String::new());
    q.append_pair("subject", subject);
    format!("{}?{}", path_of(id), q.finish())
}

/// One holding line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoldingLine {
    /// The value.
    pub value: String,
    /// The sources, comma separated, or `none`.
    pub sources: String,
    /// In force.
    pub in_force: bool,
    /// Removed by hand.
    pub suppressed: bool,
    /// The manual expiry, or empty.
    pub manual_exp: String,
}

impl From<Holding> for HoldingLine {
    fn from(h: Holding) -> Self {
        Self {
            value: h.identifier,
            sources: if h.sources.is_empty() {
                "none".to_owned()
            } else {
                h.sources.join(", ")
            },
            in_force: h.in_force,
            suppressed: h.suppressed,
            manual_exp: h
                .manual_exp
                .map(|t| t.to_rfc3339_opts(SecondsFormat::Secs, true))
                .unwrap_or_default(),
        }
    }
}

/// The page.
#[derive(Template)]
#[template(path = "labeler_labels.html")]
pub struct LabelsTemplate<'a> {
    /// The header.
    pub status: &'a StatusView,
    /// The member.
    pub did: &'a str,
    /// Its role.
    pub role: &'a str,
    /// The CSRF token.
    pub csrf: &'a str,
    /// The labeler's name.
    pub name: &'a str,
    /// The form target.
    pub action: &'a str,
    /// The subject as entered.
    pub subject: &'a str,
    /// Why the subject was refused, or empty.
    pub refused: &'a str,
    /// A subject was found.
    pub found: bool,
    /// Its holdings.
    pub holdings: &'a [HoldingLine],
    /// The labeler's active definitions.
    pub values: &'a [String],
    /// The member may apply, remove and restore.
    pub can_apply: bool,
    /// An Umbrae labeler: the apply form's audience field, and no restore.
    pub umbrae: bool,
    /// Its live audiences.
    pub audiences: &'a [AudienceChoice],
}

/// The labeler's name and Umbrae id if it is a labels-only labeler this
/// build loads.
async fn labels_only_name(
    st: &UiState,
    id: i64,
) -> Result<Option<(String, Option<String>)>, sqlx::Error> {
    let row: Option<(String, Option<String>)> = sqlx::query_as(
        "SELECT display_name, umbrae_id FROM labeler WHERE id = $1 AND kind = 'labels_only'",
    )
    .bind(id)
    .fetch_optional(&st.pool)
    .await?;
    Ok(row.filter(|(_, u)| umbrae_gate::loadable(u.as_deref())))
}

fn no_such_labeler() -> Response {
    no_store(page(
        StatusCode::NOT_FOUND,
        "labels",
        "No such labels-only labeler.",
    ))
}

/// `GET /ui/labelers/{id}/labels`.
pub async fn screen(
    State(st): State<UiState>,
    Path(id): Path<i64>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let (name, umbrae_id) = match labels_only_name(&st, id).await {
        Ok(Some(n)) => n,
        Ok(None) => return no_such_labeler(),
        Err(e) => return Error::from(e).into_response(),
    };
    let audiences = match &umbrae_id {
        None => Vec::new(),
        Some(_) => {
            let read = async {
                let mut c = st.pool.acquire().await?;
                umbrae_gate::audience_choices(&mut c, id).await
            };
            match read.await {
                Ok(a) => a
                    .into_iter()
                    .map(|(id, name)| AudienceChoice { id, name })
                    .collect(),
                Err(e) => return Error::from(e).into_response(),
            }
        }
    };
    let entered = url::form_urlencoded::parse(query.unwrap_or_default().as_bytes())
        .find(|(k, _)| k == "subject")
        .map(|(_, v)| v.trim().to_owned())
        .unwrap_or_default();
    // A handle: its DID, resolved both ways.
    let entered = super::handles::account_input(&st.flows, &entered)
        .await
        .unwrap_or(entered);
    let mut refused = String::new();
    let mut found = false;
    let mut lines = Vec::new();
    let read = async {
        let mut c = st.pool.acquire().await?;
        let values: Vec<String> = sqlx::query_scalar(
            "SELECT identifier FROM label_definition
             WHERE labeler_id = $1 AND state = 'active' ORDER BY position, id",
        )
        .bind(id)
        .fetch_all(&mut *c)
        .await?;
        if !entered.is_empty() {
            match HoldSubject::parse(&entered) {
                Ok(subject) => {
                    found = true;
                    lines = holding::holdings(&mut c, id, &subject)
                        .await?
                        .into_iter()
                        .map(HoldingLine::from)
                        .collect();
                }
                Err(e) => refused = e.to_string(),
            }
        }
        Ok::<_, sqlx::Error>(values)
    };
    let values = match read.await {
        Ok(v) => v,
        Err(e) => return Error::from(e).into_response(),
    };
    let status = match StatusView::gather(&st.pool, &st.status).await {
        Ok(v) => v,
        Err(e) => return Error::from(e).into_response(),
    };
    no_store(render(
        StatusCode::OK,
        &LabelsTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            name: &name,
            action: &path_of(id),
            subject: &entered,
            refused: &refused,
            found,
            holdings: &lines,
            values: &values,
            can_apply: may_apply(&st.pool, &s.did, id).await.unwrap_or(false),
            umbrae: umbrae_id.is_some(),
            audiences: &audiences,
        },
    ))
}

/// Whether `did` holds `labels.apply` effective on labeler `id`.
async fn may_apply(pool: &sqlx::PgPool, did: &str, id: i64) -> Result<bool, sqlx::Error> {
    let mut conn = pool.acquire().await?;
    Ok(crate::auth::roles::grants_on(&mut conn, did, id)
        .await?
        .is_some_and(|g| g.has(Permission::LabelsApply)))
}

/// `POST /ui/labelers/{id}/labels`.
pub async fn write(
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
    // `labels.apply` effective on the page's labeler.
    let held = match may_apply(&st.pool, &s.did, id).await {
        Ok(h) => h,
        Err(e) => return Error::from(e).into_response(),
    };
    if !held {
        tracing::warn!(event = "ui_labels_write_refused", did = %s.did, role = s.role.as_str());
        return no_store(page(
            StatusCode::FORBIDDEN,
            "refused",
            "Only a moderator or admin can apply, remove or restore labels.",
        ));
    }
    let field = |name: &str| {
        url::form_urlencoded::parse(&body)
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.trim().to_owned())
            .unwrap_or_default()
    };
    let refuse = |status: StatusCode, msg: &str| no_store(page(status, "refused", msg));
    let subject = match HoldSubject::parse(&field("subject")) {
        Ok(s) => s,
        Err(e) => return refuse(StatusCode::BAD_REQUEST, &e.to_string()),
    };
    let Some(labelers) = st.service.as_ref().and_then(|svc| svc.labelers()) else {
        return refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "This service cannot write labels.",
        );
    };
    let value = field("value");
    let result = match field("op").as_str() {
        "apply" => {
            let hours = field("hours");
            let hours = if hours.is_empty() {
                None
            } else {
                match hours.parse::<u32>() {
                    Ok(h) => Some(h),
                    Err(_) => {
                        return refuse(StatusCode::BAD_REQUEST, &HoldError::BadExpiry.to_string());
                    }
                }
            };
            let audience = field("audience");
            let audience = (!audience.is_empty()).then_some(audience.as_str());
            holding::apply_to(
                &st.pool, &labelers, id, &subject, &value, hours, audience, &s.did,
            )
            .await
        }
        "remove" => holding::remove(&st.pool, &labelers, id, &subject, &value, &s.did).await,
        "restore" => holding::restore(&st.pool, &labelers, id, &subject, &value, &s.did).await,
        _ => return refuse(StatusCode::BAD_REQUEST, "Unknown action."),
    };
    match result {
        Ok(_) => no_store(see_other(&back_to(id, subject.label_uri()))),
        Err(HoldError::NotLabelsOnly) => no_such_labeler(),
        Err(e) if e.is_refusal() => refuse(StatusCode::BAD_REQUEST, &e.to_string()),
        Err(e) => {
            tracing::warn!(event = "ui_labels_write_failed", labeler_id = id, error = %e);
            refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                "The label could not be written; try again later.",
            )
        }
    }
}

#[cfg(test)]
#[path = "labels_tests.rs"]
mod tests;
