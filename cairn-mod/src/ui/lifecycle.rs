//! A labeler's "Disable or delete" tab (`/ui/labelers/{id}/disable`), over
//! [`crate::model::labeler::lifecycle`] and the unpublish session
//! ([`super::publish::unpublish_start`]).
//!
//! - **Disable** in two steps, each with its own button: unpublish the
//!   records (signed in as the labeler account, per identity), and stop
//!   acting as it (retire). Either order works; the page says what each
//!   does.
//! - **Re-enable** a disabled labeler; publishing again stays a separate
//!   step on the Publish tab.
//! - **Delete** for good ([`lifecycle::delete`]): every row of it
//!   is removed, its DIDs freed and its documents no longer served. A draft
//!   is deleted as it is; any other labeler is disabled and unpublished
//!   first. The confirmation says so in plain words, and which of its
//!   accounts are deleted at their PDS (the Locus trust link) and which
//!   stay. A labeler an earlier version hid is deleted the same way.
//!
//! Every button asks first: `?confirm=disable|enable|delete` shows what the
//! step does in plain words with a "Yes" button that posts it. Disable,
//! re-enable and delete need `instance.labelers`; unpublish
//! needs `labeler.publish` or `instance.labelers`. The primary can be
//! unpublished but neither disabled nor deleted; the page gives the reason.

use askama::Template;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use super::actions::Fields;
use super::labelers::{LIST_PATH, Perm, SubTab, may, state_words, sub_tabs};
use super::publish::{REVOKE_FAILED, may_unpublish};
use super::session::Session;
use super::status::StatusView;
use super::{UiState, csrf_field, csrf_refusal, no_store, page, render, see_other, signed_in};
use crate::db::TxError;
use crate::error::Error;
use crate::model::labeler::lifecycle::{self, AccountAt, PRIMARY_FIXED};
use crate::model::labeler::publish::{self as model_publish, ReadBack};
use crate::model::labeler::setup::SetupError;

/// The tab's path.
pub fn page_path(id: i64) -> String {
    format!("/ui/labelers/{id}/disable")
}

/// One identity's unpublish step.
#[derive(Debug, Clone)]
pub struct UnpublishView {
    /// `public` or `kryphocron`.
    pub side: &'static str,
    /// Its DID.
    pub did: String,
    /// The records still published, by collection.
    pub published: Vec<&'static str>,
    /// Why Unpublish is not offered, or empty.
    pub blocked: String,
    /// The confirmed unpublish plan's hash.
    pub hash: String,
}

#[derive(Template)]
#[template(path = "labeler_disable.html")]
struct DisableTemplate<'a> {
    status: &'a StatusView,
    did: &'a str,
    role: &'a str,
    csrf: &'a str,
    id: i64,
    name: String,
    kind: &'static str,
    state: String,
    tabs: Vec<SubTab>,
    notice: String,
    primary: bool,
    primary_why: &'static str,
    /// `instance.labelers`.
    can: bool,
    can_unpublish: bool,
    disabled: bool,
    hidden: bool,
    identities: Vec<UnpublishView>,
    any_published: bool,
    /// Why it cannot be deleted now, or empty.
    delete_refusal: String,
    /// Accounts cairn created through the Locus trust link (deleted too).
    locus: Vec<AccountAt>,
    /// Accounts elsewhere (they stay).
    elsewhere: Vec<AccountAt>,
    confirm: &'a str,
}

/// The page's query.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct DisableQuery {
    /// `disable`, `enable` or `delete`: show that step's confirmation.
    pub confirm: String,
    /// What just happened (a fixed word; the page words it).
    pub done: String,
}

fn done_words(done: &str) -> String {
    match done {
        "unpublished" => "Unpublished: its records were deleted from the labeler account's \
             repo, so apps stop offering it once they see the change. cairn has already signed \
             out of the labeler account."
            .into(),
        "unpublished-revoke-failed" => format!(
            "Unpublished: its records were deleted from the labeler account's repo. \
             {REVOKE_FAILED}"
        ),
        "disabled" => "Disabled. It takes no new reports or moderation actions, and it is out \
             of the labeler switcher and the queue. Its DID document and labels are still \
             served."
            .into(),
        "enabled" => "Re-enabled. It takes reports and actions again. Its records were not \
             republished: publish them from the Publish tab when you are ready."
            .into(),
        _ => String::new(),
    }
}

/// The tab, with `notice` (`status` its HTTP status).
pub async fn page_response(
    st: &UiState,
    s: &Session,
    id: i64,
    code: StatusCode,
    notice: &str,
) -> Response {
    render_page(st, s, id, code, notice, "").await
}

async fn render_page(
    st: &UiState,
    s: &Session,
    id: i64,
    code: StatusCode,
    notice: &str,
    confirm: &str,
) -> Response {
    let Some(p) = st.flows.publisher() else {
        return no_store(page(
            StatusCode::SERVICE_UNAVAILABLE,
            "labelers",
            "Labeler setup is not available on this instance.",
        ));
    };
    if let Err(e) = p.registry().reload(id).await {
        return Error::from(e).into_response();
    }
    let Some(entry) = p.registry().entry(id) else {
        return no_store(page(StatusCode::NOT_FOUND, "labelers", "No such labeler."));
    };
    let l = entry.labeler.get();
    let gathered = async {
        let status = StatusView::gather(&st.pool, &st.status).await?;
        let can = may(&st.pool, &s.did, Perm::InstanceLabelers, id).await?;
        let can_unpublish = may_unpublish(&st.pool, &s.did, id).await?;
        // The primary can't be disabled or deleted, but it can be
        // unpublished like any other labeler.
        let plans = model_publish::plan(
            &st.pool,
            st.flows.resolver(),
            p.registry(),
            id,
            p.mode_now(),
        )
        .await?
        .unwrap_or_default();
        let delete = if l.is_primary {
            None
        } else {
            lifecycle::delete_plan(&st.pool, id).await?
        };
        Ok::<_, sqlx::Error>((status, can, can_unpublish, plans, delete))
    };
    let (status, can, can_unpublish, plans, delete) = match gathered.await {
        Ok(v) => v,
        Err(e) => return Error::from(e).into_response(),
    };
    let identities: Vec<UnpublishView> = plans
        .iter()
        .map(|plan| UnpublishView {
            side: plan.identity.side.slug(),
            did: plan.identity.did.clone(),
            published: plan
                .deletes()
                .map(|r| r.kind.collection())
                .chain(
                    plan.restores_profile()
                        .then_some("app.bsky.actor.profile (put back as the account had it)"),
                )
                .collect(),
            blocked: plan.unpublish_blocked().unwrap_or_default(),
            hash: plan.unpublish_hash(),
        })
        .collect();
    let any_published = plans.iter().any(|plan| {
        plan.records
            .iter()
            .any(|r| matches!(r.read, Some(ReadBack::Found { .. })))
    });
    let delete_refusal = match &delete {
        Some(p) => p.refusal.clone().unwrap_or_default(),
        None => PRIMARY_FIXED.to_owned(),
    };
    let confirm = match confirm {
        "disable" | "enable" if can && !l.is_primary => confirm,
        "delete" if can && !l.is_primary && delete_refusal.is_empty() => confirm,
        _ => "",
    };
    let (locus, elsewhere) = delete.map(|p| (p.locus, p.elsewhere)).unwrap_or_default();
    no_store(render(
        code,
        &DisableTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            id,
            name: l.display_name.clone(),
            kind: match l.kind {
                crate::model::labeler::registry::Kind::Moderation => "moderation",
                crate::model::labeler::registry::Kind::LabelsOnly => "labels-only",
            },
            state: state_words(&l.state),
            tabs: sub_tabs(&l, "disable"),
            notice: notice.to_owned(),
            primary: l.is_primary,
            primary_why: PRIMARY_FIXED,
            can,
            can_unpublish,
            disabled: l.state == "retired",
            hidden: l.hidden,
            identities,
            any_published,
            delete_refusal,
            locus,
            elsewhere,
            confirm,
        },
    ))
}

/// `GET /ui/labelers/{id}/disable`.
pub async fn screen(
    State(st): State<UiState>,
    Path(id): Path<i64>,
    Query(q): Query<DisableQuery>,
    headers: HeaderMap,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    render_page(
        &st,
        &s,
        id,
        StatusCode::OK,
        &done_words(&q.done),
        &q.confirm,
    )
    .await
}

/// What the member is told of a refused step (`None`: a failure, logged).
fn refusal_text(e: SetupError) -> Option<String> {
    match e {
        SetupError::Refused(m) => Some(m),
        SetupError::Key(crate::model::labeler::keys::KeyError::Refused(m))
        | SetupError::Key(crate::model::labeler::keys::KeyError::DirUnusable(m)) => Some(m),
        SetupError::Tx(TxError::Db(e)) => {
            tracing::error!(event = "labeler_lifecycle_failed", error = %Error::from(e));
            None
        }
        other => {
            tracing::error!(event = "labeler_lifecycle_failed", error = %other);
            None
        }
    }
}

/// `POST /ui/labelers/{id}/disable` (CSRF): `op` = `refresh` (read the
/// published records again), or, confirmed, `disable`, `enable` or
/// `delete`.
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
    let Some(p) = st.flows.publisher().cloned() else {
        return no_store(page(
            StatusCode::SERVICE_UNAVAILABLE,
            "labelers",
            "Labeler setup is not available on this instance.",
        ));
    };
    let f = Fields::parse(&body);
    let op = f.get("op").to_owned();
    if op == "refresh" {
        if let Some(entry) = p.registry().entry(id) {
            let l = entry.labeler.get();
            for i in &l.identities {
                if let Err(e) =
                    model_publish::read_back(&st.pool, st.flows.http(), st.flows.resolver(), &l, i)
                        .await
                {
                    return Error::from(e).into_response();
                }
            }
        }
        return no_store(see_other(&page_path(id)));
    }
    match may(&st.pool, &s.did, Perm::InstanceLabelers, id).await {
        Ok(true) => {}
        Ok(false) => {
            return page_response(
                &st,
                &s,
                id,
                StatusCode::FORBIDDEN,
                "Disabling, re-enabling and deleting a labeler needs the instance.labelers permission.",
            )
            .await;
        }
        Err(e) => return Error::from(e).into_response(),
    }
    if f.get("confirm") != "yes" {
        return page_response(
            &st,
            &s,
            id,
            StatusCode::BAD_REQUEST,
            "Nothing was changed: the step was not confirmed.",
        )
        .await;
    }
    let r = match op.as_str() {
        "disable" => lifecycle::disable(&st.pool, &s.did, id).await,
        "enable" => lifecycle::enable(&st.pool, &s.did, id).await,
        "delete" => {
            let dir = p.key_dir();
            lifecycle::delete(&st.pool, &dir, &s.did, id)
                .await
                .map(|_| ())
        }
        _ => {
            return page_response(&st, &s, id, StatusCode::BAD_REQUEST, "Unknown step.").await;
        }
    };
    if let Err(e) = r {
        return match refusal_text(e) {
            Some(m) => page_response(&st, &s, id, StatusCode::BAD_REQUEST, &m).await,
            None => no_store(page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "labelers",
                "The change could not be saved.",
            )),
        };
    }
    if let Err(e) = p.registry().reload(id).await {
        tracing::warn!(event = "labeler_config_reload_failed", error = %Error::from(e));
    }
    match op.as_str() {
        // The list, with a notice (`super::nav`).
        "delete" => no_store(see_other(&super::nav::with_outcome(LIST_PATH, "deleted"))),
        "disable" => no_store(see_other(&format!("{}?done=disabled", page_path(id)))),
        _ => no_store(see_other(&format!("{}?done=enabled", page_path(id)))),
    }
}
