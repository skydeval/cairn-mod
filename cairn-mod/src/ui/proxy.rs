//! Configure → Proxy: whether the site is behind Cloudflare's proxy.
//!
//! The answer is the file [`crate::proxy`] keeps in the folder cairn shares
//! with the proxy in front of it; the proxy's start script applies a change
//! within a few seconds. Without `CAIRN_PROXY_DIR` the screen is read only:
//! cairn does not manage that proxy.

use askama::Template;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};

use super::actions::Fields;
use super::status::StatusView;
use super::{UiState, csrf_field, csrf_refusal, nav, no_store, page, render, see_other, signed_in};
use crate::error::Error;

/// `GET` the screen, `POST` the answer.
pub const PATH: &str = "/ui/configure/proxy";

/// Configure → Proxy.
#[derive(Template)]
#[template(path = "proxy_configure.html")]
struct ProxyTemplate<'a> {
    /// The header.
    status: &'a StatusView,
    /// The member.
    did: &'a str,
    /// Its role.
    role: &'a str,
    /// The CSRF token.
    csrf: &'a str,
    /// The member may change it.
    edit: bool,
    /// cairn manages the proxy's folder.
    managed: bool,
    /// The site is behind Cloudflare's proxy.
    cloudflare: bool,
}

/// `GET /ui/configure/proxy`.
pub async fn configure(State(st): State<UiState>, headers: HeaderMap) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let view = async {
        let edit = super::verifier::may_set_up(&st.pool, &s.did).await?;
        let status = StatusView::gather(&st.pool, &st.status).await?;
        Ok::<_, Error>((edit, status))
    };
    let (edit, status) = match view.await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let dir = crate::proxy::dir();
    no_store(render(
        StatusCode::OK,
        &ProxyTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            edit,
            managed: dir.is_some(),
            cloudflare: dir.as_deref().is_some_and(crate::proxy::cloudflare),
        },
    ))
}

/// `POST /ui/configure/proxy` (CSRF, `labeler.setup` on the primary):
/// `cloudflare` ticked or not.
pub async fn post(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(r) = csrf_refusal(&s, &headers, csrf_field(&body).as_deref()) {
        return r;
    }
    match super::verifier::may_set_up(&st.pool, &s.did).await {
        Ok(true) => {}
        Ok(false) => {
            tracing::warn!(event = "ui_proxy_refused", did = %s.did);
            return no_store(page(
                StatusCode::FORBIDDEN,
                "refused",
                "The proxy setting is for members who set up the primary labeler (an owner or \
                 an admin).",
            ));
        }
        Err(e) => return Error::from(e).into_response(),
    }
    let Some(dir) = crate::proxy::dir() else {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "proxy",
            "cairn does not manage the proxy in front of it here.",
        ));
    };
    let on = Fields::parse(&body).on("cloudflare");
    match crate::proxy::set_cloudflare(&dir, on) {
        Ok(()) => {
            tracing::info!(event = "ui_proxy_cloudflare_set", did = %s.did, on);
            no_store(see_other(&nav::with_outcome(PATH, "saved")))
        }
        Err(e) => {
            tracing::error!(event = "ui_proxy_write_failed", error = %e.kind());
            no_store(page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "proxy",
                "cairn could not write the proxy's folder.",
            ))
        }
    }
}
