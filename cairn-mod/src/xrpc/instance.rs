//! `tools.cairn.instance.getPrimaryLabeler`: which labeler is this cairn
//! instance's primary.
//!
//! A client that is given a cairn instance's URL asks this to learn the one
//! labeler it treats as the instance's moderation labeler. The answer is the
//! same on every host the instance serves (the primary's origin, another
//! labeler's, a twin's, or an unknown host), so a client pointed at the wrong
//! origin still learns only the primary. [`super::hosts::dispatch`] answers it
//! before any identity's surface is picked; a lost host, and an unknown host
//! while `key_dir` cannot be read, keep answering `404` with an empty body.
//!
//! No auth. The primary is read live from the registry, and whether its
//! `app.bsky.labeler.service` record is published from cairn's own publish
//! records at each request ([`publish::service_published`], the same test
//! that makes a labeler reportable in apps: an account, and a last read-back
//! that found the record; no network read), so a changed DID, a publish or
//! an unpublish is answered at once. An unpublished
//! primary is `404 NotPublished`, so a client stops showing it. Every answer
//! carries `Access-Control-Allow-Origin: *`, so a browser client can call
//! it, and an `OPTIONS` preflight is answered too.

use axum::http::header::{
    ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN,
    ACCESS_CONTROL_MAX_AGE, ALLOW, CACHE_CONTROL,
};
use axum::http::{HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use std::sync::Arc;

use sqlx::PgPool;

use crate::error::XrpcError;
use crate::model::labeler::Registry;
use crate::model::labeler::publish;
use crate::model::labeler::registry::{Labeler, Side};

/// The NSID.
pub const GET_PRIMARY_LABELER: &str = "tools.cairn.instance.getPrimaryLabeler";

/// Whether `path` is this method's.
pub fn is_path(path: &str) -> bool {
    path.strip_prefix("/xrpc/") == Some(GET_PRIMARY_LABELER)
}

/// The primary and its public identity's DID, from the live registry.
fn primary(registry: &Registry) -> Option<(Arc<Labeler>, String)> {
    let labeler = registry.primary()?.labeler.get();
    if !labeler.is_primary {
        return None;
    }
    let did = labeler
        .identity(Side::Public)
        .map(|i| i.did.clone())
        .filter(|d| !d.is_empty())?;
    Some((labeler, did))
}

/// `GET`: `{"did": …}` with `Cache-Control: public, max-age=60`; `404
/// NotFound` while there is no primary or it has no public identity; `404
/// NotPublished` while its service record is not published.
async fn get(pool: &PgPool, registry: &Registry) -> Response {
    let Some((labeler, did)) = primary(registry) else {
        return XrpcError::new(
            StatusCode::NOT_FOUND,
            "NotFound",
            Some("this instance has no primary labeler with a public identity"),
        )
        .into_response();
    };
    match publish::service_published(pool, &labeler).await {
        Ok(true) => (
            [(CACHE_CONTROL, "public, max-age=60")],
            axum::Json(serde_json::json!({ "did": did })),
        )
            .into_response(),
        Ok(false) => XrpcError::new(
            StatusCode::NOT_FOUND,
            "NotPublished",
            Some("this instance's primary labeler has no published labeler record"),
        )
        .into_response(),
        Err(e) => {
            tracing::error!(event = "primary_labeler_read_failed", error = %crate::error::Error::from(e));
            XrpcError::internal().into_response()
        }
    }
}

/// The answer to a `method` request: `GET` (and `HEAD`) `{"did": …}` with
/// `Cache-Control: public, max-age=60`, `404 NotFound` while there is no
/// primary or it has no public identity, `404 NotPublished` while its
/// service record is not published; `OPTIONS` a CORS preflight; any other
/// method `405`.
pub async fn respond(pool: &PgPool, registry: &Registry, method: &Method) -> Response {
    let mut r = match *method {
        Method::GET | Method::HEAD => get(pool, registry).await,
        Method::OPTIONS => {
            let mut r = StatusCode::NO_CONTENT.into_response();
            let h = r.headers_mut();
            h.insert(
                ACCESS_CONTROL_ALLOW_METHODS,
                HeaderValue::from_static("GET, HEAD, OPTIONS"),
            );
            h.insert(ACCESS_CONTROL_ALLOW_HEADERS, HeaderValue::from_static("*"));
            h.insert(ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static("86400"));
            r
        }
        _ => (
            StatusCode::METHOD_NOT_ALLOWED,
            [(ALLOW, "GET, HEAD, OPTIONS")],
        )
            .into_response(),
    };
    r.headers_mut()
        .insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    r
}
