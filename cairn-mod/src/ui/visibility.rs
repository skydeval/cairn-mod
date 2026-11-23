//! The labeler gate: every `/ui/labelers/{id}…` route answers a member who
//! does not see labeler `{id}` ([`umbrae_gate::sees`]) exactly as it
//! answers an id no labeler has.
//!
//! The gate stands in front of the UI's routes. For a signed-in member who
//! does not see the labeler a path names, it sends the request on with the
//! id replaced by [`UNSEEN`], which no labeler has, to the same routes
//! without the gate. So each route gives its own unknown-id answer, at the
//! point and in the order it would for an unknown id (its sign-in, CSRF and
//! permission checks included), and no route reads the labeler first. No
//! route's unknown-id answer names the id it was given.
//!
//! A request with no session goes on unchanged: every route sends it to
//! sign in, whatever the id.

use axum::Router;
use axum::extract::Request;
use axum::http::HeaderMap;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use sqlx::PgPool;

use crate::error::Error;
use crate::model::labeler::umbrae_gate;

/// The labeler id a gated request is sent on with: no labeler has it.
pub const UNSEEN: i64 = i64::MAX;

/// The labeler id `/ui/labelers/{id}` or `/ui/labelers/{id}/…` names, and
/// the rest of the path after it.
fn labeler_path(path: &str) -> Option<(i64, &str)> {
    let rest = path.strip_prefix("/ui/labelers/")?;
    let end = rest.find('/').unwrap_or(rest.len());
    let (id, tail) = rest.split_at(end);
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((id.parse().ok()?, tail))
}

/// The DID of the request's unexpired session, if any.
async fn session_did(pool: &PgPool, headers: &HeaderMap) -> Result<Option<String>, sqlx::Error> {
    let Some(token) = super::session::token_of(headers) else {
        return Ok(None);
    };
    sqlx::query_scalar(
        "SELECT did FROM ui_session WHERE token_hash = $1 AND expires_at > clock_timestamp()",
    )
    .bind(super::session::token_hash(&token))
    .fetch_optional(pool)
    .await
}

/// Whether the request's member does not see labeler `id`.
async fn unseen(pool: &PgPool, headers: &HeaderMap, id: i64) -> Result<bool, sqlx::Error> {
    let Some(did) = session_did(pool, headers).await? else {
        return Ok(false);
    };
    let mut conn = pool.acquire().await?;
    Ok(!umbrae_gate::sees(&mut conn, &did, id).await?)
}

/// The gate itself (see the module docs); `ungated` is the UI's routes
/// without it.
pub async fn gate(pool: PgPool, ungated: Router, mut req: Request, next: Next) -> Response {
    let Some((id, tail)) = labeler_path(req.uri().path()) else {
        return next.run(req).await;
    };
    match unseen(&pool, req.headers(), id).await {
        Ok(false) => next.run(req).await,
        Ok(true) => {
            let mut to = format!("/ui/labelers/{UNSEEN}{tail}");
            if let Some(q) = req.uri().query() {
                to.push('?');
                to.push_str(q);
            }
            match to.parse() {
                Ok(uri) => *req.uri_mut() = uri,
                Err(_) => return axum::http::StatusCode::NOT_FOUND.into_response(),
            }
            // A fresh request for the routes: the first routing's path
            // parameters must not reach the second.
            let (mut parts, body) = req.into_parts();
            parts.extensions = axum::http::Extensions::new();
            let req = Request::from_parts(parts, body);
            let mut r = ungated;
            match tower_service::Service::call(&mut r, req).await {
                Ok(resp) => resp,
                Err(never) => match never {},
            }
        }
        Err(e) => Error::from(e).into_response(),
    }
}

/// The labeler a team screen or form names (`?labeler=`, a `labeler`
/// field), as the screen should treat it: the id itself when the member
/// sees it, else [`UNSEEN`], which every screen answers as an unknown id.
///
/// # Errors
///
/// A database error.
pub async fn as_seen(pool: &PgPool, did: &str, id: i64) -> Result<i64, sqlx::Error> {
    let mut conn = pool.acquire().await?;
    Ok(if umbrae_gate::sees(&mut conn, did, id).await? {
        id
    } else {
        UNSEEN
    })
}

#[cfg(test)]
#[path = "visibility_tests.rs"]
mod tests;
