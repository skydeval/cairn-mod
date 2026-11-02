//! The `[media] sources` stub: `GET /<did>/<cid>` answers the blob from the
//! state `{"blobs": {"<did>/<cid>": "<base64>"}, "chunkBytes": 65536,
//! "delayMs": 0}`, streamed and paced like the PDS stub's `getBlob`; a
//! missing blob is `404`. Configure `sources = ["http://…/{did}/{cid}"]`
//! (a stub run allows http).

use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};

use super::{Ctl, control};

/// A starting state.
pub fn initial() -> Value {
    json!({"blobs": {}, "chunkBytes": 65536, "delayMs": 0})
}

async fn blob(
    State(c): State<Ctl>,
    Path((did, cid)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    c.record("GET", &format!("/{did}/{cid}"), None, &headers);
    let st = c.state();
    match st["blobs"][format!("{did}/{cid}")]
        .as_str()
        .and_then(|b| STANDARD.decode(b).ok())
    {
        Some(bytes) => super::pds::paced(
            bytes,
            st["chunkBytes"].as_u64().unwrap_or(65536),
            st["delayMs"].as_u64().unwrap_or(0),
        ),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// The media stub's routes.
pub fn router(ctl: Ctl) -> Router {
    Router::new()
        .route("/{did}/{cid}", get(blob))
        .merge(control())
        .with_state(ctl)
}
