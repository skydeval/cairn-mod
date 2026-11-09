//! The `[media] sources` stub: `GET /<did>/<cid>` answers the blob keyed
//! `<did>/<cid>` from the state `{"blobs": {"<did>/<cid>": "<base64>"},
//! "blobFiles": {"<did>/<cid>": "/path"}, "blobCtl": {…}, "chunkBytes":
//! 65536, "delayMs": 0}` as [`super::blob`] says (Range, `Content-Length`,
//! scripted answers, pacing); a missing blob is `404`. Configure
//! `sources = ["http://…/{did}/{cid}"]` (a stub run allows http).

use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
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
    let idx = c.record_blob("GET", &format!("/{did}/{cid}"), None, &headers);
    let st = c.state();
    let key = format!("{did}/{cid}");
    match super::blob::answer(&c, idx, &st, &key, &headers, &st).await {
        Some(r) => r,
        None => {
            c.amend(idx, |e| e["status"] = json!(404));
            StatusCode::NOT_FOUND.into_response()
        }
    }
}

/// The media stub's routes.
pub fn router(ctl: Ctl) -> Router {
    Router::new()
        .route("/{did}/{cid}", get(blob))
        .merge(control())
        .with_state(ctl)
}
