//! The blob-divert service stub: `POST
//! /xrpc/com.atproto.unspecced.reportBlob?did=…&uri=…` with HTTP Basic
//! `admin:<password>` and the blob as the body.
//!
//! State:
//!
//! ```json
//! {"password": "divert-secret",
//!  "fail": [502, {"status": 500}],
//!  "delayMs": 0,
//!  "uploads": [{"did": "…", "uri": "…", "contentType": "image/jpeg",
//!               "size": 1234, "sha256": "<hex>", "cid": "bafkrei…"}]}
//! ```
//!
//! - Without the Basic credentials `admin:<password>` (or with another
//!   password): `401 AuthRequired`, nothing kept.
//! - `fail` is a queue of statuses answered in turn, after the body has
//!   been read (an upload that reached the service and was refused).
//! - `delayMs` holds the answer after the body has been read.
//! - Otherwise `200 {}`, and the upload is kept in `uploads` with the
//!   body's size, SHA-256 and raw CID (CIDv1, `raw`, SHA-256), so a test
//!   compares it with the blob it diverted.

use axum::Router;
use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{Ctl, control, param, params, scripted_status, take_scripted, xrpc_error};

/// The upload method's path.
pub const REPORT_BLOB: &str = "/xrpc/com.atproto.unspecced.reportBlob";

/// A starting state.
pub fn initial() -> Value {
    json!({"password": "divert-secret", "fail": [], "delayMs": 0, "uploads": []})
}

fn authorized(st: &Value, headers: &HeaderMap) -> bool {
    let Some(password) = st["password"].as_str() else {
        return false;
    };
    let want = format!("Basic {}", STANDARD.encode(format!("admin:{password}")));
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        == Some(want.as_str())
}

async fn report_blob(
    State(c): State<Ctl>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
    body: Bytes,
) -> Response {
    let p = params(q.as_deref());
    let ok = authorized(&c.state(), &headers);
    c.record_with(
        "POST",
        REPORT_BLOB,
        q.as_deref(),
        &headers,
        json!({"authorized": ok, "size": body.len()}),
    );
    if !ok {
        return xrpc_error(401, "AuthRequired");
    }
    let Some(did) = param(&p, "did") else {
        return xrpc_error(400, "InvalidRequest");
    };
    if let Some(f) = take_scripted(&c, "fail") {
        return xrpc_error(scripted_status(&f), "StubFailure");
    }
    super::scripted_delay(&c, "reportBlob").await;
    let upload = json!({
        "did": did,
        "uri": param(&p, "uri"),
        "contentType": headers.get(axum::http::header::CONTENT_TYPE).and_then(|v| v.to_str().ok()),
        "size": body.len(),
        "sha256": hex::encode(Sha256::digest(&body)),
        "cid": crate::model::labeler::profile::blob_cid(&body),
    });
    c.update(|s| {
        if let Some(u) = s["uploads"].as_array_mut() {
            u.push(upload);
        } else {
            s["uploads"] = json!([upload]);
        }
    });
    axum::Json(json!({})).into_response()
}

/// The divert stub's routes.
pub fn router(ctl: Ctl) -> Router {
    Router::new()
        .route(REPORT_BLOB, post(report_blob))
        .merge(control())
        .layer(axum::extract::DefaultBodyLimit::disable())
        .with_state(ctl)
}
