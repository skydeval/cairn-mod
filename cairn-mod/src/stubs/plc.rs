//! The PLC stub: DID documents from the state `{"docs": {"did:plc:a":
//! {…}}}` at `GET /<did>` (a missing DID is `404`), and audit logs from
//! `{"audit": {"did:plc:a": [<entry>, …]}}` at `GET /<did>/log/audit` (a
//! missing DID is `404`), each answered after `auditDelayMs` (default 0; set
//! it above 5000 to exercise the timeline's 5 s bound). Documents are
//! answered after `resolveDelayMs` (default 0), to stall DID resolution.

use std::time::Duration;

use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde_json::{Value, json};

use super::{Ctl, control};

/// A starting state.
pub fn initial() -> Value {
    json!({"docs": {}, "audit": {}, "auditDelayMs": 0, "resolveDelayMs": 0})
}

/// A DID document naming `pds` as the `#atproto_pds` endpoint (and, when
/// given, `appview` as `#bsky_appview`).
pub fn doc(did: &str, pds: &str, appview: Option<&str>) -> Value {
    let mut services = vec![
        json!({"id": "#atproto_pds", "type": "AtprotoPersonalDataServer", "serviceEndpoint": pds}),
    ];
    if let Some(a) = appview {
        services.push(json!({"id": "#bsky_appview", "type": "BskyAppView", "serviceEndpoint": a}));
    }
    json!({"id": did, "alsoKnownAs": [], "service": services})
}

/// One audit-log entry, as the PLC directory writes it.
pub fn audit_entry(did: &str, kind: &str, created_at: &str) -> Value {
    json!({
        "did": did, "cid": "bafyreistub", "nullified": false, "createdAt": created_at,
        "operation": {"type": kind}
    })
}

async fn resolve(State(c): State<Ctl>, Path(did): Path<String>, headers: HeaderMap) -> Response {
    c.record("GET", &format!("/{did}"), None, &headers);
    let delay = c.state()["resolveDelayMs"].as_u64().unwrap_or(0);
    if delay > 0 {
        tokio::time::sleep(Duration::from_millis(delay)).await;
    }
    match c.state()["docs"].get(&did) {
        Some(d) => axum::Json(d.clone()).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn audit_log(State(c): State<Ctl>, Path(did): Path<String>, headers: HeaderMap) -> Response {
    c.record("GET", &format!("/{did}/log/audit"), None, &headers);
    let state = c.state();
    let delay = state["auditDelayMs"].as_u64().unwrap_or(0);
    if delay > 0 {
        tokio::time::sleep(Duration::from_millis(delay)).await;
    }
    match state["audit"].get(&did) {
        Some(log) => axum::Json(log.clone()).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// The PLC stub's routes.
pub fn router(ctl: Ctl) -> Router {
    Router::new()
        .route("/{did}", get(resolve))
        .route("/{did}/log/audit", get(audit_log))
        .merge(control())
        .with_state(ctl)
}
