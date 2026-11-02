//! The PLC stub: DID documents from the state `{"docs": {"did:plc:a":
//! {…}}}` at `GET /<did>` (a missing DID is `404`).

use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde_json::{Value, json};

use super::{Ctl, control};

/// A starting state.
pub fn initial() -> Value {
    json!({"docs": {}})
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

async fn resolve(State(c): State<Ctl>, Path(did): Path<String>, headers: HeaderMap) -> Response {
    c.record("GET", &format!("/{did}"), None, &headers);
    match c.state()["docs"].get(&did) {
        Some(d) => axum::Json(d.clone()).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// The PLC stub's routes.
pub fn router(ctl: Ctl) -> Router {
    Router::new()
        .route("/{did}", get(resolve))
        .merge(control())
        .with_state(ctl)
}
