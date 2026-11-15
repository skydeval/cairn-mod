//! The stubs' https front: `did:web` documents for named hosts, and the
//! fixed-host APIs (Bunny's and CloudFront's) dispatched by `Host`, all on
//! one TLS listener whose certificate names every host it serves
//! ([`super::tls::TestTls::generate_for`]).
//!
//! **`did:web` documents** ([`router`]), state:
//!
//! ```json
//! {"didDocs": {"labeler.sandbox.test": {"id": "did:web:labeler.sandbox.test", …}},
//!  "didJson": true,
//!  "didJsonOff": ["other.sandbox.test"]}
//! ```
//!
//! `GET /.well-known/did.json` answers the document scripted for the
//! request's host (its `Host` without a port). `didJson: false` turns the
//! route off for every host and a host listed in `didJsonOff` for that
//! host: either answers `404`, as a host that serves no document. An
//! unscripted host is `404` too.
//!
//! **Dispatch** ([`dispatch`]): a request whose host is one of the given
//! names goes to that name's router (the Bunny stub as `api.bunny.net`,
//! the CloudFront stub as `cloudfront.amazonaws.com`); every other request
//! goes to the `did:web` router.

use axum::Router;
use axum::extract::{Request, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde_json::{Value, json};

use super::{Ctl, control, xrpc_error};

/// Bunny's API host.
pub const BUNNY_HOST: &str = "api.bunny.net";
/// CloudFront's API host.
pub const CLOUDFRONT_HOST: &str = "cloudfront.amazonaws.com";

/// A starting state.
pub fn initial() -> Value {
    json!({"didDocs": {}, "didJson": true, "didJsonOff": []})
}

/// The request's host, lower-case, without a port.
pub fn host_of(headers: &HeaderMap) -> Option<String> {
    let h = headers
        .get(axum::http::header::HOST)?
        .to_str()
        .ok()?
        .to_ascii_lowercase();
    if h.starts_with('[') {
        return h.split(']').next().map(|s| format!("{s}]"));
    }
    Some(h.split(':').next().unwrap_or_default().to_owned())
}

async fn did_json(State(c): State<Ctl>, headers: HeaderMap) -> Response {
    let host = host_of(&headers).unwrap_or_default();
    c.record_with(
        "GET",
        "/.well-known/did.json",
        None,
        &headers,
        json!({"host": host}),
    );
    let st = c.state();
    let off = st["didJson"].as_bool() == Some(false)
        || st["didJsonOff"]
            .as_array()
            .is_some_and(|l| l.iter().any(|h| h.as_str() == Some(host.as_str())));
    if off {
        return xrpc_error(404, "NotFound");
    }
    match st["didDocs"].get(&host) {
        Some(doc) => axum::Json(doc.clone()).into_response(),
        None => xrpc_error(404, "NotFound"),
    }
}

/// The `did:web` routes.
pub fn router(ctl: Ctl) -> Router {
    Router::new()
        .route("/.well-known/did.json", get(did_json))
        .merge(control())
        .with_state(ctl)
}

#[derive(Clone)]
struct Table {
    hosts: Vec<(String, Router)>,
    default: Router,
}

async fn forward(State(t): State<Table>, req: Request) -> Response {
    let host = host_of(req.headers()).unwrap_or_default();
    let mut r = t
        .hosts
        .iter()
        .find(|(h, _)| *h == host)
        .map_or_else(|| t.default.clone(), |(_, r)| r.clone());
    match tower_service::Service::call(&mut r, req).await {
        Ok(resp) => resp,
        Err(never) => match never {},
    }
}

/// One router that sends each request to the router of its host in
/// `hosts`, or to `default`.
pub fn dispatch(hosts: Vec<(String, Router)>, default: Router) -> Router {
    Router::new()
        .fallback(forward)
        .with_state(Table { hosts, default })
}
