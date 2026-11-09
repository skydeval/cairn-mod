//! Integration stubs for verification (: "stubs that behave as prism's
//! spec says"), run beside `cairn serve` with `cairn stubs` (a build with
//! the `stubs` feature; never a release build).
//!
//! Each stub is an HTTP server whose behaviour is a JSON state document,
//! driven over its own control routes so a scenario is a few `curl`s:
//!
//! - `GET /_stub/state`, `PUT /_stub/state` (replace), `PATCH
//!   /_stub/state` (replace the top-level keys given);
//! - `GET /_stub/log`: every request the stub served (method, path, query,
//!   and the `lxm` of its bearer token when it carried one; a blob answer's
//!   entry also its `range`, `status`, `sent` bytes and `done`/`closed`,
//!   [`blob`]).
//!
//! The control routes take a state body of any size (#308: blobs over the
//! 2 MiB default); a large blob is better given as a file path in
//! `blobFiles` ([`blob`]).
//!
//! The stubs: [`prism`] (E1, E5 versions and listing; refuses a wrong
//! `lxm` with `401 InvalidToken`; every answer checked against the
//! committed `tools.cairn.appview.*` lexicons), [`pds`] (records, repo
//! status, admin pushes and reads with hold/delay/`429`/`502` controls,
//! `getBlob` answered by [`blob`]), [`plc`], [`media`] (a `[media] sources`
//! template host, also answered by [`blob`]), [`relay`] (lagged replay, forged and stripped blocks, `#sync`,
//! `OutdatedCursor`, and a signed mode whose frames carry real signed
//! commits over real MSTs), [`labels`] (a label consumer that hides, removes
//! and restores per prism's retry table) and [`labeler`] (a test labeler that
//! emits scripted signed labels, misrouted ones included).

pub mod blob;
pub mod labeler;
pub mod labels;
pub mod media;
pub mod pds;
pub mod plc;
pub mod prism;
pub mod relay;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};

use axum::Json;
use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use tokio::task::JoinHandle;

/// A stub's state and request log.
#[derive(Debug, Clone)]
pub struct Ctl {
    state: Arc<Mutex<Value>>,
    log: Arc<Mutex<Vec<Value>>>,
}

impl Ctl {
    /// A control block starting from `state`.
    pub fn new(state: Value) -> Self {
        Self {
            state: Arc::new(Mutex::new(state)),
            log: Arc::default(),
        }
    }

    /// A copy of the state.
    pub fn state(&self) -> Value {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Change the state.
    pub fn update(&self, f: impl FnOnce(&mut Value)) {
        f(&mut self.state.lock().unwrap_or_else(PoisonError::into_inner));
    }

    /// Record a request.
    pub fn record(&self, method: &str, path: &str, query: Option<&str>, headers: &HeaderMap) {
        self.log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(json!({"method": method, "path": path, "query": query, "lxm": lxm_of(headers)}));
    }

    /// Record a blob request with its `Range` header; returns the entry's
    /// index, for [`Ctl::amend`].
    pub fn record_blob(
        &self,
        method: &str,
        path: &str,
        query: Option<&str>,
        headers: &HeaderMap,
    ) -> usize {
        let range = headers
            .get(axum::http::header::RANGE)
            .and_then(|v| v.to_str().ok());
        let mut log = self.log.lock().unwrap_or_else(PoisonError::into_inner);
        log.push(json!({"method": method, "path": path, "query": query,
                        "lxm": lxm_of(headers), "range": range}));
        log.len() - 1
    }

    /// Change the log entry at `idx`.
    pub fn amend(&self, idx: usize, f: impl FnOnce(&mut Value)) {
        if let Some(e) = self
            .log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(idx)
        {
            f(e);
        }
    }

    /// Record a request with its bearer token's claims (`claims`, unverified)
    /// and the keys of `extra`.
    pub fn record_with(
        &self,
        method: &str,
        path: &str,
        query: Option<&str>,
        headers: &HeaderMap,
        extra: Value,
    ) {
        let mut entry = json!({"method": method, "path": path, "query": query,
                               "lxm": lxm_of(headers), "claims": claims_of(headers)});
        if let (Some(e), Some(x)) = (entry.as_object_mut(), extra.as_object()) {
            for (k, v) in x {
                e.insert(k.clone(), v.clone());
            }
        }
        self.log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(entry);
    }

    /// The log.
    pub fn log(&self) -> Vec<Value> {
        self.log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// The claims of the request's bearer token (unverified: the stubs check
/// the method binding, not signatures).
pub fn claims_of(headers: &HeaderMap) -> Option<Value> {
    let token = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")?;
    let payload = URL_SAFE_NO_PAD.decode(token.split('.').nth(1)?).ok()?;
    serde_json::from_slice(&payload).ok()
}

/// The `lxm` claim of the request's bearer token (unverified).
pub fn lxm_of(headers: &HeaderMap) -> Option<String> {
    claims_of(headers)?.get("lxm")?.as_str().map(str::to_owned)
}

/// An XRPC error answer.
pub fn xrpc_error(status: u16, error: &str) -> Response {
    (
        StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        Json(json!({"error": error, "message": error})),
    )
        .into_response()
}

async fn get_state(State(c): State<Ctl>) -> Json<Value> {
    Json(c.state())
}

async fn put_state(State(c): State<Ctl>, Json(v): Json<Value>) -> StatusCode {
    c.update(|s| *s = v);
    StatusCode::NO_CONTENT
}

async fn patch_state(State(c): State<Ctl>, Json(v): Json<Value>) -> StatusCode {
    c.update(|s| {
        if let (Some(s), Some(v)) = (s.as_object_mut(), v.as_object()) {
            for (k, x) in v {
                s.insert(k.clone(), x.clone());
            }
        }
    });
    StatusCode::NO_CONTENT
}

async fn get_log(State(c): State<Ctl>) -> Json<Value> {
    Json(Value::Array(c.log()))
}

/// The control routes every stub serves.
pub fn control() -> Router<Ctl> {
    Router::new()
        .route(
            "/_stub/state",
            get(get_state).put(put_state).patch(patch_state),
        )
        .route("/_stub/log", get(get_log))
        .layer(axum::extract::DefaultBodyLimit::disable())
}

/// Serve `app` on `addr` (port 0 for any); returns the bound address.
///
/// # Panics
///
/// The address cannot be bound.
pub async fn spawn(app: Router, addr: SocketAddr) -> (SocketAddr, JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("bind a stub");
    let bound = listener.local_addr().expect("stub address");
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (bound, task)
}

/// A query string's parameters, repeated keys kept.
pub fn params(q: Option<&str>) -> Vec<(String, String)> {
    url::form_urlencoded::parse(q.unwrap_or("").as_bytes())
        .into_owned()
        .collect()
}

/// The first value of `k`.
pub fn param<'a>(p: &'a [(String, String)], k: &str) -> Option<&'a str> {
    p.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str())
}

#[cfg(test)]
mod tests;
