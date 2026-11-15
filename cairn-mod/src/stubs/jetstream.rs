//! The jetstream stub: `GET /subscribe` as a WebSocket of JSON frames,
//! filtered as a jetstream filters.
//!
//! State:
//!
//! ```json
//! {"events": [{"did": "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "time_us": 1700000000000000, "kind": "commit",
//!              "commit": {"rev": "…", "operation": "create",
//!                         "collection": "app.bsky.graph.verification",
//!                         "rkey": "3k…", "record": {…}, "cid": "bafy…"}},
//!             {"did": "did:plc:bzaaaaaaaaaaaaaaaaaaaaaa", "time_us": 1700000000000001, "kind": "identity",
//!              "identity": {…}}],
//!  "generation": 0,
//!  "refuse": null}
//! ```
//!
//! - **Filters.** `wantedCollections` (repeated; an entry ending in `.*`
//!   is a prefix) narrows commit frames only; `wantedDids` (repeated)
//!   narrows every frame, `#identity` and `#account` included. Without a
//!   filter every frame passes.
//! - **Cursor.** With `cursor` (a `time_us`), every passing frame whose
//!   `time_us` is above it is replayed, in the order of `events` (scripts
//!   append in time order), then the stream goes
//!   on live; without one, only frames added after the connection.
//! - **Live.** A frame appended to `events` (a `PATCH` of the state, or
//!   [`push`]) reaches every open connection it passes within 50 ms.
//! - **Drops.** Raising `generation` closes every connection opened under
//!   an older one (a dropped socket, to test reconnects). `refuse: <status>`
//!   answers new connections with that status instead of upgrading.
//! - Each connection is logged with its query.

use std::time::Duration;

use axum::Router;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{RawQuery, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde_json::{Value, json};

use super::{Ctl, control, param, params, xrpc_error};

/// The subscription path.
pub const SUBSCRIBE: &str = "/subscribe";

/// A starting state.
pub fn initial() -> Value {
    json!({"events": [], "generation": 0, "refuse": null})
}

/// Append `event` to the stub's frames.
pub fn push(ctl: &Ctl, event: Value) {
    ctl.update(|s| {
        if let Some(e) = s["events"].as_array_mut() {
            e.push(event);
        } else {
            s["events"] = json!([event]);
        }
    });
}

/// One connection's filters.
#[derive(Debug, Clone, Default)]
pub struct Filter {
    collections: Vec<String>,
    dids: Vec<String>,
}

impl Filter {
    /// The filters of a subscription's query.
    pub fn from_query(q: Option<&str>) -> Self {
        let p = params(q);
        let all = |k: &str| {
            p.iter()
                .filter(|(n, _)| n == k)
                .map(|(_, v)| v.clone())
                .collect::<Vec<_>>()
        };
        Self {
            collections: all("wantedCollections"),
            dids: all("wantedDids"),
        }
    }

    /// Whether `event` passes.
    pub fn passes(&self, event: &Value) -> bool {
        if !self.dids.is_empty()
            && !event["did"]
                .as_str()
                .is_some_and(|d| self.dids.iter().any(|w| w == d))
        {
            return false;
        }
        if event["kind"] != "commit" || self.collections.is_empty() {
            return true;
        }
        let coll = event["commit"]["collection"].as_str().unwrap_or_default();
        self.collections.iter().any(|w| match w.strip_suffix(".*") {
            Some(prefix) => coll.starts_with(prefix) && coll[prefix.len()..].starts_with('.'),
            None => w == coll,
        })
    }
}

async fn subscribe(
    ws: WebSocketUpgrade,
    State(c): State<Ctl>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    c.record("GET", SUBSCRIBE, q.as_deref(), &headers);
    if let Some(status) = c.state()["refuse"].as_u64() {
        return xrpc_error(u16::try_from(status).unwrap_or(503), "StubRefused");
    }
    let filter = Filter::from_query(q.as_deref());
    let cursor = param(&params(q.as_deref()), "cursor").and_then(|v| v.parse::<i64>().ok());
    ws.on_upgrade(move |socket| stream(c, socket, filter, cursor))
        .into_response()
}

async fn stream(c: Ctl, mut socket: WebSocket, filter: Filter, cursor: Option<i64>) {
    let st = c.state();
    let generation = st["generation"].as_i64().unwrap_or(0);
    let mut sent = if cursor.is_some() {
        0
    } else {
        st["events"].as_array().map_or(0, Vec::len)
    };
    loop {
        let st = c.state();
        if st["generation"].as_i64().unwrap_or(0) != generation {
            let _ = socket.send(Message::Close(None)).await;
            return;
        }
        let events = st["events"].as_array().cloned().unwrap_or_default();
        while sent < events.len() {
            let e = &events[sent];
            sent += 1;
            let after_cursor =
                cursor.is_none_or(|cur| e["time_us"].as_i64().is_some_and(|t| t > cur));
            if !after_cursor || !filter.passes(e) {
                continue;
            }
            if socket
                .send(Message::Text(e.to_string().into()))
                .await
                .is_err()
            {
                return;
            }
        }
        tokio::select! {
            msg = socket.recv() => {
                if matches!(msg, None | Some(Err(_)) | Some(Ok(Message::Close(_)))) {
                    return;
                }
            }
            () = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
}

/// The jetstream stub's routes.
pub fn router(ctl: Ctl) -> Router {
    Router::new()
        .route(SUBSCRIBE, get(subscribe))
        .merge(control())
        .with_state(ctl)
}
