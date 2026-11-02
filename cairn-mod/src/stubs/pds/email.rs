//! The PDS stub's email routes (: the test PDS of items 2–5,
//! 15–17, 19, 22–25): `com.atproto.server.describeServer` and
//! `com.atproto.admin.sendEmail`.
//!
//! State, under the PDS stub's `email` key:
//!
//! ```json
//! {"did": null,
//!  "describe": [503],
//!  "send": [{"status": 503}, {"status": 200, "body": {"sent": false}, "delayMs": 100}],
//!  "delayMs": 0,
//!  "hold": false,
//!  "holdNotMember": null,
//!  "inFlight": 0,
//!  "highWater": 0}
//! ```
//!
//! - `did`: what `describeServer` answers; `null` answers
//!   `did:web:<the request's Host name>`, the identity cairn expects.
//! - `describe`: statuses `describeServer` fails with, one per request, until
//!   empty.
//! - `send`: `sendEmail` answers, one per request, until empty; then `200
//!   {"sent": true}`. Each has a `status`, an optional `body` (a non-200
//!   without one is an XRPC error `StubFailure`), an optional `delayMs` and
//!   an optional `hold`.
//! - `delayMs`: a delay before every `sendEmail` answer.
//! - `hold`: while true, every `sendEmail` waits before answering (a reply's
//!   own `hold: true` turns it on when that reply is taken, so a script can
//!   hold its third send, say); set it false with `PATCH /_stub/state` to
//!   release them. When a send starts holding and
//!   `holdNotMember` names a DID, the prism stub (when wired) flips that DID
//!   to `notMember`.
//! - `inFlight` / `highWater`: `sendEmail` requests being answered now, and
//!   the most at once.
//!
//! The request log carries each call's bearer token claims (`claims`) and,
//! for `sendEmail`, its JSON body (`body`).

use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};

use crate::stubs::{Ctl, lxm_of, xrpc_error};

/// `com.atproto.server.describeServer`.
const DESCRIBE: &str = "/xrpc/com.atproto.server.describeServer";
/// `com.atproto.admin.sendEmail`.
const SEND: &str = "/xrpc/com.atproto.admin.sendEmail";

/// The `email` part of the PDS stub's starting state.
pub fn initial() -> Value {
    json!({"did": null, "describe": [], "send": [], "delayMs": 0, "hold": false,
           "holdNotMember": null, "inFlight": 0, "highWater": 0})
}

#[derive(Clone)]
struct EmailState {
    pds: Ctl,
    prism: Option<Ctl>,
}

fn host_name(headers: &HeaderMap) -> String {
    let host = headers
        .get(axum::http::header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    // Strip a port; an IPv6 literal keeps its brackets.
    match host.rsplit_once(':') {
        Some((name, port)) if !name.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            name.to_owned()
        }
        _ => host.to_owned(),
    }
}

/// Pop the first element of `email.<key>`, if any.
fn pop(ctl: &Ctl, key: &str) -> Option<Value> {
    let mut out = None;
    ctl.update(|s| {
        if let Some(q) = s["email"][key].as_array_mut()
            && !q.is_empty()
        {
            out = Some(q.remove(0));
        }
    });
    out
}

async fn describe_server(State(st): State<EmailState>, headers: HeaderMap) -> Response {
    st.pds
        .record_with("GET", DESCRIBE, None, &headers, json!({}));
    if let Some(status) = pop(&st.pds, "describe").and_then(|s| s.as_u64()) {
        return xrpc_error(u16::try_from(status).unwrap_or(500), "StubFailure");
    }
    let did = st.pds.state()["email"]["did"]
        .as_str()
        .map_or_else(|| format!("did:web:{}", host_name(&headers)), str::to_owned);
    axum::Json(json!({"did": did, "availableUserDomains": []})).into_response()
}

fn holding(ctl: &Ctl) -> bool {
    ctl.state()["email"]["hold"].as_bool().unwrap_or(false)
}

async fn send_email(State(st): State<EmailState>, headers: HeaderMap, body: Bytes) -> Response {
    let input: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    st.pds
        .record_with("POST", SEND, None, &headers, json!({"body": input}));
    if lxm_of(&headers).as_deref() != Some("com.atproto.admin.sendEmail") {
        return xrpc_error(401, "InvalidToken");
    }
    st.pds.update(|s| {
        let n = s["email"]["inFlight"].as_u64().unwrap_or(0) + 1;
        s["email"]["inFlight"] = n.into();
        if n > s["email"]["highWater"].as_u64().unwrap_or(0) {
            s["email"]["highWater"] = n.into();
        }
    });
    let reply = pop(&st.pds, "send").unwrap_or_else(|| json!({"status": 200}));
    let delay = reply["delayMs"]
        .as_u64()
        .or_else(|| st.pds.state()["email"]["delayMs"].as_u64())
        .unwrap_or(0);
    if delay > 0 {
        tokio::time::sleep(Duration::from_millis(delay)).await;
    }
    if reply["hold"].as_bool() == Some(true) {
        st.pds.update(|s| s["email"]["hold"] = true.into());
    }
    if holding(&st.pds) {
        let flip = st.pds.state()["email"]["holdNotMember"]
            .as_str()
            .map(str::to_owned);
        if let (Some(did), Some(prism)) = (flip, &st.prism) {
            prism.update(|s| s["members"][&did] = json!("notMember"));
        }
        while holding(&st.pds) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
    st.pds.update(|s| {
        let n = s["email"]["inFlight"].as_u64().unwrap_or(1);
        s["email"]["inFlight"] = n.saturating_sub(1).into();
    });
    let status = reply["status"]
        .as_u64()
        .and_then(|s| u16::try_from(s).ok())
        .unwrap_or(200);
    match reply.get("body") {
        Some(b) => (
            axum::http::StatusCode::from_u16(status)
                .unwrap_or(axum::http::StatusCode::INTERNAL_SERVER_ERROR),
            axum::Json(b.clone()),
        )
            .into_response(),
        None if status == 200 => axum::Json(json!({"sent": true})).into_response(),
        None => xrpc_error(status, "StubFailure"),
    }
}

#[cfg(test)]
mod tests;

/// The email routes, on the PDS stub's control block; `prism` is the prism
/// stub's, for `holdNotMember`.
pub fn router(pds: Ctl, prism: Option<Ctl>) -> Router {
    Router::new()
        .route(DESCRIBE, get(describe_server))
        .route(SEND, post(send_email))
        .with_state(EmailState { pds, prism })
}
