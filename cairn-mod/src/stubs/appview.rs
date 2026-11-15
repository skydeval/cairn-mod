//! The AppView stub: a takedown push target and the few reads a
//! moderation service makes of an AppView.
//!
//! State:
//!
//! ```json
//! {"did": "did:web:appview.example",
//!  "takedowns": {"<subject key>": {"applied": true, "ref": "…"}},
//!  "push": {"delayMs": 0, "fail": [502], "ignore": false},
//!  "records": {"at://…": {"cid": "…"}},
//!  "profiles": {"did:plc:azaaaaaaaaaaaaaaaaaaaaaa": {"did": "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "handle": "a.test"}},
//!  "answers": {"<nsid>": {…}}}
//! ```
//!
//! - `com.atproto.admin.updateSubjectStatus` and `getSubjectStatus` behave
//!   as the PDS stub's ([`super::pds`]): the same subject keys, the same
//!   `push` controls, the same `aud` check against `did`, its own state.
//! - `app.bsky.actor.getProfile` and `getProfiles` answer from `profiles`
//!   (an unknown actor is left out, or `400 InvalidRequest` for the single
//!   read); `com.atproto.admin.getAccountInfos` answers `{infos: []}`; any
//!   method in `answers` answers that body; any other method is `501
//!   MethodNotImplemented`. Every read is logged.

use axum::Router;
use axum::extract::{Path, RawQuery, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};

use super::{Ctl, control, param, params, xrpc_error};

/// A starting state.
pub fn initial() -> Value {
    json!({"did": null, "takedowns": {}, "push": {"delayMs": 0, "fail": []}, "records": {},
           "profiles": {}, "answers": {}})
}

async fn read(
    State(c): State<Ctl>,
    Path(nsid): Path<String>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    c.record_with(
        "GET",
        &format!("/xrpc/{nsid}"),
        q.as_deref(),
        &headers,
        json!({}),
    );
    let st = c.state();
    if let Some(a) = st["answers"].get(&nsid) {
        return axum::Json(a.clone()).into_response();
    }
    let p = params(q.as_deref());
    match nsid.as_str() {
        "app.bsky.actor.getProfile" => match param(&p, "actor").and_then(|a| profile(&st, a)) {
            Some(v) => axum::Json(v).into_response(),
            None => xrpc_error(400, "InvalidRequest"),
        },
        "app.bsky.actor.getProfiles" => {
            let list: Vec<Value> = p
                .iter()
                .filter(|(k, _)| k == "actors")
                .filter_map(|(_, a)| profile(&st, a))
                .collect();
            axum::Json(json!({"profiles": list})).into_response()
        }
        "com.atproto.admin.getAccountInfos" => axum::Json(json!({"infos": []})).into_response(),
        _ => xrpc_error(501, "MethodNotImplemented"),
    }
}

/// The profile scripted for `actor` (a DID, or a handle a profile names).
fn profile(st: &Value, actor: &str) -> Option<Value> {
    if let Some(p) = st["profiles"].get(actor) {
        return Some(p.clone());
    }
    st["profiles"]
        .as_object()?
        .values()
        .find(|p| p["handle"].as_str() == Some(actor))
        .cloned()
}

/// The AppView stub's routes.
pub fn router(ctl: Ctl) -> Router {
    Router::new()
        .route(
            "/xrpc/com.atproto.admin.updateSubjectStatus",
            post(super::pds::update_subject_status),
        )
        .route(
            "/xrpc/com.atproto.admin.getSubjectStatus",
            get(super::pds::get_subject_status),
        )
        .route("/xrpc/{nsid}", get(read))
        .merge(control())
        .with_state(ctl)
}
