//! The chat service stub: the `chat.bsky.moderation.*` methods a
//! moderation service calls with service auth.
//!
//! State:
//!
//! ```json
//! {"did": "did:web:chat.example",
//!  "convos": {"<convoId>": {"members": ["did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "did:plc:bzaaaaaaaaaaaaaaaaaaaaaa"],
//!                           "messages": [{"id": "m1", "sender": "did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
//!                                         "text": "hi", "sentAt": "…"}],
//!                           "rev": "…"}},
//!  "actors": {"did:plc:azaaaaaaaaaaaaaaaaaaaaaa": {"day": {…}, "month": {…}, "all": {…}}},
//!  "answers": {"<nsid>": {…}},
//!  "fail": {"<nsid>": [502]},
//!  "delayMs": {"<nsid>": 0},
//!  "access": {"did:plc:azaaaaaaaaaaaaaaaaaaaaaa": {"allowAccess": false, "ref": "…"}}}
//! ```
//!
//! - Every method needs a service token whose `lxm` is the method and,
//!   with `did` set, whose `aud` is that DID; otherwise `401 InvalidToken`.
//! - `fail[<nsid>]` is a queue of statuses answered in turn; `delayMs`
//!   stalls a method before it answers; `answers[<nsid>]` replaces the
//!   built answer with the given body.
//! - `getMessageContext {convoId?, messageId, before, after}`: the message
//!   and up to `before`/`after` (default 5) of its neighbours in its
//!   conversation, oldest first; an unknown message is `400
//!   InvalidRequest`.
//! - `getActorMetadata {actor}`: the scripted metadata, zero counts when
//!   none.
//! - `getConvo {convoId}`, `getConvos {convoIds}` and `getConvoMembers
//!   {convoId}`: the conversations and their members as scripted.
//! - `updateActorAccess {actor, allowAccess, ref?}` records the change
//!   under `access`.

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};

use super::{Ctl, control, param, params, scripted_status, service_auth_ok, xrpc_error};

/// `getMessageContext`.
pub const GET_MESSAGE_CONTEXT: &str = "chat.bsky.moderation.getMessageContext";
/// `getActorMetadata`.
pub const GET_ACTOR_METADATA: &str = "chat.bsky.moderation.getActorMetadata";
/// `getConvo`.
pub const GET_CONVO: &str = "chat.bsky.moderation.getConvo";
/// `getConvos`.
pub const GET_CONVOS: &str = "chat.bsky.moderation.getConvos";
/// `getConvoMembers`.
pub const GET_CONVO_MEMBERS: &str = "chat.bsky.moderation.getConvoMembers";
/// `updateActorAccess`.
pub const UPDATE_ACTOR_ACCESS: &str = "chat.bsky.moderation.updateActorAccess";

/// A starting state.
pub fn initial() -> Value {
    json!({"did": null, "convos": {}, "actors": {}, "answers": {}, "fail": {},
           "delayMs": {}, "access": {}})
}

fn message_view(convo: &str, m: &Value) -> Value {
    json!({"$type": "chat.bsky.convo.defs#messageView",
           "id": m["id"], "rev": m["rev"].as_str().unwrap_or("2222222222222"),
           "text": m["text"].as_str().unwrap_or_default(),
           "sender": {"did": m["sender"]},
           "sentAt": m["sentAt"].as_str().unwrap_or("2026-01-01T00:00:00.000Z"),
           "convoId": convo})
}

fn convo_view(id: &str, c: &Value) -> Value {
    let members: Vec<Value> = c["members"]
        .as_array()
        .map(|m| m.iter().map(|d| json!({"did": d})).collect())
        .unwrap_or_default();
    json!({"id": id, "rev": c["rev"].as_str().unwrap_or("2222222222222"),
           "members": members})
}

fn message_context(st: &Value, p: &[(String, String)]) -> Response {
    let Some(mid) = param(p, "messageId") else {
        return xrpc_error(400, "InvalidRequest");
    };
    let n = |k: &str| {
        param(p, k)
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(5)
    };
    let (before, after) = (n("before"), n("after"));
    let want_convo = param(p, "convoId");
    let empty = serde_json::Map::new();
    for (id, c) in st["convos"].as_object().unwrap_or(&empty) {
        if want_convo.is_some_and(|w| w != id) {
            continue;
        }
        let msgs = c["messages"].as_array().cloned().unwrap_or_default();
        if let Some(i) = msgs.iter().position(|m| m["id"].as_str() == Some(mid)) {
            let from = i.saturating_sub(before);
            let to = (i + after + 1).min(msgs.len());
            let out: Vec<Value> = msgs[from..to].iter().map(|m| message_view(id, m)).collect();
            return axum::Json(json!({"messages": out})).into_response();
        }
    }
    xrpc_error(400, "InvalidRequest")
}

fn actor_metadata(st: &Value, p: &[(String, String)]) -> Response {
    let Some(actor) = param(p, "actor") else {
        return xrpc_error(400, "InvalidRequest");
    };
    let zero = json!({"messagesSent": 0, "messagesReceived": 0, "convos": 0, "convosStarted": 0});
    let m = &st["actors"][actor];
    let pick = |k: &str| {
        if m[k].is_object() {
            m[k].clone()
        } else {
            zero.clone()
        }
    };
    axum::Json(json!({"day": pick("day"), "month": pick("month"), "all": pick("all")}))
        .into_response()
}

fn convos(st: &Value, nsid: &str, p: &[(String, String)]) -> Response {
    let one = |id: &str| st["convos"].get(id).map(|c| convo_view(id, c));
    match nsid {
        GET_CONVO => match param(p, "convoId").and_then(one) {
            Some(v) => axum::Json(json!({"convo": v})).into_response(),
            None => xrpc_error(400, "InvalidRequest"),
        },
        GET_CONVOS => {
            let list: Vec<Value> = p
                .iter()
                .filter(|(k, _)| k == "convoIds")
                .filter_map(|(_, v)| one(v))
                .collect();
            axum::Json(json!({"convos": list})).into_response()
        }
        _ => match param(p, "convoId").and_then(one) {
            Some(v) => axum::Json(json!({"members": v["members"]})).into_response(),
            None => xrpc_error(400, "InvalidRequest"),
        },
    }
}

/// The checks every method shares; `Err` is the answer to send.
#[allow(clippy::result_large_err)]
async fn admit(c: &Ctl, nsid: &str, headers: &HeaderMap) -> Result<Value, Response> {
    if !service_auth_ok(&c.state(), headers, nsid) {
        return Err(xrpc_error(401, "InvalidToken"));
    }
    let ms = c.state()["delayMs"][nsid].as_u64().unwrap_or(0);
    if ms > 0 {
        tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
    }
    let mut failed = None;
    c.update(|s| {
        if let Some(q) = s["fail"][nsid].as_array_mut()
            && !q.is_empty()
        {
            failed = Some(scripted_status(&q.remove(0)));
        }
    });
    if let Some(status) = failed {
        return Err(xrpc_error(status, "StubFailure"));
    }
    let st = c.state();
    if let Some(a) = st["answers"].get(nsid) {
        return Err(axum::Json(a.clone()).into_response());
    }
    Ok(st)
}

async fn query(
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
    if ![
        GET_MESSAGE_CONTEXT,
        GET_ACTOR_METADATA,
        GET_CONVO,
        GET_CONVOS,
        GET_CONVO_MEMBERS,
    ]
    .contains(&nsid.as_str())
    {
        return xrpc_error(501, "MethodNotImplemented");
    }
    let st = match admit(&c, &nsid, &headers).await {
        Ok(st) => st,
        Err(r) => return r,
    };
    let p = params(q.as_deref());
    match nsid.as_str() {
        GET_MESSAGE_CONTEXT => message_context(&st, &p),
        GET_ACTOR_METADATA => actor_metadata(&st, &p),
        _ => convos(&st, &nsid, &p),
    }
}

async fn update_access(State(c): State<Ctl>, headers: HeaderMap, body: Bytes) -> Response {
    let input: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    c.record_with(
        "POST",
        &format!("/xrpc/{UPDATE_ACTOR_ACCESS}"),
        None,
        &headers,
        json!({"body": input}),
    );
    if let Err(r) = admit(&c, UPDATE_ACTOR_ACCESS, &headers).await {
        return r;
    }
    let (Some(actor), Some(allow)) = (input["actor"].as_str(), input["allowAccess"].as_bool())
    else {
        return xrpc_error(400, "InvalidRequest");
    };
    c.update(|s| s["access"][actor] = json!({"allowAccess": allow, "ref": input["ref"]}));
    axum::Json(json!({})).into_response()
}

/// The chat stub's routes.
pub fn router(ctl: Ctl) -> Router {
    Router::new()
        .route(&format!("/xrpc/{UPDATE_ACTOR_ACCESS}"), post(update_access))
        .route("/xrpc/{nsid}", get(query))
        .merge(control())
        .with_state(ctl)
}
