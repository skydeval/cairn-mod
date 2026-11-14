//! The prism stub: E1, E5 and E6 as prism's spec says.
//!
//! State:
//!
//! ```json
//! {"publicScope": "community",
//!  "members": {"did:plc:a": "member"},
//!  "records": {"at://…": {"cid": "…", "value": {…}, "indexedAt": "…",
//!                         "live": {"cid": "…", "at": "…"}, "pending": false,
//!                         "verified": true, "answerUri": "at://…"}},
//!  "degraded": false,
//!  "fail": {"tools.cairn.appview.getMemberships": 429},
//!  "delayMs": {"tools.cairn.appview.getRecordVersions": 4000},
//!  "uriDelayMs": {"at://…": 40000},
//!  "publicLabeler": "did:web:mod.example",
//!  "privateLabeler": "did:web:private.mod.example",
//!  "restoreStates": {"<caller DID>": {"<subject>": {"state": "restoring",
//!                    "lastAnswer": "takedown", "changedAt": "…", …}}}}
//! ```
//!
//! - A token whose `lxm` is not the method: `401 InvalidToken`. A method in
//!   `fail`: that status (`429` with `Retry-After: 1`; `414`, `500`, `501`
//!   for E6 on demand). Another method: `501 MethodNotImplemented`.
//! - A method in `delayMs` stalls that many milliseconds before it is
//!   answered (the token check included), so one method can time out while
//!   the others answer at once. A URI in `uriDelayMs` stalls E5's answer
//!   for that URI alone (the longer of the two stalls applies).
//! - The caller is the token's `iss` without its fragment. The private
//!   labeler (`privateLabeler`) may call E6 only: `401 InvalidToken` on every
//!   other method. E6 admits it and the public labeler (`publicLabeler`; any
//!   other caller while that is null).
//! - E6: above 100 subjects is `400 InvalidRequest`; each distinct subject
//!   once, in the order first asked; a subject answers its scripted fields
//!   (times kept as scripted) only for the caller it is scripted under and
//!   only in that caller's role (the private labeler: `tools.kryphocron.*`
//!   records; the public one: everything else), else `none`.
//! - E1: above 100 DIDs is `400 InvalidRequest`; duplicates answered once;
//!   unknown DIDs `notMember`; `dids` absent answers the scope alone.
//! - E5 versions: an unheld URI is `400 RecordNotFound`; a held one answers
//!   its version (none while `pending`), `live` and `degraded`, under the
//!   asked URI, or under its `answerUri` when set (a wrong answer).
//! - The listing: exactly one of `author`, `replyParent` (`reply.parent.uri`)
//!   or `quoteOf` (the clear `quote.uri`, else the record-level
//!   `embed.record.uri`), `limit` 1..=25, an offset cursor, newest
//!   `createdAt` first, clear fields only, each item's `verified`.
//! - Every answer is checked against the committed lexicons before it is
//!   sent; one that fails is `500 StubAnswerInvalid`.
//!
//! **prism's labeler lists.** `labelers` (`{"did:web:l2.example": "public", "did:web:l2-twin…":
//! "private"}`) lists more identities beside `publicLabeler` and
//! `privateLabeler`, each in its role: a listed `private` one is treated as
//! the private labeler is (E6 only, `tools.kryphocron.*` subjects), a
//! listed `public` one as the public labeler. Once `publicLabeler` or
//! `labelers` is set, E6 refuses every unlisted caller with `401
//! InvalidToken`: an identity prism does not list, whose confirmation
//! probe fails. `POST /_stub/labelers {"list": {did: role}, "unlist":
//! [did]}` edits the list, as an operator listing or delisting a labeler at
//! prism does.

use axum::Router;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde_json::{Value, json};

use super::{Ctl, control, param, params, xrpc_error};
use crate::clients::lexicon::Lexicons;

const E1: &str = "tools.cairn.appview.getMemberships";
const E5: &str = "tools.cairn.appview.getRecordVersions";
const LIST: &str = "tools.cairn.appview.listPrivatePosts";
const E6: &str = "tools.cairn.appview.getRestoreStates";
const GATED: [&str; 4] = ["text", "facets", "embed", "encodedContent"];

/// Send `body` as the answer of `nsid`, if it is valid against the
/// lexicons.
pub fn checked(nsid: &str, body: Value) -> Response {
    match Lexicons::appview().validate_output(nsid, &body) {
        Ok(()) => axum::Json(body).into_response(),
        Err(e) => {
            tracing::warn!(event = "stub_answer_invalid", nsid, error = %e);
            xrpc_error(500, "StubAnswerInvalid")
        }
    }
}

async fn xrpc(
    State(c): State<Ctl>,
    Path(nsid): Path<String>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    // Who asked is logged with the token's claims (the E6 caller).
    c.record_with(
        "GET",
        &format!("/xrpc/{nsid}"),
        q.as_deref(),
        &headers,
        json!({}),
    );
    if super::lxm_of(&headers).as_deref() != Some(nsid.as_str()) {
        return xrpc_error(401, "InvalidToken");
    }
    // A scripted stall, per method, before anything is answered: lets one
    // method time out while the others answer at once.
    let delay = c.state()["delayMs"]
        .get(&nsid)
        .and_then(Value::as_u64)
        .unwrap_or(0);
    // And per URI for E5 (one URI timing out while the others answer).
    let uri_delay = if nsid == E5 {
        param(&params(q.as_deref()), "uri")
            .and_then(|u| c.state()["uriDelayMs"].get(u).and_then(Value::as_u64))
            .unwrap_or(0)
    } else {
        0
    };
    let delay = delay.max(uri_delay);
    if delay > 0 {
        tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
    }
    let st = c.state();
    let caller = caller_of(&headers).unwrap_or_default();
    // The private labeler may call getRestoreStates only; only the
    // two labelers may call it.
    if is_private(&st, &caller) && nsid != E6 {
        return xrpc_error(401, "InvalidToken");
    }
    if nsid == E6 && !e6_admits(&st, &caller) {
        return xrpc_error(401, "InvalidToken");
    }
    if let Some(status) = st["fail"].get(&nsid).and_then(Value::as_u64) {
        let mut r = xrpc_error(u16::try_from(status).unwrap_or(500), "StubFailure");
        if status == 429 {
            r.headers_mut()
                .insert("retry-after", HeaderValue::from_static("1"));
        }
        return r;
    }
    let p = params(q.as_deref());
    match nsid.as_str() {
        E1 => memberships(&st, &p),
        E5 => versions(&st, &p),
        LIST => listing(&st, &p),
        E6 => restore_states(&st, &caller, &p),
        _ => xrpc_error(501, "MethodNotImplemented"),
    }
}

/// The token's issuer DID, without the `#atproto_labeler` fragment.
fn caller_of(headers: &HeaderMap) -> Option<String> {
    let iss = super::claims_of(headers)?.get("iss")?.as_str()?.to_owned();
    Some(iss.split('#').next().unwrap_or_default().to_owned())
}

/// Whether `caller` is in the private labeler's role (`privateLabeler`, or
/// listed `private` in `labelers`).
fn is_private(st: &Value, caller: &str) -> bool {
    st["privateLabeler"].as_str() == Some(caller)
        || st["labelers"][caller].as_str() == Some("private")
}

/// Whether E6 answers `caller`: a labeler prism lists, or anyone while no
/// list is set.
fn e6_admits(st: &Value, caller: &str) -> bool {
    let listed = st["labelers"].as_object().is_some_and(|m| !m.is_empty());
    let Some(public) = st["publicLabeler"].as_str() else {
        return !listed || is_private(st, caller) || st["labelers"].get(caller).is_some();
    };
    public == caller || is_private(st, caller) || st["labelers"][caller].as_str() == Some("public")
}

async fn edit_labelers(State(c): State<Ctl>, axum::Json(v): axum::Json<Value>) -> StatusCode {
    c.update(|s| {
        if !s["labelers"].is_object() {
            s["labelers"] = json!({});
        }
        if let Some(add) = v["list"].as_object() {
            for (did, role) in add {
                s["labelers"][did] = role.clone();
            }
        }
        for did in v["unlist"].as_array().into_iter().flatten() {
            if let (Some(m), Some(d)) = (s["labelers"].as_object_mut(), did.as_str()) {
                m.remove(d);
            }
        }
    });
    StatusCode::NO_CONTENT
}

/// A `tools.kryphocron.*` record: the private labeler's role at E6.
fn private_subject(subject: &str) -> bool {
    subject
        .strip_prefix("at://")
        .and_then(|r| r.split('/').nth(1))
        .is_some_and(|c| c.starts_with("tools.kryphocron."))
}

fn restore_states(st: &Value, caller: &str, p: &[(String, String)]) -> Response {
    let asked: Vec<&str> = p
        .iter()
        .filter(|(k, _)| k == "subjects")
        .map(|(_, v)| v.as_str())
        .collect();
    if asked.len() > 100 {
        return xrpc_error(400, "InvalidRequest");
    }
    let private = is_private(st, caller);
    let mut seen = Vec::new();
    let mut states = Vec::new();
    for s in asked {
        if seen.contains(&s) {
            continue;
        }
        seen.push(s);
        // Only the caller's own subjects, of its own role; `none` otherwise.
        let scripted = (private_subject(s) == private)
            .then(|| st["restoreStates"][caller].get(s))
            .flatten()
            .and_then(Value::as_object);
        let mut entry = json!({"subject": s, "state": "none"});
        if let Some(fields) = scripted {
            for (k, v) in fields {
                if k != "subject" {
                    entry[k] = v.clone();
                }
            }
        }
        states.push(entry);
    }
    checked(E6, json!({"states": states}))
}

fn memberships(st: &Value, p: &[(String, String)]) -> Response {
    let mut dids: Vec<&str> = Vec::new();
    for (k, v) in p {
        if k == "dids" && !dids.contains(&v.as_str()) {
            dids.push(v);
        }
    }
    if p.iter().filter(|(k, _)| k == "dids").count() > 100 {
        return xrpc_error(400, "InvalidRequest");
    }
    let memberships: Vec<Value> = dids
        .iter()
        .map(|d| {
            let status = st["members"]
                .get(*d)
                .and_then(Value::as_str)
                .unwrap_or("notMember");
            json!({"did": d, "status": status})
        })
        .collect();
    checked(
        E1,
        json!({"publicScope": st["publicScope"].as_str().unwrap_or("community"), "memberships": memberships}),
    )
}

fn versions(st: &Value, p: &[(String, String)]) -> Response {
    let Some(uri) = param(p, "uri") else {
        return xrpc_error(400, "InvalidRequest");
    };
    let Some(r) = st["records"].get(uri) else {
        return xrpc_error(400, "RecordNotFound");
    };
    let versions = if r["pending"].as_bool().unwrap_or(false) {
        json!([])
    } else {
        json!([{"cid": r["cid"], "indexedAt": r["indexedAt"], "value": r["value"]}])
    };
    let live = if r["live"].is_object() {
        r["live"].clone()
    } else {
        json!({"cid": r["cid"], "at": r["indexedAt"]})
    };
    // `answerUri`: a wrong answer naming another URI.
    let answered = r["answerUri"].as_str().unwrap_or(uri);
    checked(
        E5,
        json!({"uri": answered, "versions": versions, "live": live,
               "degraded": st["degraded"].as_bool().unwrap_or(false)}),
    )
}

fn quote_of(v: &Value) -> Option<&str> {
    v["quote"]["uri"]
        .as_str()
        .or_else(|| v["embed"]["record"]["uri"].as_str())
}

fn listing(st: &Value, p: &[(String, String)]) -> Response {
    let by: Vec<(&str, &str)> = ["author", "replyParent", "quoteOf"]
        .into_iter()
        .filter_map(|k| param(p, k).map(|v| (k, v)))
        .collect();
    let [(kind, target)] = by[..] else {
        return xrpc_error(400, "InvalidRequest");
    };
    let limit = match param(p, "limit").map(str::parse::<usize>) {
        None => 25,
        Some(Ok(n)) if (1..=25).contains(&n) => n,
        _ => return xrpc_error(400, "InvalidRequest"),
    };
    let offset: usize = param(p, "cursor").and_then(|c| c.parse().ok()).unwrap_or(0);
    let empty = serde_json::Map::new();
    let mut items: Vec<(&String, &Value)> = st["records"]
        .as_object()
        .unwrap_or(&empty)
        .iter()
        .filter(|(uri, r)| {
            uri.contains("/tools.kryphocron.feed.postPrivate/")
                && match kind {
                    "author" => uri.starts_with(&format!("at://{target}/")),
                    "replyParent" => r["value"]["reply"]["parent"]["uri"].as_str() == Some(target),
                    _ => quote_of(&r["value"]) == Some(target),
                }
        })
        .collect();
    items.sort_by(|a, b| {
        b.1["value"]["createdAt"]
            .as_str()
            .cmp(&a.1["value"]["createdAt"].as_str())
    });
    let page: Vec<Value> = items
        .iter()
        .skip(offset)
        .take(limit)
        .map(|(uri, r)| {
            let mut value = r["value"].clone();
            if let Some(o) = value.as_object_mut() {
                for k in GATED {
                    o.remove(k);
                }
            }
            json!({"uri": uri, "cid": r["cid"], "createdAt": r["value"]["createdAt"],
                   "value": value, "verified": r["verified"].as_bool().unwrap_or(true)})
        })
        .collect();
    let mut body = json!({"posts": page, "degraded": st["degraded"].as_bool().unwrap_or(false)});
    if offset + limit < items.len() {
        body["cursor"] = Value::String((offset + limit).to_string());
    }
    checked(LIST, body)
}

/// The prism stub's routes.
pub fn router(ctl: Ctl) -> Router {
    Router::new()
        .route("/xrpc/{nsid}", get(xrpc))
        .route("/_stub/labelers", axum::routing::post(edit_labelers))
        .merge(control())
        .with_state(ctl)
}

/// A starting state: community scope, nothing held.
pub fn initial() -> Value {
    json!({"publicScope": "community", "members": {}, "records": {}, "degraded": false, "fail": {},
           "delayMs": {}, "uriDelayMs": {}, "publicLabeler": null, "privateLabeler": null, "restoreStates": {},
           "labelers": {}})
}
