//! The prism stub: prism's E1, E5 and E6 endpoints.
//!
//! State:
//!
//! ```json
//! {"publicScope": "community",
//!  "members": {"did:plc:azaaaaaaaaaaaaaaaaaaaaaa": "member"},
//!  "communityMembers": {"<community labeler's Umbrae id>": ["did:plc:…"]},
//!  "records": {"at://…": {"cid": "…", "value": {…}, "indexedAt": "…",
//!                         "live": {"cid": "…", "at": "…"}, "pending": false,
//!                         "verified": true, "answerUri": "at://…"}},
//!  "degraded": false,
//!  "fail": {"tools.cairn.appview.getMemberships": 429},
//!  "delayMs": {"tools.cairn.appview.getRecordVersions": 4000},
//!  "uriDelayMs": {"at://…": 40000},
//!  "publicLabeler": "did:web:mod.example",
//!  "kryphocronLabeler": "did:web:kryphocron.mod.example",
//!  "restoreStates": {"<caller DID>": {"<subject>": {"state": "restoring",
//!                    "lastAnswer": "takedown", "changedAt": "…", …}}}}
//! ```
//!
//! - `app.nearhorizon.verification.getBadges` is public (no token): the
//!   scripted `badges` array as `{badges}`, or `501 MethodNotImplemented`
//!   while none is scripted.
//! - A token whose `lxm` is not the method: `401 InvalidToken`. A method in
//!   `fail`: that status (`429` with `Retry-After: 1`; `414`, `500`, `501`
//!   for E6 on demand). Another method: `501 MethodNotImplemented`.
//! - A method in `delayMs` stalls that many milliseconds before it is
//!   answered (the token check included), so one method can time out while
//!   the others answer at once. A URI in `uriDelayMs` stalls E5's answer
//!   for that URI alone (the longer of the two stalls applies).
//! - The caller is the token's `iss` without its fragment. The kryphocron
//!   twin (`kryphocronLabeler`) may call E6 only: `401 InvalidToken` on every
//!   other method. E6 admits it and the public labeler (`publicLabeler`; any
//!   other caller while that is null).
//! - E6: above 100 subjects is `400 InvalidRequest`; each distinct subject
//!   once, in the order first asked; a subject answers its scripted fields
//!   (times kept as scripted) only for the caller it is scripted under and
//!   only in that caller's role (the kryphocron twin: `tools.kryphocron.*`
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
//! - A community's membership (`POST checkCommunityMembership` `{labeler,
//!   did}`): `{member}` with `Cache-Control: private, no-store`, true only
//!   when `communityMembers[labeler]` lists the DID (an unknown labeler, a
//!   malformed DID or a removed member is `false`). A body without both
//!   strings is `400 InvalidRequest`. The token,
//!   `delayMs` and `fail` rules apply as for the other methods, so `fail`
//!   with `501` is a prism without the method.
//! - Every answer is checked against the committed lexicons before it is
//!   sent; one that fails is `500 StubAnswerInvalid`.
//!
//! **prism's labeler lists.** `labelers` (`{"did:web:l2.example": "public", "did:web:l2-twin…":
//! "kryphocron"}`) lists more identities beside `publicLabeler` and
//! `kryphocronLabeler`, each in its role: a listed `kryphocron` one is treated as
//! the kryphocron twin is (E6 only, `tools.kryphocron.*` subjects), a
//! listed `public` one as the public labeler. Once `publicLabeler` or
//! `labelers` is set, E6 refuses every unlisted caller with `401
//! InvalidToken`: an identity prism does not list, whose confirmation
//! probe fails. `POST /_stub/labelers {"list": {did: role}, "unlist":
//! [did]}` edits the list, as an operator listing or delisting a labeler at
//! prism does.
//!
//! **prism's read of cairn's trusted verifier.** `POST
//! /_stub/read-trusted-verifier` reads `getTrustedVerifier` from a cairn
//! origin with prism's own service token (`prismDid`, signed with
//! `prismKey`), plainly or conditionally, and keeps the answer as
//! `trustedVerifier`.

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
const LIST: &str = "tools.cairn.appview.listKryphocronPosts";
const E6: &str = "tools.cairn.appview.getRestoreStates";
const COMMUNITY: &str = "tools.cairn.appview.checkCommunityMembership";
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
    // The badge list is public: no token. Without `badges` scripted, the
    // stub answers `501`, as a prism without the method.
    if nsid == crate::verification::badges::GET_BADGES {
        return match c.state().get("badges").filter(|b| b.is_array()) {
            Some(b) => axum::Json(json!({"badges": b})).into_response(),
            None => xrpc_error(501, "MethodNotImplemented"),
        };
    }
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
    // The kryphocron twin may call getRestoreStates only; only the
    // two labelers may call it.
    if is_kryphocron(&st, &caller) && nsid != E6 {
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

/// `POST /xrpc/{nsid}`: the community membership check, under the same
/// token, stall, caller and failure rules as the `GET` methods.
async fn xrpc_post(
    State(c): State<Ctl>,
    Path(nsid): Path<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let input: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    c.record_with(
        "POST",
        &format!("/xrpc/{nsid}"),
        None,
        &headers,
        json!({"body": input}),
    );
    if super::lxm_of(&headers).as_deref() != Some(nsid.as_str()) {
        return xrpc_error(401, "InvalidToken");
    }
    let delay = c.state()["delayMs"]
        .get(&nsid)
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if delay > 0 {
        tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
    }
    let st = c.state();
    let caller = caller_of(&headers).unwrap_or_default();
    if is_kryphocron(&st, &caller) {
        return xrpc_error(401, "InvalidToken");
    }
    if let Some(status) = st["fail"].get(&nsid).and_then(Value::as_u64) {
        return xrpc_error(u16::try_from(status).unwrap_or(500), "StubFailure");
    }
    match nsid.as_str() {
        COMMUNITY => community_membership(&st, &input),
        _ => xrpc_error(501, "MethodNotImplemented"),
    }
}

fn community_membership(st: &Value, input: &Value) -> Response {
    let (Some(labeler), Some(did)) = (input["labeler"].as_str(), input["did"].as_str()) else {
        return xrpc_error(400, "InvalidRequest");
    };
    // An unknown labeler, a malformed DID or a removed member: `false`.
    let member = st["communityMembers"][labeler]
        .as_array()
        .is_some_and(|m| m.iter().any(|d| d.as_str() == Some(did)));
    let mut r = checked(COMMUNITY, json!({"member": member}));
    r.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    r
}

/// The token's issuer DID, without the `#atproto_labeler` fragment.
fn caller_of(headers: &HeaderMap) -> Option<String> {
    let iss = super::claims_of(headers)?.get("iss")?.as_str()?.to_owned();
    Some(iss.split('#').next().unwrap_or_default().to_owned())
}

/// Whether `caller` is in the kryphocron twin's role (`kryphocronLabeler`, or
/// listed `kryphocron` in `labelers`).
fn is_kryphocron(st: &Value, caller: &str) -> bool {
    st["kryphocronLabeler"].as_str() == Some(caller)
        || st["labelers"][caller].as_str() == Some("kryphocron")
}

/// Whether E6 answers `caller`: a labeler prism lists, or anyone while no
/// list is set.
fn e6_admits(st: &Value, caller: &str) -> bool {
    let listed = st["labelers"].as_object().is_some_and(|m| !m.is_empty());
    let Some(public) = st["publicLabeler"].as_str() else {
        return !listed || is_kryphocron(st, caller) || st["labelers"].get(caller).is_some();
    };
    public == caller
        || is_kryphocron(st, caller)
        || st["labelers"][caller].as_str() == Some("public")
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

/// A `tools.kryphocron.*` record: the kryphocron twin's role at E6.
fn kryphocron_subject(subject: &str) -> bool {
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
    let kryphocron = is_kryphocron(st, caller);
    let mut seen = Vec::new();
    let mut states = Vec::new();
    for s in asked {
        if seen.contains(&s) {
            continue;
        }
        seen.push(s);
        // Only the caller's own subjects, of its own role; `none` otherwise.
        let scripted = (kryphocron_subject(s) == kryphocron)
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

/// cairn's trusted-verifier method, which prism reads.
pub const GET_TRUSTED_VERIFIER: &str = "tools.cairn.verification.getTrustedVerifier";

/// The key prism's tokens are signed with when the state names none
/// (`prismKey`, 64 hex characters).
const DEFAULT_PRISM_KEY: [u8; 32] = [0x5a; 32];

fn prism_key(st: &Value) -> crate::auth::key::SigningKey {
    let bytes = st["prismKey"]
        .as_str()
        .and_then(|h| hex::decode(h).ok())
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .unwrap_or(DEFAULT_PRISM_KEY);
    crate::auth::key::SigningKey::from_bytes(bytes)
}

/// `POST /_stub/read-trusted-verifier {url, aud, ifNoneMatch?}`: read
/// cairn's trusted verifier as prism does, at `url` (cairn's origin), with
/// a service token whose `iss` is `prismDid` (bare), `aud` the given
/// labeler DID and `lxm` the method, signed with `prismKey`; with
/// `ifNoneMatch` (or, when it is `"last"`, the last read's `ETag`) as a
/// conditional read. The read is answered and kept as `trustedVerifier`:
/// `{status, etag, cacheControl, body, readAt, keyDid}`.
async fn read_trusted_verifier(
    State(c): State<Ctl>,
    axum::Json(input): axum::Json<Value>,
) -> Response {
    let st = c.state();
    let (Some(url), Some(aud)) = (input["url"].as_str(), input["aud"].as_str()) else {
        return xrpc_error(400, "InvalidRequest");
    };
    let iss = st["prismDid"]
        .as_str()
        .unwrap_or("did:plc:prismstubzaaaaaaaaaaaaaa");
    let key = std::sync::Arc::new(prism_key(&st));
    let key_did = key.did_key();
    let signer = crate::auth::outbound::ServiceSigner::bare(
        iss,
        key,
        std::sync::Arc::new(crate::clock::SystemClock),
    );
    let mut req = reqwest::Client::new()
        .get(format!(
            "{}/xrpc/{GET_TRUSTED_VERIFIER}",
            url.trim_end_matches('/')
        ))
        .header("authorization", signer.bearer(aud, GET_TRUSTED_VERIFIER));
    let etag = match input["ifNoneMatch"].as_str() {
        Some("last") => st["trustedVerifier"]["etag"].as_str().map(str::to_owned),
        other => other.map(str::to_owned),
    };
    if let Some(e) = etag {
        req = req.header("if-none-match", e);
    }
    let read = match req.send().await {
        Ok(resp) => {
            let h = |n: &str| {
                resp.headers()
                    .get(n)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned)
            };
            let (status, etag, cc) = (resp.status().as_u16(), h("etag"), h("cache-control"));
            let text = resp.text().await.unwrap_or_default();
            json!({"status": status, "etag": etag, "cacheControl": cc,
                   "body": serde_json::from_str::<Value>(&text).unwrap_or(Value::Null),
                   "readAt": chrono::Utc::now().to_rfc3339(), "keyDid": key_did})
        }
        Err(e) => json!({"status": null, "error": e.to_string(), "keyDid": key_did}),
    };
    c.note(
        json!({"method": "READ", "path": format!("/xrpc/{GET_TRUSTED_VERIFIER}"),
                  "read": read.clone()}),
    );
    c.update(|s| s["trustedVerifier"] = read.clone());
    axum::Json(read).into_response()
}

/// The prism stub's routes.
pub fn router(ctl: Ctl) -> Router {
    Router::new()
        .route("/xrpc/{nsid}", get(xrpc).post(xrpc_post))
        .route("/_stub/labelers", axum::routing::post(edit_labelers))
        .route(
            "/_stub/read-trusted-verifier",
            axum::routing::post(read_trusted_verifier),
        )
        .merge(control())
        .with_state(ctl)
}

/// A starting state: community scope, nothing held.
pub fn initial() -> Value {
    json!({"publicScope": "community", "members": {}, "communityMembers": {}, "records": {}, "degraded": false, "fail": {},
           "delayMs": {}, "uriDelayMs": {}, "publicLabeler": null, "kryphocronLabeler": null, "restoreStates": {},
           "labelers": {}})
}
