//! The PDS stub: the author's PDS, as cairn reads it and pushes to it.
//!
//! State:
//!
//! ```json
//! {"records": {"at://…": {"cid": "…", "value": {…}, "answerUri": "at://…"}},
//!  "repos": {"did:plc:azaaaaaaaaaaaaaaaaaaaaaa": {"active": true, "status": null, "rev": "…",
//!                          "commit": "<cid>", "deleted": false}},
//!  "takedowns": {"<subject key>": {"applied": true, "ref": "…"}},
//!  "takedownAnswer": {"record": "RecordNotFound", "account": null},
//!  "appview": {"configured": true, "records": {"at://…": {"cid": "…", "value": {…}}}},
//!  "push": {"delayMs": 0, "fail": [429, 502], "ignore": false},
//!  "read": {"delayMs": 0, "fail": {"at://…": 502}, "liftLagMs": 0},
//!  "lifted": {"<subject key>": <epoch ms>},
//!  "did": "did:web:pds.example",
//!  "blobs": {"<cid>": "<base64>"}, "blobFiles": {"<cid>": "/path"},
//!  "blobCtl": {"<cid>": {…}},
//!  "blobPacing": {"chunkBytes": 65536, "delayMs": 0},
//!  "email": {…}}
//! ```
//!
//! `email` scripts `describeServer` and `sendEmail` ([`email`]).
//!
//! **The account's state** ([`account_state`]): `gone` when its repo is
//! `deleted`; else `takendown` while an account takedown is applied or its
//! status is `takendown` (a takedown wins over a deactivation); else
//! `deactivated` for that status; else `active` (an unknown DID included).
//! `getRepoStatus` answers it (`{active: false, status}`, or `RepoNotFound`
//! for gone); `getLatestCommit` answers `200 {cid, rev}` for an active repo
//! and `RepoTakendown`, `RepoDeactivated` or `RepoNotFound` otherwise, as
//! cairn's PDS reads expect.
//!
//! **Record reads of an inactive account** (`getRecord`, `listRecords`) pass
//! through to the PDS's appview by default, as the reference PDS does: the
//! scripted `appview.records` answer (a version, or `RecordNotFound` when it
//! has none), or `InvalidRequest` when `appview.configured` is false. For an
//! account takedown, a set `takedownAnswer.account` overrides that with its
//! error. While a record takedown is applied, `getRecord` answers
//! `takedownAnswer.record` (default `RecordNotFound`).
//!
//! Subject keys: a DID (`repoRef`), a record URI (`strongRef`), and
//! `blob:<did>:<cid>` (`repoBlobRef`). Each push takes the next status from
//! `push.fail` (`429` with `ratelimit-reset` one second ahead, `502`, …)
//! until it is empty, after waiting `push.delayMs`; a successful push sets
//! the takedown. `getBlob` answers as [`super::blob`] says (Range,
//! `Content-Length`, per-blob scripts and pacing, `blobPacing` the default),
//! after refusing a taken-down account or blob.
//! `read.delayMs` stalls `getRepoStatus` and `getRecord`; a URI in
//! `read.fail` makes its `getRecord` answer that status (a failing PDS for
//! one record, the account still active). A record with `answerUri` is
//! answered under that URI instead of the asked one (a wrong answer).
//!
//! `push.ignore` answers a push `200` without changing `takedowns` (a PDS
//! that accepts a push and never applies it, so `getSubjectStatus` keeps
//! reading the old state). A successful push that lifts an applied takedown
//! stamps `lifted[key]`; for `read.liftLagMs` after that, the key's
//! `getRecord` still answers as if taken down (a PDS serving a reversal
//! late). With `did` set, a push or `getSubjectStatus` whose token `aud` is
//! not that DID answers `401 InvalidToken`. Push and admin-read log entries
//! carry the token's claims, and pushes their body.
//!
//! Every route is in the request log (`GET /_stub/log`), so a test can read
//! the order of the reads and that no `getRecord` was sent.
//!
//! `requireHeader: {"name": "x-gate", "value": "k:1"}` answers every XRPC
//! request that lacks that header with that value `401 MissingHeader`, as
//! a PDS gated on a configured header does. `watchHeader: "x-gate"` counts
//! the requests that carry that header, whatever its value, in
//! `watchHeaderSeen` (so a test can see a header never arrived).
//!
//! **OAuth, PLC and listings.**
//!
//! - `com.atproto.sync.listRepos` (unauthenticated, paged): every DID in
//!   `repos`, in DID order, `{did, head, rev, active, status?}`; `limit`
//!   1..=1000 (default 500) and a cursor (the page's last DID).
//!   `listReposFail: <status>` makes it answer that status.
//! - `com.atproto.repo.listRecords` (above) pages a collection with an
//!   offset cursor; it is what a `list` rule reads `app.bsky.graph.listitem`
//!   with.
//! - The stub is an atproto OAuth authorization server and resource server
//!   ([`super::oauth`], controls under `oauth`), with record writes under
//!   that session ([`mod@write`]) and the PLC calls ([`plc_ops`], controls
//!   under `plcOps`), which reach the PLC stub and the relay stubs when
//!   linked ([`router_linked`], as `cairn stubs` does).
//! - Account creation for the wizard's step 3 ([`mod@account`]): the
//!   standard `createAccount`, a trusted PDS's labeler-account calls, the
//!   repo key, activation and sign-in; a managed account's record writes
//!   through the trust link ([`mod@locus`]).
//! - A moderation service's other calls ([`mod@admin`]): credential
//!   revocation, an account's preferences and the proxied hosting and
//!   signature reads.

use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};

use super::{Ctl, control, oauth, param, params, xrpc_error};

pub mod account;
pub mod admin;
pub mod email;
pub mod locus;
pub mod plc_ops;
pub mod write;

/// A starting state.
pub fn initial() -> Value {
    json!({"records": {}, "repos": {}, "takedowns": {}, "takedownAnswer": {},
           "appview": {"configured": true, "records": {}},
           "push": {"delayMs": 0, "fail": []}, "read": {"delayMs": 0, "fail": {}},
           "blobs": {}, "blobPacing": {},
           "email": email::initial(),
           "listReposFail": null,
           "oauth": oauth::initial(), "oauthGrants": oauth::initial_grants(), "revocations": [],
           "plcOps": plc_ops::initial(), "plcCodes": {}, "plcEmails": [], "plcSubmits": [],
           "plcIdentityFrames": 0})
}

/// The other stubs the PDS stub reaches: the prism stub (the email hold's
/// `holdNotMember` flip), the PLC stub (where `submitPlcOperation`
/// forwards) and the relay stubs (where its `#identity` frames go).
#[derive(Debug, Clone, Default)]
pub struct Links {
    /// The prism stub.
    pub prism: Option<Ctl>,
    /// The PLC stub.
    pub plc: Option<Ctl>,
    /// The relay stubs.
    pub relays: Vec<Ctl>,
}

fn applied(st: &Value, key: &str) -> bool {
    st["takedowns"][key]["applied"].as_bool().unwrap_or(false)
}

/// `read.liftLagMs`: the record reads of `key` still refuse this long after
/// a push lifted its takedown (a PDS serving a reversal late).
fn lift_lagging(st: &Value, key: &str) -> bool {
    let lag = st["read"]["liftLagMs"].as_i64().unwrap_or(0);
    st["lifted"][key]
        .as_i64()
        .is_some_and(|at| chrono::Utc::now().timestamp_millis() < at + lag)
}

/// With `did` set, a push or admin read whose token's `aud` is another DID
/// is refused (the stub checks which target cairn thinks it is calling).
fn aud_ok(st: &Value, headers: &HeaderMap) -> bool {
    let Some(want) = st["did"].as_str() else {
        return true;
    };
    super::claims_of(headers).and_then(|c| c["aud"].as_str().map(str::to_owned))
        == Some(want.to_owned())
}

fn answer(st: &Value, kind: &str, default: &str) -> String {
    st["takedownAnswer"][kind]
        .as_str()
        .unwrap_or(default)
        .to_owned()
}

/// The account's state at this PDS: `active`, `takendown`, `deactivated`
/// or `gone` (see the module doc).
pub fn account_state(st: &Value, did: &str) -> &'static str {
    let r = &st["repos"][did];
    if r["deleted"].as_bool() == Some(true) {
        return "gone";
    }
    if applied(st, did) || r["status"].as_str() == Some("takendown") {
        return "takendown";
    }
    if r["status"].as_str() == Some("deactivated") {
        return "deactivated";
    }
    "active"
}

/// For a record read of an inactive account: the scripted
/// `takedownAnswer.account` error under an account takedown, if set.
fn account_override(st: &Value, state: &str) -> Option<String> {
    if state == "takendown" {
        return st["takedownAnswer"]["account"].as_str().map(str::to_owned);
    }
    None
}

/// `read.delayMs`: a stall before `getRepoStatus` and `getRecord` answer.
async fn read_delay(c: &Ctl) {
    let ms = c.state()["read"]["delayMs"].as_u64().unwrap_or(0);
    if ms > 0 {
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }
}

fn appview_configured(st: &Value) -> bool {
    st["appview"]["configured"].as_bool().unwrap_or(true)
}

async fn get_record(State(c): State<Ctl>, headers: HeaderMap, RawQuery(q): RawQuery) -> Response {
    c.record(
        "GET",
        "/xrpc/com.atproto.repo.getRecord",
        q.as_deref(),
        &headers,
    );
    read_delay(&c).await;
    let st = c.state();
    let p = params(q.as_deref());
    let (Some(repo), Some(coll), Some(rkey)) = (
        param(&p, "repo"),
        param(&p, "collection"),
        param(&p, "rkey"),
    ) else {
        return xrpc_error(400, "InvalidRequest");
    };
    let uri = format!("at://{repo}/{coll}/{rkey}");
    if let Some(status) = st["read"]["fail"].get(&uri).and_then(Value::as_u64) {
        return xrpc_error(u16::try_from(status).unwrap_or(502), "StubFailure");
    }
    let state = account_state(&st, repo);
    if state != "active" {
        if let Some(e) = account_override(&st, state) {
            return xrpc_error(400, &e);
        }
        // Passed through to the appview.
        if !appview_configured(&st) {
            return xrpc_error(400, "InvalidRequest");
        }
        return match st["appview"]["records"].get(&uri) {
            Some(r) => axum::Json(json!({"uri": uri, "cid": r["cid"], "value": r["value"]}))
                .into_response(),
            None => xrpc_error(400, "RecordNotFound"),
        };
    }
    if applied(&st, &uri) || lift_lagging(&st, &uri) {
        return xrpc_error(400, &answer(&st, "record", "RecordNotFound"));
    }
    match st["records"].get(&uri) {
        Some(r) if param(&p, "cid").is_none_or(|c| r["cid"].as_str() == Some(c)) => {
            // `answerUri`: a wrong answer naming another URI.
            let answered = r["answerUri"].as_str().unwrap_or(&uri);
            axum::Json(json!({"uri": answered, "cid": r["cid"], "value": r["value"]}))
                .into_response()
        }
        _ => xrpc_error(400, "RecordNotFound"),
    }
}

async fn list_records(State(c): State<Ctl>, headers: HeaderMap, RawQuery(q): RawQuery) -> Response {
    c.record(
        "GET",
        "/xrpc/com.atproto.repo.listRecords",
        q.as_deref(),
        &headers,
    );
    let st = c.state();
    let p = params(q.as_deref());
    let (Some(repo), Some(coll)) = (param(&p, "repo"), param(&p, "collection")) else {
        return xrpc_error(400, "InvalidRequest");
    };
    let state = account_state(&st, repo);
    // An inactive account's listing is passed through to the appview.
    let source = if state == "active" {
        &st["records"]
    } else {
        if let Some(e) = account_override(&st, state) {
            return xrpc_error(400, &e);
        }
        if !appview_configured(&st) {
            return xrpc_error(400, "InvalidRequest");
        }
        &st["appview"]["records"]
    };
    let limit: usize = param(&p, "limit")
        .and_then(|l| l.parse().ok())
        .unwrap_or(50);
    let offset: usize = param(&p, "cursor")
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let prefix = format!("at://{repo}/{coll}/");
    let empty = serde_json::Map::new();
    let all: Vec<Value> = source
        .as_object()
        .unwrap_or(&empty)
        .iter()
        .filter(|(u, _)| u.starts_with(&prefix) && (state != "active" || !applied(&st, u)))
        .map(|(u, r)| json!({"uri": u, "cid": r["cid"], "value": r["value"]}))
        .collect();
    let page: Vec<Value> = all.iter().skip(offset).take(limit).cloned().collect();
    let mut body = json!({"records": page});
    if offset + limit < all.len() {
        body["cursor"] = Value::String((offset + limit).to_string());
    }
    axum::Json(body).into_response()
}

async fn repo_status(State(c): State<Ctl>, headers: HeaderMap, RawQuery(q): RawQuery) -> Response {
    c.record(
        "GET",
        "/xrpc/com.atproto.sync.getRepoStatus",
        q.as_deref(),
        &headers,
    );
    read_delay(&c).await;
    let st = c.state();
    let p = params(q.as_deref());
    let Some(did) = param(&p, "did") else {
        return xrpc_error(400, "InvalidRequest");
    };
    let r = &st["repos"][did];
    let state = account_state(&st, did);
    if state == "gone" {
        return xrpc_error(400, "RepoNotFound");
    }
    let mut body = json!({"did": did, "active": r["active"].as_bool().unwrap_or(true)});
    if let Some(s) = r["status"].as_str() {
        body["status"] = json!(s);
    }
    if let Some(rev) = r["rev"].as_str() {
        body["rev"] = json!(rev);
    }
    if state != "active" {
        body["active"] = json!(false);
        body["status"] = json!(state);
    }
    axum::Json(body).into_response()
}

async fn latest_commit(
    State(c): State<Ctl>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    c.record(
        "GET",
        "/xrpc/com.atproto.sync.getLatestCommit",
        q.as_deref(),
        &headers,
    );
    let st = c.state();
    let p = params(q.as_deref());
    let Some(did) = param(&p, "did") else {
        return xrpc_error(400, "InvalidRequest");
    };
    match account_state(&st, did) {
        "gone" => xrpc_error(400, "RepoNotFound"),
        "takendown" => xrpc_error(400, "RepoTakendown"),
        "deactivated" => xrpc_error(400, "RepoDeactivated"),
        _ => {
            let r = &st["repos"][did];
            axum::Json(json!({
                "cid": r["commit"].as_str().unwrap_or("bafyreistubcommit"),
                "rev": r["rev"].as_str().unwrap_or("2222222222222"),
            }))
            .into_response()
        }
    }
}

async fn list_repos(State(c): State<Ctl>, headers: HeaderMap, RawQuery(q): RawQuery) -> Response {
    c.record(
        "GET",
        "/xrpc/com.atproto.sync.listRepos",
        q.as_deref(),
        &headers,
    );
    let st = c.state();
    if let Some(status) = st["listReposFail"].as_u64() {
        return xrpc_error(u16::try_from(status).unwrap_or(500), "StubFailure");
    }
    let p = params(q.as_deref());
    let limit = match param(&p, "limit").map(str::parse::<usize>) {
        None => 500,
        Some(Ok(n)) if (1..=1000).contains(&n) => n,
        _ => return xrpc_error(400, "InvalidRequest"),
    };
    let after = param(&p, "cursor").unwrap_or_default();
    let empty = serde_json::Map::new();
    let mut dids: Vec<&String> = st["repos"]
        .as_object()
        .unwrap_or(&empty)
        .keys()
        .filter(|d| d.as_str() > after)
        .collect();
    dids.sort();
    let more = dids.len() > limit;
    let page: Vec<Value> = dids
        .iter()
        .take(limit)
        .map(|did| {
            let r = &st["repos"][did.as_str()];
            let state = account_state(&st, did);
            let mut e = json!({"did": did,
                               "head": r["commit"].as_str().unwrap_or("bafyreistubcommit"),
                               "rev": r["rev"].as_str().unwrap_or("2222222222222"),
                               "active": state == "active"});
            if state != "active" {
                e["status"] = json!(state);
            }
            e
        })
        .collect();
    let mut body = json!({"repos": page});
    if more && let Some(last) = dids.get(limit - 1) {
        body["cursor"] = json!(last);
    }
    axum::Json(body).into_response()
}

fn subject_key(s: &Value) -> Option<String> {
    match s["$type"].as_str()? {
        "com.atproto.admin.defs#repoRef" => s["did"].as_str().map(str::to_owned),
        "com.atproto.repo.strongRef" => s["uri"].as_str().map(str::to_owned),
        "com.atproto.admin.defs#repoBlobRef" => Some(format!(
            "blob:{}:{}",
            s["did"].as_str()?,
            s["cid"].as_str()?
        )),
        _ => None,
    }
}

pub(super) async fn update_subject_status(
    State(c): State<Ctl>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    c.record_with(
        "POST",
        "/xrpc/com.atproto.admin.updateSubjectStatus",
        None,
        &headers,
        json!({"body": serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null)}),
    );
    if super::lxm_of(&headers).as_deref() != Some("com.atproto.admin.updateSubjectStatus")
        || !aud_ok(&c.state(), &headers)
    {
        return xrpc_error(401, "InvalidToken");
    }
    let ignored = c.state()["push"]["ignore"].as_bool().unwrap_or(false);
    let delay = c.state()["push"]["delayMs"].as_u64().unwrap_or(0);
    if delay > 0 {
        tokio::time::sleep(Duration::from_millis(delay)).await;
    }
    let mut fail = None;
    c.update(|s| {
        if let Some(q) = s["push"]["fail"].as_array_mut()
            && !q.is_empty()
        {
            fail = q.remove(0).as_u64();
        }
    });
    if let Some(status) = fail {
        let mut r = xrpc_error(u16::try_from(status).unwrap_or(500), "StubFailure");
        if status == 429 {
            let reset = (chrono::Utc::now().timestamp() + 1).to_string();
            r.headers_mut()
                .insert("ratelimit-reset", reset.parse().expect("digits"));
        }
        return r;
    }
    let Ok(input) = serde_json::from_slice::<Value>(&body) else {
        return xrpc_error(400, "InvalidRequest");
    };
    let Some(key) = subject_key(&input["subject"]) else {
        return xrpc_error(400, "InvalidRequest");
    };
    let td = input["takedown"].clone();
    if !ignored {
        c.update(|s| {
            if applied(s, &key) && td["applied"].as_bool() != Some(true) {
                s["lifted"][&key] = json!(chrono::Utc::now().timestamp_millis());
            }
            s["takedowns"][&key] = td;
        });
    }
    axum::Json(json!({"subject": input["subject"], "takedown": input["takedown"]})).into_response()
}

pub(super) async fn get_subject_status(
    State(c): State<Ctl>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    c.record_with(
        "GET",
        "/xrpc/com.atproto.admin.getSubjectStatus",
        q.as_deref(),
        &headers,
        json!({}),
    );
    let st = c.state();
    if !aud_ok(&st, &headers) {
        return xrpc_error(401, "InvalidToken");
    }
    let p = params(q.as_deref());
    let (key, subject) = match (param(&p, "did"), param(&p, "uri"), param(&p, "blob")) {
        (Some(d), None, Some(b)) => (
            format!("blob:{d}:{b}"),
            json!({"$type": "com.atproto.admin.defs#repoBlobRef", "did": d, "cid": b}),
        ),
        (Some(d), None, None) => (
            d.to_owned(),
            json!({"$type": "com.atproto.admin.defs#repoRef", "did": d}),
        ),
        (None, Some(u), None) => {
            let cid = st["records"][u]["cid"].clone();
            (
                u.to_owned(),
                json!({"$type": "com.atproto.repo.strongRef", "uri": u, "cid": cid}),
            )
        }
        _ => return xrpc_error(400, "InvalidRequest"),
    };
    let mut body = json!({"subject": subject});
    if let Some(t) = st["takedowns"].get(&key) {
        body["takedown"] = t.clone();
    }
    axum::Json(body).into_response()
}

async fn get_blob(State(c): State<Ctl>, headers: HeaderMap, RawQuery(q): RawQuery) -> Response {
    let idx = c.record_blob(
        "GET",
        "/xrpc/com.atproto.sync.getBlob",
        q.as_deref(),
        &headers,
    );
    let st = c.state();
    let p = params(q.as_deref());
    let (Some(did), Some(cid)) = (param(&p, "did"), param(&p, "cid")) else {
        return xrpc_error(400, "InvalidRequest");
    };
    if applied(&st, did) || applied(&st, &format!("blob:{did}:{cid}")) {
        c.amend(idx, |e| e["status"] = json!(400));
        return xrpc_error(400, &answer(&st, "blob", "BlobNotFound"));
    }
    match super::blob::answer(&c, idx, &st, cid, &headers, &st["blobPacing"]).await {
        Some(r) => r,
        None => {
            c.amend(idx, |e| e["status"] = json!(400));
            xrpc_error(400, "BlobNotFound")
        }
    }
}

/// The PDS stub's routes.
pub fn router(ctl: Ctl) -> Router {
    router_with_prism(ctl, None)
}

/// The PDS stub's routes, with the prism stub's control block for the email
/// hold's `holdNotMember` flip.
pub fn router_with_prism(ctl: Ctl, prism: Option<Ctl>) -> Router {
    router_linked(
        ctl,
        Links {
            prism,
            ..Links::default()
        },
    )
}

/// The PDS stub's routes, reaching the stubs in `links`.
pub fn router_linked(ctl: Ctl, links: Links) -> Router {
    let email = email::router(ctl.clone(), links.prism);
    let oauth = oauth::router(ctl.clone());
    let writes = write::router(ctl.clone());
    let accounts = account::router(ctl.clone());
    let managed = locus::router(ctl.clone());
    let admin = admin::router(ctl.clone());
    let plc = plc_ops::router(ctl.clone(), links.plc, links.relays);
    let gate = ctl.clone();
    Router::new()
        .route("/xrpc/com.atproto.repo.getRecord", get(get_record))
        .route("/xrpc/com.atproto.repo.listRecords", get(list_records))
        .route("/xrpc/com.atproto.sync.listRepos", get(list_repos))
        .route("/xrpc/com.atproto.sync.getRepoStatus", get(repo_status))
        .route("/xrpc/com.atproto.sync.getLatestCommit", get(latest_commit))
        .route("/xrpc/com.atproto.sync.getBlob", get(get_blob))
        .route(
            "/xrpc/com.atproto.admin.updateSubjectStatus",
            post(update_subject_status),
        )
        .route(
            "/xrpc/com.atproto.admin.getSubjectStatus",
            get(get_subject_status),
        )
        .merge(control())
        .with_state(ctl)
        .merge(email)
        .merge(oauth)
        .merge(writes)
        .merge(accounts)
        .merge(managed)
        .merge(admin)
        .merge(plc)
        .layer(axum::middleware::from_fn(
            move |req: axum::extract::Request, next: axum::middleware::Next| {
                let gate = gate.clone();
                async move {
                    let st = gate.state();
                    if let Some(name) = st["watchHeader"].as_str()
                        && req.headers().contains_key(name)
                    {
                        gate.update(|s| {
                            let n = s["watchHeaderSeen"].as_u64().unwrap_or(0);
                            s["watchHeaderSeen"] = json!(n + 1);
                        });
                    }
                    if !require_header_ok(&st, req.uri().path(), req.headers()) {
                        return xrpc_error(401, "MissingHeader");
                    }
                    next.run(req).await
                }
            },
        ))
}

/// `requireHeader: {name, value}`: every XRPC request without that header
/// and value answers `401 MissingHeader` (a PDS gated on a header).
fn require_header_ok(st: &Value, path: &str, headers: &HeaderMap) -> bool {
    let (Some(name), Some(value)) = (
        st["requireHeader"]["name"].as_str(),
        st["requireHeader"]["value"].as_str(),
    ) else {
        return true;
    };
    !path.starts_with("/xrpc/")
        || headers
            .get_all(name)
            .iter()
            .any(|v| v.to_str().ok() == Some(value))
}
