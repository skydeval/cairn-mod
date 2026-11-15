//! Integration stubs (as the design puts it: "stubs that behave as prism's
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
//! The control routes take a state body of any size (blobs over the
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
//! and restores per prism's retry table), [`labeler`] (a test labeler that
//! emits scripted signed labels, misrouted ones included) and [`tls`] (the
//! media stub over TLS: 16-byte records, ALPN `h2` offered).
//!
//! The outside services a moderation service calls: [`chat`] (the
//! `chat.bsky.moderation.*` methods), [`divert`] (the blob-divert
//! upload), [`appview`] (a takedown push target and the reads made of an
//! AppView), [`jetstream`] (verification records as JSON frames),
//! [`cdn`] (Bunny, CloudFront with a SigV4 check, and video
//! invalidation), and the https front [`web`] (`did:web` documents, with
//! a switch, and Bunny's and CloudFront's fixed hosts by name). The PDS
//! stub also answers credential revocation, preferences and the proxied
//! reads ([`pds::admin`]), and the prism stub reads cairn's trusted
//! verifier as prism does.
//!
//! `cairn stubs` takes consecutive ports from `--base` (default 7100): prism
//! 7100, pds 7101, plc 7102, relays 7103 and 7104, media 7105, label
//! consumer 7106, test labeler 7107, the TLS media source 7108, chat 7109,
//! divert 7110, appview 7111, jetstream 7112, bunny 7113, cloudfront 7114,
//! video 7115, and the https front 7116 (or `--https`). Every stub also
//! serves `GET /_stub/ca.pem`: the run's test CA, which signed the TLS
//! media source's and the https front's certificates.
//!
//! # OAuth, PLC and listings
//!
//! - The PDS stub is an atproto **OAuth** server ([`oauth`]: PAR, PKCE
//!   S256, DPoP with nonces, `private_key_jwt`, revocation, both metadata
//!   documents) whose sessions write records ([`pds::write`]: `putRecord`
//!   with `swapRecord`, `createRecord`) and make **PLC changes**
//!   ([`pds::plc_ops`]: `requestPlcOperationSignature`,
//!   `signPlcOperation`, `submitPlcOperation` with refuse, `504`-then-forward
//!   and dropped-answer modes). `cairn stubs` links it to the PLC stub,
//!   where a submitted operation is forwarded, and to both relay stubs,
//!   where its `#identity` frame goes. It also answers `listRepos` (paged).
//! - The **PLC stub** ([`plc`]) applies operations (`POST /<did>`), serves
//!   `/<did>/data` and `/<did>/log`, keeps failing its log reads with
//!   `logFail`, and has hand edits: `POST /_stub/label-key` and `POST
//!   /_stub/nullify`.
//! - The **relay stubs** ([`relay`]) send `like` and `unlike` frames (a
//!   `forged` one included) besides `#identity` and `#account`.
//! - The **prism stub** ([`prism`]) lists more labelers in `labelers`
//!   (`POST /_stub/labelers`), and the **label consumer** ([`labels`])
//!   verifies signatures against `labelKeys` and, with `endAtTip`, ends each
//!   replay generation at cairn's tip.
//!
//! **Pointing cairn at the OAuth stub.** cairn's OAuth client reaches the
//! PDS stub only as an admitted stub origin: put `"http://127.0.0.1:7101"`
//! in `[dev] stub_origins` and the PLC stub in `[dev] plc_url`. The
//! account's DID document (at the PLC stub, or a `did:web` document)
//! names `http://127.0.0.1:7101` as `#atproto_pds`. The stub fetches cairn's
//! client metadata from its `client_id` URL, so cairn's `[service]
//! public_url` must be reachable from the stub; where it is not, give the
//! stub the metadata (`curl <public_url>/ui/oauth/client-metadata.json`,
//! with `jwks` inline from `/ui/oauth/jwks.json`) under `oauth.clients`.
//! The sign-in approves at once; `PATCH /_stub/state` with `{"oauth":
//! {…, "interactive": true}}` shows an Approve page instead, for a real
//! browser.
//!
//! # The two media checks that need a test build
//!
//! Both switches are `[dev]` keys, read only by a `stubs` build (a default
//! or release build sets `[dev]` aside with a `config_set_aside` warning
//! and keeps the strict rules). Each is logged at startup as
//! `media_test_switch`. Never run either against real data.
//!
//! **Tiny chunks, and the backpressure repeat with HTTP/2 offered.** The TLS
//! media source writes its test CA to `--tls-ca-out`
//! (default `cairn-stub-ca.pem` in the temp directory) at every start, so
//! start the stubs first and restart `serve` after any stubs restart.
//!
//! 1. `cairn stubs --tls-ca-out /tmp/cairn-stub-ca.pem` (`--tls-record-bytes`
//!    changes the 16).
//! 2. In cairn's config: add `"https://127.0.0.1:7108"` to `[dev]
//!    stub_origins`, set `[dev] media_root_ca = "/tmp/cairn-stub-ca.pem"`,
//!    and put `"https://127.0.0.1:7108/{did}/{cid}"` in `[media] sources`.
//!    Start `serve`; check for `media_test_switch` (`media_root_ca`).
//! 3. Give the stub the blob, as for the plain media stub (control routes
//!    over TLS): `curl --http1.1 --cacert /tmp/cairn-stub-ca.pem -X PATCH
//!    https://127.0.0.1:7108/_stub/state -H 'content-type: application/json'
//!    -d '{"blobFiles": {"<did>/<cid>": "/path/to/blob"}}'`. Every `curl`
//!    to the TLS stub needs `--http1.1`: curl offers `h2`, the stub takes it
//!    (as designed), logs a refusal and closes, so without it the request
//!    fails (curl 55 or 56) and the log gets `h2` refusal entries that look
//!    like a client taking HTTP/2.
//! 4. Run the case (a 2 MiB image, then a 300 MiB
//!    video; or the backpressure reader). Then `curl --http1.1 --cacert …
//!    https://127.0.0.1:7108/_stub/log`: each fetch's entry has `"tls":
//!    true` and `"alpn": "http/1.1"` (the stub offered `h2` first; an entry
//!    with `"alpn": "h2"` and `refused` would mean a client took HTTP/2).
//!    `tcpdump -i lo port 7108` shows the 38-byte TLS 1.3 records.
//! 5. Without `media_root_ca` (or in a default build) the same source fails
//!    its TLS handshake: the media client trusts the web PKI roots only.
//!
//! **The proxy positive control: nginx with `proxy_http_version 1.0`.**
//!
//! 1. Set `[dev] media_allow_http10 = true` and restart `serve`; check for
//!    `media_test_switch` (`media_allow_http10`).
//! 2. Run nginx from `deploy/nginx/cairn.conf` with `proxy_http_version
//!    1.1` changed to `1.0` in `location /ui/` and `location /ui/media/`.
//! 3. Run the mismatch case with no source length: serve a wrong-bytes copy
//!    under the CID (a file of the same size whose MP4 head, the first
//!    4096 bytes, is intact and whose later bytes differ, given in
//!    `blobFiles`) with no `contentLength` (so the body is chunked to cairn
//!    and close-delimited from cairn to nginx). Not `blobCtl`'s `corrupt`:
//!    it flips every byte, the MP4 head included, so cairn refuses the
//!    answer with `415` (`x-cairn-media-failure: type`) before any body
//!    byte, which is not the abort case. Through this nginx the client sees
//!    a clean end of body (curl exit 0): the fault the test looks for is
//!    visible.
//! 4. Put `proxy_http_version 1.1` back (the shipped template) and repeat:
//!    the client sees a transfer error (curl exit 18 or 92).
//! 5. Remove `media_allow_http10` and restart: a direct `curl --http1.0` to
//!    `/ui/media/` is `505` with no body again.

pub mod appview;
pub mod blob;
pub mod cdn;
pub mod chat;
pub mod divert;
pub mod jetstream;
pub mod labeler;
pub mod labels;
pub mod media;
pub mod oauth;
pub mod pds;
pub mod plc;
pub mod prism;
pub mod relay;
pub mod tls;
pub mod web;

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

    /// Add `entry` to the log as it is (an event that is not a request,
    /// such as a refused TLS connection, [`tls`]).
    pub fn note(&self, entry: Value) {
        self.log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(entry);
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

/// Whether the request's bearer is a service token for method `lxm` and,
/// when the state names a `did`, addressed to it (`aud`, bare or with a
/// fragment). The stubs check the binding, not the signature.
pub fn service_auth_ok(st: &Value, headers: &HeaderMap, lxm: &str) -> bool {
    let Some(claims) = claims_of(headers) else {
        return false;
    };
    if claims["lxm"].as_str() != Some(lxm) {
        return false;
    }
    match st["did"].as_str() {
        None => true,
        Some(want) => claims["aud"]
            .as_str()
            .is_some_and(|aud| aud.split('#').next() == Some(want)),
    }
}

/// Take the next scripted status from the queue at `ctl`'s state key
/// `key` (an array of numbers, or of `{status, …}` objects); `None` when it
/// is empty or absent. The taken entry is returned whole.
pub fn take_scripted(ctl: &Ctl, key: &str) -> Option<Value> {
    let mut taken = None;
    ctl.update(|s| {
        if let Some(q) = s[key].as_array_mut()
            && !q.is_empty()
        {
            taken = Some(q.remove(0));
        }
    });
    taken
}

/// The status of a scripted entry ([`take_scripted`]): the number itself,
/// or its `status`.
pub fn scripted_status(v: &Value) -> u16 {
    let n = v.as_u64().or_else(|| v["status"].as_u64()).unwrap_or(500);
    u16::try_from(n).unwrap_or(500)
}

/// Sleep for the state's `delayMs` (a number, or an object keyed by `key`).
pub async fn scripted_delay(ctl: &Ctl, key: &str) {
    let st = ctl.state();
    let ms = st["delayMs"]
        .as_u64()
        .or_else(|| st["delayMs"][key].as_u64())
        .unwrap_or(0);
    if ms > 0 {
        tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
    }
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
#[cfg(test)]
mod tests_ii;
#[cfg(test)]
mod tests_iii;
