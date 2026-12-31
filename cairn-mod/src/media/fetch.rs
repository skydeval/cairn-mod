//! Fetching and relaying blobs.
//!
//! **Sources, in order:** the author's PDS (`com.atproto.sync.getBlob` at
//! the `#atproto_pds` of the DID document: fresh, else cached, else the one
//! stored with a snapshot), then each `[media] sources` template with
//! `{did}` and `{cid}`. Every request goes through the SSRF-hardened client
//! ([`HttpClient::for_media`]): https only, HTTP/1.1 only, 30 s to connect
//! and to the answer's first byte, 30 s between any two body bytes (a
//! stall). A redirect is followed ([`HttpClient::open_following`]), since a
//! PDS may keep its blobs in object storage; those 30 s cover it.
//!
//! **A whole response** (no `Range`, a `Range` that is not one well-formed
//! `bytes` range, or any request for a blob known to be an image): the
//! source is asked for the whole blob, and the first 4096 bytes must arrive
//! within 10 s of the first. Their detected type ([`MediaType::detect`])
//! must be allowlisted. Then:
//!
//! - **image path** (the head is an image, or the CID is known to be one):
//!   the whole blob is read, up to `max_image_bytes` received, hashed, and
//!   checked before anything is sent; then `200` with `Content-Length`;
//! - **video path:** `200` with a `Content-Length` only when the source gave
//!   one within `max_video_bytes`; the bytes are relayed as they arrive,
//!   hashed, with the most recent 64 KiB **withheld** until the body has
//!   ended and matched the CID. A mismatch, a cap breach, a body that passes
//!   or falls short of its `Content-Length`, or a 30 s stall **aborts** the
//!   response: the withheld tail is not sent and the framing is broken (the
//!   connection closes before the declared length or the terminating
//!   chunk), so no reader sees a complete body.
//!
//! **A range response** (one well-formed `bytes` range, `a-b`, `a-` or
//! `-n`): the source is first asked for `bytes=0-4095` (none for exactly
//! `bytes=0-`, whose own answer is the head), whose `206` must start at 0,
//! name its total and carry `min(4096, total)` bytes; an image becomes a
//! whole request on the image path, a total above `max_video_bytes` fails
//! the source, and a `200` means the source ignores `Range` (a checked whole
//! response from that `200`). Then the request's own range: a
//! **whole-covering** one must be answered `206 bytes 0-(total−1)/total`
//! (relayed checked, like a whole response) or `200` (a checked whole
//! response); a **partial** one is relayed unchecked when the `206` starts
//! at the first byte asked for, lies inside the range and has the total,
//! and is cut off at its span; `416` is relayed with `bytes */<total>`.
//! Anything else fails the source.
//!
//! Before a status line is sent, a failed source is followed by the next.
//! When all have failed the request gets an error status and no body byte
//! (`x-cairn-media-failure` names the kind for the panel).
//!
//! **Backpressure.** A relay reads its source only as fast as the client
//! takes bytes: one chunk in flight on a one-slot channel, the withheld
//! tail, and the HTTP client's read chunk. A client that accepts nothing for
//! 30 s while bytes wait for it ends the response (aborted).
//!
//! **Logging.** `blob_cid_mismatch` and every other media line name the CID
//! only for a CID from a stored record value; fetch errors are cairn's own
//! words (no URL, which names the CID).

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::Response;
use futures_util::future::BoxFuture;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;
use url::Url;

use super::PathKind;
use super::facts;
use super::gate::{busy, refusal, set_headers};
use super::kind::{HEAD_BYTES, MediaType};
use super::limits::{DrainSlot, FetchHold, ImageHold, LimitConfig, Limits, StreamSlot};
use super::memory::Memory;
use super::{MediaRequest, Serve};
use crate::clients::did::DidResolver;
use crate::clients::http::{FetchError, HttpClient};
use crate::config::MediaConfig;
use crate::model::cid::BlobCid;
use crate::model::record::Declared;
use crate::outbox::own_takedown::{Covered, OwnTakedownCheck, OwnTakedownRule};

/// Connecting and the answer's first byte.
pub const FIRST_BYTE: Duration = Duration::from_secs(30);
/// The head must arrive within this of its first byte.
pub const HEAD_WINDOW: Duration = Duration::from_secs(10);
/// A source that sends no byte for this long has failed.
pub const STALL: Duration = Duration::from_secs(30);
/// A client that accepts no waiting byte for this long is ended.
pub const WRITE_PROGRESS: Duration = Duration::from_secs(30);
/// The withheld tail of a checked relay.
pub const TAIL: usize = 64 * 1024;
/// The header naming a refusal's kind (the panel's words; never a body).
pub const FAILURE_HEADER: &str = "x-cairn-media-failure";

/// Why a source (or every source) failed, as `subject_blob.last_failure`
/// names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Failure {
    /// A timeout, a connection error, a 5xx, a refused redirect, a stall, a
    /// short or overlong body, a bad range answer.
    Unavailable,
    /// The source answered that the blob is not found or taken down.
    Gone,
    /// Refused while cairn's own takedown may hold the blob down at the
    /// author's PDS (the own-takedown rule on the blob row): never `gone`.
    OwnTakedown,
    /// The CID is not a verifiable blob CID.
    Unverifiable,
    /// The head is outside the allowlist.
    Type,
    /// Over the cap.
    Cap,
    /// The body ended and did not hash to the CID (a proved mismatch).
    Mismatch,
}

impl Failure {
    /// The `last_failure` value.
    pub fn column(self) -> &'static str {
        match self {
            Self::Unavailable => "unavailable",
            Self::Gone => "gone",
            Self::OwnTakedown => "own_takedown",
            Self::Unverifiable => "unverifiable",
            Self::Type => "type",
            Self::Cap => "cap",
            Self::Mismatch => "cid_mismatch",
        }
    }

    /// The refusal's status.
    pub fn status(self) -> StatusCode {
        match self {
            Self::Unavailable | Self::Mismatch => StatusCode::BAD_GATEWAY,
            Self::Gone | Self::OwnTakedown => StatusCode::GONE,
            Self::Unverifiable | Self::Type => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Self::Cap => StatusCode::PAYLOAD_TOO_LARGE,
        }
    }

    /// The refusal: no body, the kind in [`FAILURE_HEADER`].
    pub fn refusal(self) -> Response {
        let mut r = refusal(self.status());
        r.headers_mut()
            .insert(FAILURE_HEADER, HeaderValue::from_static(self.column()));
        r
    }
}

/// One blob source of one request.
#[derive(Debug, Clone)]
pub struct Source {
    /// 0 for the author's PDS, `i + 1` for `[media] sources` entry `i`.
    pub index: usize,
    /// The fetch URL (it names the CID: never logged).
    pub url: Url,
    /// `host[:port]`, the per-host limits' key.
    pub host: String,
    /// The author's PDS endpoint (index 0 only): the host the own-takedown
    /// rule is judged for.
    pub endpoint: Option<Url>,
}

/// One requested byte range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Span {
    /// `bytes=a-` or `bytes=a-b`.
    From(u64, Option<u64>),
    /// `bytes=-n`.
    Suffix(u64),
}

impl Span {
    /// One well-formed `bytes` range, else `None` (a whole response).
    pub fn parse(text: &str) -> Option<Self> {
        let spec = text.trim().strip_prefix("bytes=")?.trim();
        if spec.contains(',') {
            return None;
        }
        let (a, b) = spec.split_once('-')?;
        let num = |s: &str| -> Option<u64> {
            (!s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()))
                .then(|| s.parse().ok())
                .flatten()
        };
        match (a.trim(), b.trim()) {
            ("", n) => num(n).filter(|n| *n > 0).map(Self::Suffix),
            (a, "") => num(a).map(|a| Self::From(a, None)),
            (a, b) => {
                let (a, b) = (num(a)?, num(b)?);
                (a <= b).then_some(Self::From(a, Some(b)))
            }
        }
    }

    /// The header text sent to a source.
    pub fn header(self) -> String {
        match self {
            Self::From(a, None) => format!("bytes={a}-"),
            Self::From(a, Some(b)) => format!("bytes={a}-{b}"),
            Self::Suffix(n) => format!("bytes=-{n}"),
        }
    }

    /// Whether the range, clamped to `total`, covers every byte.
    pub fn covers(self, total: u64) -> bool {
        match self {
            Self::From(0, None) => true,
            Self::From(0, Some(b)) => b.saturating_add(1) >= total,
            Self::Suffix(n) => n >= total,
            Self::From(..) => false,
        }
    }

    /// `(first, last)` byte the range asks for, clamped to `total`.
    pub fn bounds(self, total: u64) -> (u64, u64) {
        let last = total.saturating_sub(1);
        match self {
            Self::From(a, b) => (a, b.map_or(last, |b| b.min(last))),
            Self::Suffix(n) => (total.saturating_sub(n), last),
        }
    }
}

/// A source's `Content-Range`: `bytes a-b/total` or `bytes a-b/*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContentRange {
    /// The first byte.
    pub start: u64,
    /// The last byte.
    pub end: u64,
    /// The total, unless `*`.
    pub total: Option<u64>,
}

impl ContentRange {
    /// Parse a `206`'s `Content-Range`.
    pub fn parse(text: &str) -> Option<Self> {
        let rest = text.trim().strip_prefix("bytes ")?;
        let (span, total) = rest.split_once('/')?;
        let (a, b) = span.split_once('-')?;
        let (start, end): (u64, u64) = (a.trim().parse().ok()?, b.trim().parse().ok()?);
        let total = match total.trim() {
            "*" => None,
            t => Some(t.parse().ok()?),
        };
        (start <= end && total.is_none_or(|t| end < t)).then_some(Self { start, end, total })
    }
}

/// The answer's `Content-Length` header (read from the header: the
/// client's `content_length()` is the body's remaining size once read).
fn declared_length(resp: &reqwest::Response) -> Option<u64> {
    resp.headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse().ok())
}

fn content_range(resp: &reqwest::Response) -> Option<ContentRange> {
    resp.headers()
        .get(header::CONTENT_RANGE)
        .and_then(|v| v.to_str().ok())
        .and_then(ContentRange::parse)
}

/// The time bounds a request runs under (tests shorten them).
#[derive(Debug, Clone, Copy)]
pub struct Bounds {
    /// From arrival to the status line, the queue wait included.
    pub status_wait: Duration,
    /// From arrival (or a re-queue or retry) to a start.
    pub start_limit: Duration,
    /// An image's copy must be taken within this of its status line.
    pub image_send: Duration,
    /// A video response that accepts no waiting byte for this long is
    /// ended toward the client ([`WRITE_PROGRESS`]).
    pub write_progress: Duration,
    /// A public response's hard end ([`PUBLIC_HARD_END`]).
    pub public_end: Duration,
}

impl Default for Bounds {
    fn default() -> Self {
        Self {
            status_wait: STATUS_WAIT,
            start_limit: START_LIMIT,
            image_send: super::image::IMAGE_SEND,
            write_progress: WRITE_PROGRESS,
            public_end: PUBLIC_HARD_END,
        }
    }
}

/// A request's wait for its status line.
pub const STATUS_WAIT: Duration = Duration::from_secs(120);
/// A request's wait to start (a stream slot or a whole grant).
pub const START_LIMIT: Duration = Duration::from_secs(30);

/// The fetcher's shared parts.
pub(crate) struct Inner {
    pub(crate) pool: PgPool,
    pub(crate) http: HttpClient,
    pub(crate) resolver: Arc<DidResolver>,
    pub(crate) cfg: MediaConfig,
    pub(crate) limits: Arc<Limits>,
    pub(crate) bounds: Bounds,
    pub(crate) memory: Arc<Memory>,
    /// The own-takedown rule on the blob row ("taken down by cairn"); none in a test
    /// that needs no outbox.
    pub(crate) own: Option<Arc<OwnTakedownRule>>,
    /// Where the blob check goes on from, by kind of row
    /// ([`super::check`]).
    pub(crate) check_from: std::sync::Mutex<[(String, String); 2]>,
}

/// What a source attempt holds when it reads a head.
enum Held {
    /// A stream slot alone (not known to be an image).
    Stream(StreamSlot),
    /// The fetch parts of a grant (the global slot and session share are
    /// in [`Attempt::image`]).
    Grant(FetchHold),
}

/// Why an attempt gave no answer.
pub(crate) enum Stop {
    /// The source failed.
    Source(Failure),
    /// A slot or a part of a grant was not free in time: "busy", never a
    /// source failure.
    Busy,
}

impl From<Failure> for Stop {
    fn from(f: Failure) -> Self {
        Self::Source(f)
    }
}

/// One request across its sources.
struct Attempt<'a> {
    req: &'a MediaRequest,
    /// Known to be an image, so it takes the image path.
    known: bool,
    /// The global image-check slot and session share, once granted; kept
    /// across a mismatch retry only under the slot-keeping rule.
    image: Option<ImageHold>,
    /// Where the start limit counts from (arrival, a re-queue, a retry).
    start: Instant,
    /// A source of this request proved a mismatch (its `cid_mismatch`
    /// stays recorded when a later source's check passes).
    mismatched: bool,
}

/// The production [`Serve`].
#[derive(Clone)]
pub struct Fetcher {
    pub(crate) inner: Arc<Inner>,
}

impl std::fmt::Debug for Fetcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Fetcher").finish_non_exhaustive()
    }
}

impl Fetcher {
    /// A fetcher on `http`'s rules (rebuilt for media), resolving authors'
    /// PDSes with `resolver`; `exempt` are the `[[enforcement.pds]]` hosts
    /// (no image host share).
    pub fn new(
        pool: PgPool,
        http: &HttpClient,
        resolver: Arc<DidResolver>,
        cfg: MediaConfig,
        exempt: HashSet<String>,
    ) -> Self {
        Self::with_bounds(pool, http, resolver, cfg, exempt, Bounds::default())
    }

    /// [`Self::new`] under `bounds`.
    pub fn with_bounds(
        pool: PgPool,
        http: &HttpClient,
        resolver: Arc<DidResolver>,
        cfg: MediaConfig,
        exempt: HashSet<String>,
        bounds: Bounds,
    ) -> Self {
        let limits = Limits::new(LimitConfig {
            streams: usize::try_from(cfg.max_concurrent_streams).unwrap_or(usize::MAX),
            image_checks: usize::try_from(cfg.max_concurrent_image_checks).unwrap_or(1),
            exempt,
        });
        Self {
            inner: Arc::new(Inner {
                pool,
                http: http.for_media(),
                resolver,
                cfg,
                limits,
                bounds,
                memory: Arc::default(),
                own: None,
                check_from: std::sync::Mutex::default(),
            }),
        }
    }

    /// Judge the author's PDS refusals under `rule`. Call before the fetcher is shared.
    pub fn with_own_takedown(mut self, rule: OwnTakedownRule) -> Self {
        if let Some(i) = Arc::get_mut(&mut self.inner) {
            i.own = Some(Arc::new(rule));
        }
        self
    }

    /// The failure memory.
    pub fn memory(&self) -> &Arc<Memory> {
        &self.inner.memory
    }

    /// The concurrency ledger (its counts are the gauges).
    pub fn limits(&self) -> &Arc<Limits> {
        &self.inner.limits
    }
}

impl Serve for Fetcher {
    fn serve(&self, req: MediaRequest) -> BoxFuture<'static, Response> {
        let inner = self.inner.clone();
        Box::pin(async move { inner.serve(req).await })
    }
}

/// Log a fetch error in cairn's own words.
fn fetch_failed(req: &MediaRequest, source: &Source, e: &FetchError) -> Failure {
    tracing::info!(event = "media_fetch_failed", source = source.index, error = %e, stored = req.stored_value);
    Failure::Unavailable
}

/// The failure an answer's status names.
fn status_failure(status: u16) -> Failure {
    match status {
        400 | 404 | 410 => Failure::Gone,
        _ => Failure::Unavailable,
    }
}

/// `blob_cid_mismatch`, naming the CID only for a stored-value CID.
pub(crate) fn log_mismatch(req: &MediaRequest, source: &Source) {
    if req.stored_value {
        tracing::warn!(event = "blob_cid_mismatch", did = %req.did, cid = %req.cid, source = source.index);
    } else {
        tracing::warn!(event = "blob_cid_mismatch", did = %req.did, source = source.index);
    }
}

/// What a relay's end leaves behind: the failure memory, the blob facts (a
/// stored-value CID only) and the log lines.
#[allow(clippy::too_many_arguments)]
async fn settle(
    pool: &PgPool,
    memory: &Memory,
    req: &MediaRequest,
    s: &Source,
    ty: MediaType,
    checked: bool,
    end: RelayEnd,
    size: u64,
    keep: Option<Failure>,
) {
    let key = (req.did.clone(), req.cid.clone(), s.index);
    let public = req.path == PathKind::Public;
    let r = match end {
        RelayEnd::Complete | RelayEnd::Drained(true) if checked => {
            if req.stored_value {
                facts::record_proof(
                    pool,
                    &req.did,
                    &req.cid,
                    &req.declared,
                    Some(ty),
                    size,
                    keep,
                )
                .await
            } else {
                Ok(())
            }
        }
        RelayEnd::Failed(Failure::Mismatch) | RelayEnd::Drained(false) => {
            log_mismatch(req, s);
            memory.remember(&key, Failure::Mismatch, public);
            if req.stored_value {
                facts::record_failure(pool, &req.did, &req.cid, &req.declared, Failure::Mismatch)
                    .await
            } else {
                Ok(())
            }
        }
        RelayEnd::Failed(f) => {
            tracing::info!(
                event = "media_relay_aborted",
                source = s.index,
                failure = f.column()
            );
            memory.remember(&key, f, public);
            if req.stored_value {
                facts::record_failure(pool, &req.did, &req.cid, &req.declared, f).await
            } else {
                Ok(())
            }
        }
        RelayEnd::DrainIncomplete => {
            if req.stored_value {
                tracing::info!(event = "blob_check_incomplete", did = %req.did, cid = %req.cid);
            } else {
                tracing::info!(event = "blob_check_incomplete", did = %req.did);
            }
            Ok(())
        }
        RelayEnd::ClientGone => {
            tracing::info!(event = "media_client_gone", source = s.index);
            Ok(())
        }
        RelayEnd::HardEnd => {
            tracing::info!(event = "media_hard_end", source = s.index);
            Ok(())
        }
        RelayEnd::Complete | RelayEnd::Drained(_) => Ok(()),
    };
    if let Err(e) = r {
        tracing::warn!(event = "media_facts_failed", error = %crate::error::Error::from(e));
    }
}

/// Read one chunk within `within`; `Err` is a failed source.
async fn next_chunk(
    resp: &mut reqwest::Response,
    within: Duration,
) -> Result<Option<Bytes>, Failure> {
    match tokio::time::timeout(within, HttpClient::chunk(resp)).await {
        Err(_) | Ok(Err(_)) => Err(Failure::Unavailable),
        Ok(Ok(c)) => Ok(c),
    }
}

/// A source's head: its first [`HEAD_BYTES`] bytes (or the whole blob,
/// when shorter), the first within [`STALL`] and all within
/// [`HEAD_WINDOW`] of the first. Returns every byte read (it may run past
/// the head) and whether the body ended.
pub(crate) async fn read_head(resp: &mut reqwest::Response) -> Result<(Vec<u8>, bool), Failure> {
    let mut buf = Vec::new();
    let mut deadline: Option<Instant> = None;
    while buf.len() < HEAD_BYTES {
        let within = match deadline {
            None => STALL,
            Some(d) => d.saturating_duration_since(Instant::now()).min(STALL),
        };
        match next_chunk(resp, within).await? {
            None => return Ok((buf, true)),
            Some(c) => {
                deadline.get_or_insert_with(|| Instant::now() + HEAD_WINDOW);
                buf.extend_from_slice(&c);
            }
        }
    }
    Ok((buf, false))
}

/// The type of a head.
pub(crate) fn head_type(head: &[u8]) -> Option<MediaType> {
    MediaType::detect(&head[..head.len().min(HEAD_BYTES)])
}

/// What one relay channel carries to the response body.
pub(crate) enum Msg {
    Data(Bytes),
    Done,
}

/// The response body fed by a relay: ends cleanly only on [`Msg::Done`]; a
/// relay that goes away without it breaks the framing (an error ends the
/// connection before the length or the terminating chunk).
pub(crate) fn relay_body(rx: mpsc::Receiver<Msg>) -> Body {
    let stream = futures_util::stream::unfold((rx, false), |(mut rx, over)| async move {
        if over {
            return None;
        }
        match rx.recv().await {
            Some(Msg::Data(b)) => Some((Ok(b), (rx, false))),
            Some(Msg::Done) => None,
            None => Some((
                Err(std::io::Error::other("media response aborted")),
                (rx, true),
            )),
        }
    });
    Body::from_stream(stream)
}

/// How a relay ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RelayEnd {
    /// Completed (checked, when checked).
    Complete,
    /// Aborted for a source failure (a proved mismatch included).
    Failed(Failure),
    /// The client stopped taking bytes or went away, with no drain.
    ClientGone,
    /// The response's hard end came first (aborted).
    HardEnd,
    /// A drain read the body to its end: matched, or a proved mismatch.
    Drained(bool),
    /// A drain stopped at the hard end before the end of the body.
    DrainIncomplete,
}

/// A public response ends this long after its first byte was sent, and one
/// with no byte sent yet this long after its relay started.
pub const PUBLIC_HARD_END: Duration = Duration::from_secs(600);

/// One relay: a source body to the client.
pub(crate) struct Relay {
    pub(crate) resp: reqwest::Response,
    /// Bytes read and hashed, not yet sent.
    pub(crate) pending: Vec<u8>,
    pub(crate) hasher: Sha256,
    pub(crate) received: u64,
    /// The cap on received bytes.
    pub(crate) cap: u64,
    /// The source's `Content-Length`, which the body must match.
    pub(crate) expect: Option<u64>,
    /// Checked (whole or full span): withhold the tail and compare at the
    /// end. Unchecked (a partial span): withhold nothing.
    pub(crate) checked: bool,
    pub(crate) digest: [u8; 32],
    /// A `206`: the body is cut off at `expect` (its span) rather than
    /// failed for running past it.
    pub(crate) cut: bool,
    /// The stream slot the upstream holds, released when the relay ends
    /// (or when a drain starts).
    pub(crate) slot: Option<StreamSlot>,
    /// The hard end: the caller's, or 10 minutes after the first byte sent
    /// (until then, after the relay's start).
    pub(crate) hard_end: Option<Instant>,
    /// A response with no caller's hard end, none of whose bytes was sent
    /// yet: its hard end starts again at its first byte.
    pub(crate) unsent: bool,
    /// Where a drain slot comes from, and the source host.
    pub(crate) drains: Option<(Arc<Limits>, String)>,
    /// The drain running, once the client is gone.
    pub(crate) draining: Option<DrainSlot>,
    /// The write-progress bound.
    pub(crate) write_progress: Duration,
    /// How long a response with no caller's hard end lasts.
    pub(crate) public_end: Duration,
}

impl Relay {
    /// A relay of `resp` whose first bytes `head` were read already.
    pub(crate) fn new(
        resp: reqwest::Response,
        head: Vec<u8>,
        cap: u64,
        expect: Option<u64>,
        checked: bool,
        digest: [u8; 32],
    ) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(&head);
        Self {
            resp,
            received: head.len() as u64,
            pending: head,
            hasher,
            cap,
            expect,
            checked,
            digest,
            cut: false,
            slot: None,
            hard_end: None,
            unsent: false,
            drains: None,
            draining: None,
            write_progress: WRITE_PROGRESS,
            public_end: PUBLIC_HARD_END,
        }
    }

    /// The response's bounds and drain source.
    pub(crate) fn bounded(
        mut self,
        req: &MediaRequest,
        bounds: &Bounds,
        limits: &Arc<Limits>,
        host: &str,
    ) -> Self {
        self.hard_end = req
            .hard_end
            .or_else(|| Some(Instant::now() + bounds.public_end));
        self.write_progress = bounds.write_progress;
        self.public_end = bounds.public_end;
        self.unsent = req.hard_end.is_none();
        if self.checked {
            self.drains = Some((limits.clone(), host.to_owned()));
        }
        self
    }

    /// The deadline of the next wait: `within` from now, or the hard end.
    fn until(&self, within: Duration) -> (Instant, bool) {
        let soft = Instant::now() + within;
        match self.hard_end {
            Some(h) if h <= soft => (h, true),
            _ => (soft, false),
        }
    }

    /// The client is gone: a checked relay goes on as a drain when a drain
    /// slot is free (releasing its stream slot), else it ends.
    fn client_gone(&mut self) -> Result<(), RelayEnd> {
        let slot = self.drains.as_ref().and_then(|(l, host)| l.drain(host));
        match slot {
            Some(d) => {
                self.draining = Some(d);
                self.slot = None;
                self.pending.clear();
                Ok(())
            }
            None => Err(RelayEnd::ClientGone),
        }
    }

    /// Hold `slot` for the relay's life.
    pub(crate) fn with_slot(mut self, slot: Option<StreamSlot>) -> Self {
        self.slot = slot;
        self
    }

    /// Cut the body off at its span (a `206`).
    pub(crate) fn cut_at_span(mut self) -> Self {
        self.cut = true;
        if let Some(n) = self.expect.and_then(|n| usize::try_from(n).ok())
            && self.pending.len() > n
        {
            self.pending.truncate(n);
            self.received = n as u64;
            self.hasher = Sha256::new();
            self.hasher.update(&self.pending);
        }
        self
    }

    fn over(&self) -> bool {
        self.received > self.cap || self.expect.is_some_and(|n| self.received > n)
    }

    /// Send what is not withheld (a drain sends nothing and holds nothing).
    /// `tx` is `None` once the response has ended toward the client.
    async fn flush(
        &mut self,
        tx: &mut Option<mpsc::Sender<Msg>>,
        hold: usize,
    ) -> Result<(), RelayEnd> {
        let Some(sender) = tx.as_ref().filter(|_| self.draining.is_none()) else {
            self.pending.clear();
            return Ok(());
        };
        if self.pending.len() <= hold {
            return Ok(());
        }
        let n = self.pending.len() - hold;
        let out = Bytes::copy_from_slice(&self.pending[..n]);
        self.pending.drain(..n);
        let (until, hard) = self.until(self.write_progress);
        let sent = tokio::time::timeout_at(until, sender.send(Msg::Data(out))).await;
        match sent {
            Ok(Ok(())) => {
                if std::mem::take(&mut self.unsent) {
                    self.hard_end = Some(Instant::now() + self.public_end);
                }
                Ok(())
            }
            Err(_) if hard => Err(RelayEnd::HardEnd),
            // No byte accepted for 30 s while bytes wait, or the client
            // went away. The response ends toward the client now: dropping
            // the sender aborts its body (after what the channel already
            // holds, never with a clean end), whether or not a drain reads
            // on.
            _ => {
                *tx = None;
                self.client_gone()
            }
        }
    }

    /// Run to the end of the source's body (or a failure, or the client
    /// leaving).
    pub(crate) async fn run(mut self, tx: mpsc::Sender<Msg>) -> (RelayEnd, u64) {
        let end = self.run_body(tx).await;
        // The upstream, the stream slot and any drain slot go now.
        (end, self.received)
    }

    async fn run_body(&mut self, tx: mpsc::Sender<Msg>) -> RelayEnd {
        let mut tx = Some(tx);
        let hold = if self.checked { TAIL } else { 0 };
        if self.over() {
            return RelayEnd::Failed(Failure::Cap);
        }
        loop {
            if let Err(end) = self.flush(&mut tx, hold).await {
                return end;
            }
            if self.cut && self.expect.is_some_and(|n| self.received >= n) {
                break;
            }
            let (until, hard) = self.until(STALL);
            // A client that leaves while nothing is sent to it (a checked
            // relay withholds the end) is noticed here.
            let watched = tx.as_ref().filter(|_| self.draining.is_none());
            let left = async {
                match watched {
                    Some(t) => t.closed().await,
                    None => std::future::pending().await,
                }
            };
            let next = tokio::select! {
                n = tokio::time::timeout_at(until, HttpClient::chunk(&mut self.resp)) => Some(n),
                () = left => None,
            };
            let Some(next) = next else {
                tx = None;
                if let Err(end) = self.client_gone() {
                    return end;
                }
                continue;
            };
            let next = match next {
                Err(_) if hard && self.draining.is_some() => return RelayEnd::DrainIncomplete,
                Err(_) if hard => return RelayEnd::HardEnd,
                Err(_) | Ok(Err(_)) => Err(Failure::Unavailable),
                Ok(Ok(c)) => Ok(c),
            };
            match next {
                Err(f) => return RelayEnd::Failed(f),
                Ok(None) => break,
                Ok(Some(mut c)) => {
                    if self.cut
                        && let Some(n) = self.expect
                        && self.received + c.len() as u64 > n
                    {
                        c.truncate(usize::try_from(n - self.received).unwrap_or(0));
                    }
                    self.received += c.len() as u64;
                    if self.over() {
                        return RelayEnd::Failed(if self.received > self.cap {
                            Failure::Cap
                        } else {
                            Failure::Unavailable
                        });
                    }
                    self.hasher.update(&c);
                    self.pending.extend_from_slice(&c);
                }
            }
        }
        if self.expect.is_some_and(|n| self.received < n) {
            return RelayEnd::Failed(Failure::Unavailable);
        }
        if self.checked {
            let got: [u8; 32] = self.hasher.finalize_reset().into();
            if got != self.digest {
                return if self.draining.is_some() {
                    RelayEnd::Drained(false)
                } else {
                    RelayEnd::Failed(Failure::Mismatch)
                };
            }
        }
        if self.draining.is_some() {
            return RelayEnd::Drained(true);
        }
        if let Err(end) = self.flush(&mut tx, 0).await {
            return end;
        }
        if self.draining.is_some() {
            return RelayEnd::Drained(true);
        }
        if let Some(tx) = tx {
            let _ = tx.send(Msg::Done).await;
        }
        RelayEnd::Complete
    }
}

impl Inner {
    /// The sources of `(did, cid)`, in order.
    pub(crate) async fn sources(&self, req: &MediaRequest) -> Vec<Source> {
        let mut out = Vec::new();
        let cid = req.cid.canonical();
        match self
            .resolver
            .resolve_with_fallback(&req.did, &self.pool)
            .await
        {
            Ok(Some((doc, _))) => {
                if let Some(pds) = doc.pds_endpoint()
                    && let Ok(mut url) = pds.join("/xrpc/com.atproto.sync.getBlob")
                {
                    url.query_pairs_mut()
                        .append_pair("did", &req.did)
                        .append_pair("cid", &cid);
                    let mut s = source(0, url);
                    s.endpoint = Some(pds);
                    out.push(s);
                }
            }
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(event = "media_resolution_failed", error = %crate::error::Error::from(e))
            }
        }
        for (i, t) in self.cfg.sources.iter().enumerate() {
            if let Ok(url) = Url::parse(&t.replace("{did}", &req.did).replace("{cid}", &cid)) {
                out.push(source(i + 1, url));
            }
        }
        out
    }

    /// Answer a gated request: a status line within its 120 s wait, else
    /// `503` "busy" (every hold is dropped with the attempt).
    pub(crate) async fn serve(self: Arc<Self>, req: MediaRequest) -> Response {
        let wait = req.arrived + self.bounds.status_wait;
        // A hard end that passes before the status line ends
        // the request with nothing sent (its copy and slots dropped).
        let until = req.hard_end.map_or(wait, |h| h.min(wait));
        match tokio::time::timeout_at(until, self.answer(&req)).await {
            Ok(r) => r,
            Err(_) if until < wait => refusal(StatusCode::NOT_FOUND),
            Err(_) => busy(),
        }
    }

    /// Whether `row` knows the CID as an image: a proved detected image
    /// type, or a declared `image/*`.
    fn row_says_image(row: Option<&facts::Row>) -> bool {
        row.is_some_and(|r| {
            r.detected_type
                .as_deref()
                .and_then(MediaType::from_mime)
                .is_some_and(MediaType::is_image)
                || r.declared_mime_type
                    .as_deref()
                    .is_some_and(|m| m.starts_with("image/"))
        })
    }

    fn key(req: &MediaRequest, s: &Source) -> super::memory::Key {
        (req.did.clone(), req.cid.clone(), s.index)
    }

    async fn answer(&self, req: &MediaRequest) -> Response {
        let row = facts::row(&self.pool, &req.did, &req.cid)
            .await
            .ok()
            .flatten();
        let known = req.declared.declares_image() || Self::row_says_image(row.as_ref());
        // Refused at once from the row, with no fetch (after the gate).
        if let Some(f) = row
            .as_ref()
            .and_then(|r| facts::refusal_from_row(r, known, &self.cfg))
        {
            return f.refusal();
        }
        let sources = self.sources(req).await;
        let span = req
            .range
            .as_deref()
            .and_then(Span::parse)
            .filter(|_| !known);
        let mut a = Attempt {
            req,
            known,
            image: None,
            start: req.arrived,
            mismatched: false,
        };
        let public = req.path == PathKind::Public;
        let mut worst: Option<Failure> = None;
        let mut pds_sent: Option<(Url, chrono::DateTime<chrono::Utc>)> = None;
        for s in &sources {
            let key = Self::key(req, s);
            if let Some(f) = self.memory.failed(&key) {
                worst = worst.max(Some(f));
                continue;
            }
            if let Some(e) = &s.endpoint {
                pds_sent = Some((e.clone(), chrono::Utc::now()));
            }
            let r = match span {
                Some(sp) => self.try_range(&mut a, s, sp).await,
                None => self.try_whole(&mut a, s).await,
            };
            match r {
                Ok(resp) => return resp,
                Err(Stop::Busy) => return busy(),
                Err(Stop::Source(f)) => {
                    self.memory.remember(&key, f, public);
                    if f == Failure::Mismatch {
                        a.mismatched = true;
                        self.record(req, |p, d, c, dd| async move {
                            facts::record_failure(&p, &d, &c, &dd, Failure::Mismatch).await
                        });
                    }
                    worst = worst.max(Some(f));
                }
            }
        }
        let mut f = worst.unwrap_or(Failure::Unavailable);
        if f == Failure::Gone && self.own_takedown(req, pds_sent).await {
            f = Failure::OwnTakedown;
        }
        if f != Failure::Mismatch {
            self.record(req, move |p, d, c, dd| async move {
                facts::record_failure(&p, &d, &c, &dd, f).await
            });
        }
        f.refusal()
    }

    /// Whether cairn's own takedown may hold the blob down at the author's
    /// PDS, judged over the request from its PDS send time (the own-takedown
    /// rule on the blob row, the account row and the restore window).
    pub(crate) async fn own_takedown(
        &self,
        req: &MediaRequest,
        pds_sent: Option<(Url, chrono::DateTime<chrono::Utc>)>,
    ) -> bool {
        let (Some(rule), Some((host, sent_at))) = (&self.own, pds_sent) else {
            return false;
        };
        let Ok(mut conn) = self.pool.acquire().await else {
            return false;
        };
        let cid = req.cid.canonical();
        rule.judge(
            &mut conn,
            &host,
            Covered::Blob {
                did: &req.did,
                cid: &cid,
            },
            sent_at,
        )
        .await
        .is_ok_and(|j| j.holds())
    }

    /// Write blob facts for a stored-value CID, off the request's path; a
    /// decode-only CID is recorded nowhere.
    fn record<F, Fut>(&self, req: &MediaRequest, f: F)
    where
        F: FnOnce(PgPool, String, BlobCid, Declared) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<(), sqlx::Error>> + Send,
    {
        if !req.stored_value {
            return;
        }
        let (pool, did, cid, d) = (
            self.pool.clone(),
            req.did.clone(),
            req.cid.clone(),
            req.declared.clone(),
        );
        tokio::spawn(async move {
            if let Err(e) = f(pool, did, cid, d).await {
                tracing::warn!(event = "media_facts_failed", error = %crate::error::Error::from(e));
            }
        });
    }

    /// The start limit's deadline, within the status-line wait.
    fn start_by(&self, a: &Attempt<'_>) -> Instant {
        (a.start + self.bounds.start_limit).min(a.req.arrived + self.bounds.status_wait)
    }

    async fn stream_slot(&self, a: &Attempt<'_>, s: &Source) -> Result<StreamSlot, Stop> {
        self.limits
            .stream(&s.host, self.start_by(a))
            .await
            .ok_or(Stop::Busy)
    }

    /// The fetch parts of a grant for `s`. A request already holding its
    /// global slot (a retry after a failed source) keeps it only when the
    /// host's share and a stream slot are both free at once; otherwise it
    /// releases it and waits for a whole new grant, holding nothing.
    async fn image_parts(&self, a: &mut Attempt<'_>, s: &Source) -> Result<FetchHold, Stop> {
        if a.image.is_some() {
            if let Some(f) = self.limits.try_fetch(&s.host) {
                return Ok(f);
            }
            a.image = None;
            a.start = Instant::now();
        }
        let (hold, fetch) = self
            .limits
            .grant(&s.host, &a.req.session, self.start_by(a))
            .await
            .ok_or(Stop::Busy)?;
        a.image = Some(hold);
        Ok(fetch)
    }

    /// A whole request (no `Range`) answered `200`.
    async fn open_whole(
        &self,
        req: &MediaRequest,
        s: &Source,
    ) -> Result<reqwest::Response, Failure> {
        let resp = self.open(req, s, None).await?;
        match resp.status().as_u16() {
            200 => Ok(resp),
            other => Err(status_failure(other)),
        }
    }

    async fn open(
        &self,
        req: &MediaRequest,
        s: &Source,
        range: Option<&str>,
    ) -> Result<reqwest::Response, Failure> {
        let range = range.and_then(|r| HeaderValue::from_str(r).ok());
        let opened = self
            .http
            .open_following(&s.url, range.as_ref(), FIRST_BYTE)
            .await
            .map_err(|e| fetch_failed(req, s, &e))?;
        // Object storage answers a bad or expired signature with 400, which
        // says nothing of the blob.
        if opened.redirected && opened.response.status().as_u16() == 400 {
            return Err(Failure::Unavailable);
        }
        Ok(opened.response)
    }

    /// A whole request to `s`: a known image takes its whole grant first;
    /// anything else starts on a stream slot alone.
    async fn try_whole(&self, a: &mut Attempt<'_>, s: &Source) -> Result<Response, Stop> {
        let held = if a.known {
            Held::Grant(self.image_parts(a, s).await?)
        } else {
            Held::Stream(self.stream_slot(a, s).await?)
        };
        let resp = self.open_whole(a.req, s).await?;
        self.whole_from(a, s, resp, held).await
    }

    /// A checked whole response from an open `200`: its head chooses the
    /// path. A head showing an image on a stream slot alone closes the
    /// upstream, releases the slot, waits for a grant (a re-queue) and makes
    /// one whole request to the same source, whose head chooses again; a
    /// video head under a grant releases the global slot and both shares at
    /// once and keeps only the stream slot.
    async fn whole_from(
        &self,
        a: &mut Attempt<'_>,
        s: &Source,
        mut resp: reqwest::Response,
        held: Held,
    ) -> Result<Response, Stop> {
        let req = a.req;
        let expect = declared_length(&resp);
        let (head, ended) = read_head(&mut resp).await?;
        let ty = head_type(&head).ok_or(Failure::Type)?;
        let slot = match (ty.is_image() || a.known, held) {
            (true, Held::Grant(fetch)) => {
                return self
                    .image_check(a, s, resp, expect, head, ended, fetch)
                    .await;
            }
            (true, Held::Stream(slot)) => {
                drop(resp);
                drop(slot);
                a.start = Instant::now();
                let fetch = self.image_parts(a, s).await?;
                let resp = self.open_whole(req, s).await?;
                return Box::pin(self.whole_from(a, s, resp, Held::Grant(fetch))).await;
            }
            (false, Held::Stream(slot)) => Some(slot),
            (false, Held::Grant(fetch)) => {
                a.image = None;
                fetch.into_stream()
            }
        };
        let cap = self.cfg.max_video_bytes;
        if expect.is_some_and(|n| n > cap) {
            return Err(Failure::Cap.into());
        }
        let mut out = Response::new(Body::empty());
        set_headers(out.headers_mut(), ty, req.path, &req.cid);
        out.headers_mut()
            .insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        if let Some(n) = expect {
            out.headers_mut()
                .insert(header::CONTENT_LENGTH, HeaderValue::from(n));
        }
        Ok(self.start_relay(
            req,
            s,
            ty,
            out,
            Relay::new(resp, head, cap, expect, true, *req.cid.digest()).with_slot(slot),
        ))
    }

    /// Spawn `relay` feeding `out`'s body.
    fn start_relay(
        &self,
        req: &MediaRequest,
        s: &Source,
        ty: MediaType,
        mut out: Response,
        relay: Relay,
    ) -> Response {
        let relay = relay.bounded(req, &self.bounds, &self.limits, &s.host);
        let checked = relay.checked;
        let (tx, rx) = mpsc::channel(1);
        *out.body_mut() = relay_body(rx);
        let key = Self::key(req, s);
        let (req, s) = (req.clone(), s.clone());
        let (pool, memory) = (self.pool.clone(), self.memory.clone());
        let id = memory.reserve();
        let task = {
            let (key, memory) = (key.clone(), memory.clone());
            tokio::spawn(async move {
                let (end, size) = relay.run(tx).await;
                if !checked {
                    memory.partial_ended(&key, id);
                }
                settle(&pool, &memory, &req, &s, ty, checked, end, size, None).await;
            })
        };
        if !checked {
            // A proved mismatch of this (did, cid) and source aborts it.
            memory.partial(&key, id, task.abort_handle());
        }
        out
    }

    /// The image check under a grant ([`super::image`]): the whole blob
    /// into a block copy, checked before any byte is sent. The host share
    /// and the stream slot are released once the upstream is closed; the
    /// global slot and session share go with the send.
    #[allow(clippy::too_many_arguments)]
    async fn image_check(
        &self,
        a: &mut Attempt<'_>,
        s: &Source,
        resp: reqwest::Response,
        expect: Option<u64>,
        head: Vec<u8>,
        ended: bool,
        fetch: FetchHold,
    ) -> Result<Response, Stop> {
        let req = a.req;
        let ty = head_type(&head).ok_or(Failure::Type)?;
        let Some(hold) = a.image.take() else {
            return Err(Stop::Busy);
        };
        let wait = req.arrived + self.bounds.status_wait;
        let job = ImageFetch {
            resp,
            head,
            ended,
            bound: super::image::Bound {
                cap: self.cfg.max_image_bytes,
                expect,
                stall: STALL,
            },
            hold,
            fetch,
            ty,
            // The proof (a view's clears `last_failure`, unless this request
            // proved a mismatch at an earlier source).
            keep: a.mismatched.then_some(Failure::Mismatch),
            deadline: req.hard_end.map_or(wait, |h| h.min(wait)),
            req: req.clone(),
            source: s.clone(),
            pool: self.pool.clone(),
            memory: self.memory.clone(),
            limits: self.limits.clone(),
        };
        // The fetch runs in its own task, so a client that goes away (this
        // request future dropped) is seen while it runs: the task then drops
        // the copy and every hold at once and may drain the source.
        let (done, answer) = oneshot::channel();
        tokio::spawn(job.run(done));
        let Ok((r, hold)) = answer.await else {
            return Err(Stop::Busy);
        };
        let copy = match r {
            Ok(c) => c,
            Err(f) => {
                a.image = Some(hold);
                if f == Failure::Mismatch {
                    log_mismatch(req, s);
                }
                return Err(f.into());
            }
        };
        let len = copy.len();
        let send_by = Instant::now() + self.bounds.image_send;
        let send_by = req.hard_end.map_or(send_by, |h| h.min(send_by));
        let mut out = Response::new(super::image::send(copy, hold, send_by));
        set_headers(out.headers_mut(), ty, req.path, &req.cid);
        out.headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from(len));
        Ok(out)
    }

    /// A range request to `s` (module docs).
    async fn try_range(
        &self,
        a: &mut Attempt<'_>,
        s: &Source,
        span: Span,
    ) -> Result<Response, Stop> {
        let req = a.req;
        let slot = self.stream_slot(a, s).await?;
        let open_ended = span == Span::From(0, None);
        let head_range = if open_ended {
            span.header()
        } else {
            format!("bytes=0-{}", HEAD_BYTES - 1)
        };
        let mut resp = self.open(req, s, Some(&head_range)).await?;
        match resp.status().as_u16() {
            // The source ignores `Range`: a checked whole response from it.
            200 => return self.whole_from(a, s, resp, Held::Stream(slot)).await,
            206 => {}
            other => return Err(status_failure(other).into()),
        }
        let cr = content_range(&resp).ok_or(Failure::Unavailable)?;
        let total = cr.total.ok_or(Failure::Unavailable)?;
        if cr.start != 0 {
            return Err(Failure::Unavailable.into());
        }
        let (head, _) = read_head(&mut resp).await?;
        if (head.len() as u64) < total.min(HEAD_BYTES as u64) {
            return Err(Failure::Unavailable.into());
        }
        let ty = head_type(&head).ok_or(Failure::Type)?;
        if ty.is_image() {
            // An image is never answered with a range: the head response is
            // closed, its stream slot released, and after a grant one whole
            // request goes to the same source, whose head chooses again.
            drop(resp);
            drop(slot);
            a.start = Instant::now();
            let fetch = self.image_parts(a, s).await?;
            let resp = self.open_whole(req, s).await?;
            return self.whole_from(a, s, resp, Held::Grant(fetch)).await;
        }
        let cap = self.cfg.max_video_bytes;
        if total > cap {
            return Err(Failure::Cap.into());
        }
        if open_ended {
            // The request's own answer: it must be the full span.
            if cr.end + 1 != total {
                return Err(Failure::Unavailable.into());
            }
            return Ok(self.full_span(req, s, ty, total, resp, head, slot));
        }
        drop(resp);
        let mut resp = self.open(req, s, Some(&span.header())).await?;
        let covering = span.covers(total);
        match resp.status().as_u16() {
            416 => {
                let mut out = refusal(StatusCode::RANGE_NOT_SATISFIABLE);
                if let Ok(v) = HeaderValue::from_str(&format!("bytes */{total}")) {
                    out.headers_mut().insert(header::CONTENT_RANGE, v);
                }
                Ok(out)
            }
            200 if covering => self.whole_from(a, s, resp, Held::Stream(slot)).await,
            206 => {
                let cr = content_range(&resp).ok_or(Failure::Unavailable)?;
                if cr.total != Some(total) {
                    return Err(Failure::Unavailable.into());
                }
                if covering {
                    if cr.start != 0 || cr.end + 1 != total {
                        return Err(Failure::Unavailable.into());
                    }
                    let (head, _) = read_head(&mut resp).await?;
                    if head_type(&head) != Some(ty) {
                        return Err(Failure::Unavailable.into());
                    }
                    return Ok(self.full_span(req, s, ty, total, resp, head, slot));
                }
                let (first, last) = span.bounds(total);
                if cr.start != first || cr.end > last {
                    return Err(Failure::Unavailable.into());
                }
                Ok(self.partial(req, s, ty, total, cr, resp, slot))
            }
            other => Err(status_failure(other).into()),
        }
    }

    /// A full-span `206`, relayed and checked like a whole response.
    #[allow(clippy::too_many_arguments)]
    fn full_span(
        &self,
        req: &MediaRequest,
        s: &Source,
        ty: MediaType,
        total: u64,
        resp: reqwest::Response,
        head: Vec<u8>,
        slot: StreamSlot,
    ) -> Response {
        let mut out = Response::new(Body::empty());
        *out.status_mut() = StatusCode::PARTIAL_CONTENT;
        set_headers(out.headers_mut(), ty, req.path, &req.cid);
        let h = out.headers_mut();
        h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        h.insert(header::CONTENT_LENGTH, HeaderValue::from(total));
        if let Ok(v) = HeaderValue::from_str(&format!("bytes 0-{}/{total}", total - 1)) {
            h.insert(header::CONTENT_RANGE, v);
        }
        let relay = Relay::new(
            resp,
            head,
            self.cfg.max_video_bytes,
            Some(total),
            true,
            *req.cid.digest(),
        )
        .cut_at_span()
        .with_slot(Some(slot));
        self.start_relay(req, s, ty, out, relay)
    }

    /// A partial `206`, relayed unchecked and cut off at its span.
    #[allow(clippy::too_many_arguments)]
    fn partial(
        &self,
        req: &MediaRequest,
        s: &Source,
        ty: MediaType,
        total: u64,
        cr: ContentRange,
        resp: reqwest::Response,
        slot: StreamSlot,
    ) -> Response {
        let len = cr.end - cr.start + 1;
        let mut out = Response::new(Body::empty());
        *out.status_mut() = StatusCode::PARTIAL_CONTENT;
        set_headers(out.headers_mut(), ty, req.path, &req.cid);
        let h = out.headers_mut();
        h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        h.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
        if let Ok(v) = HeaderValue::from_str(&format!("bytes {}-{}/{total}", cr.start, cr.end)) {
            h.insert(header::CONTENT_RANGE, v);
        }
        let relay = Relay::new(
            resp,
            Vec::new(),
            self.cfg.max_video_bytes.min(len),
            Some(len),
            false,
            *req.cid.digest(),
        )
        .cut_at_span()
        .with_slot(Some(slot));
        self.start_relay(req, s, ty, out, relay)
    }
}

/// An image fetch under its grant, run in its own task.
struct ImageFetch {
    resp: reqwest::Response,
    head: Vec<u8>,
    ended: bool,
    bound: super::image::Bound,
    hold: ImageHold,
    fetch: FetchHold,
    /// The head's detected type.
    ty: MediaType,
    /// A failure the proof must not clear.
    keep: Option<Failure>,
    /// The request's 120 s wait, or its hard end: a drain ends then.
    deadline: Instant,
    req: MediaRequest,
    source: Source,
    pool: PgPool,
    memory: Arc<Memory>,
    limits: Arc<Limits>,
}

/// The checked copy (or the failure) and the request's grant, handed back.
type ImageAnswer = (Result<super::image::ImageCopy, Failure>, ImageHold);

impl ImageFetch {
    /// Fetch and check, handing the copy and the grant back on `done`. A
    /// client that goes away first (`done`'s receiver dropped) ends the
    /// fetch: the copy is dropped, the image-check slot, session share, host
    /// share and stream slot are released at once, and the source's body is
    /// read on as a drain when a drain slot is free, hashing and keeping
    /// nothing, until the request's wait (or hard end).
    async fn run(self, mut done: oneshot::Sender<ImageAnswer>) {
        let Self {
            mut resp,
            head,
            ended,
            bound,
            mut hold,
            fetch,
            ty,
            keep,
            deadline,
            req,
            source,
            pool,
            memory,
            limits,
        } = self;
        let digest = *req.cid.digest();
        let fetched = super::image::fetch(
            &mut resp,
            head,
            ended,
            bound,
            &digest,
            &mut hold,
            done.closed(),
        )
        .await;
        let state = match fetched {
            super::image::Fetched::Checked(r) => {
                drop(resp);
                drop(fetch);
                if let Ok(copy) = &r
                    && req.stored_value
                {
                    let len = copy.len();
                    let (did, cid, d) = (req.did.clone(), req.cid.clone(), req.declared.clone());
                    tokio::spawn(async move {
                        if let Err(e) =
                            facts::record_proof(&pool, &did, &cid, &d, Some(ty), len, keep).await
                        {
                            tracing::warn!(event = "media_facts_failed", error = %crate::error::Error::from(e));
                        }
                    });
                }
                // A client gone just after the check drops the copy here.
                let _ = done.send((r, hold));
                return;
            }
            super::image::Fetched::Gone(state) => state,
        };
        drop(hold);
        drop(fetch);
        let slot = if Instant::now() < deadline {
            limits.drain(&source.host)
        } else {
            None
        };
        let Some(_slot) = slot else {
            tracing::info!(event = "media_client_gone", source = source.index);
            return;
        };
        let end = super::image::drain(&mut resp, state, bound, &digest, deadline).await;
        drop(resp);
        let (end, size) = match end {
            super::image::DrainEnd::Matched(n) => (RelayEnd::Drained(true), n),
            super::image::DrainEnd::Mismatched => (RelayEnd::Drained(false), 0),
            super::image::DrainEnd::Failed(f) => (RelayEnd::Failed(f), 0),
            super::image::DrainEnd::Incomplete => (RelayEnd::DrainIncomplete, 0),
        };
        settle(&pool, &memory, &req, &source, ty, true, end, size, keep).await;
    }
}

fn source(index: usize, url: Url) -> Source {
    let host = super::limits::host_key(&url);
    Source {
        index,
        url,
        host,
        endpoint: None,
    }
}
