//! Fetching and relaying blobs (, "The CID check",
//! "Streaming", "A whole response", "A range response (video)",
//! "Type allowlist", "Backpressure"; L46, L47).
//!
//! **Sources, in order:** the author's PDS (`com.atproto.sync.getBlob` at
//! the `#atproto_pds` of the DID document: fresh, else cached, else the one
//! stored with a snapshot), then each `[media] sources` template with
//! `{did}` and `{cid}`. Every request goes through the SSRF-hardened client
//! ([`HttpClient::for_media`]): https only, no redirects, HTTP/1.1 only,
//! 30 s to connect and to the answer's first byte, 30 s between any two
//! body bytes (a stall).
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

use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::Response;
use futures_util::future::BoxFuture;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tokio::sync::mpsc;
use tokio::time::Instant;
use url::Url;

use super::gate::{refusal, set_headers};
use super::kind::{HEAD_BYTES, MediaType};
use super::{MediaRequest, Serve};
use crate::clients::did::DidResolver;
use crate::clients::http::{FetchError, HttpClient};
use crate::config::MediaConfig;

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
            Self::Gone => StatusCode::GONE,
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

/// The fetcher's shared parts.
pub(crate) struct Inner {
    pub(crate) pool: PgPool,
    pub(crate) http: HttpClient,
    pub(crate) resolver: Arc<DidResolver>,
    pub(crate) cfg: MediaConfig,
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
    /// PDSes with `resolver`.
    pub fn new(
        pool: PgPool,
        http: &HttpClient,
        resolver: Arc<DidResolver>,
        cfg: MediaConfig,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                pool,
                http: http.for_media(),
                resolver,
                cfg,
            }),
        }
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
fn relay_body(rx: mpsc::Receiver<Msg>) -> Body {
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
    /// Aborted for a source failure.
    Failed(Failure),
    /// The client stopped taking bytes or went away.
    ClientGone,
}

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
        }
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

    /// Send what is not withheld.
    async fn flush(&mut self, tx: &mpsc::Sender<Msg>, hold: usize) -> Result<(), RelayEnd> {
        if self.pending.len() <= hold {
            return Ok(());
        }
        let n = self.pending.len() - hold;
        let out = Bytes::copy_from_slice(&self.pending[..n]);
        self.pending.drain(..n);
        match tokio::time::timeout(WRITE_PROGRESS, tx.send(Msg::Data(out))).await {
            Ok(Ok(())) => Ok(()),
            _ => Err(RelayEnd::ClientGone),
        }
    }

    /// Run to the end of the source's body (or a failure, or the client
    /// leaving).
    pub(crate) async fn run(mut self, tx: mpsc::Sender<Msg>) -> RelayEnd {
        let hold = if self.checked { TAIL } else { 0 };
        if self.over() {
            return RelayEnd::Failed(Failure::Cap);
        }
        loop {
            if let Err(end) = self.flush(&tx, hold).await {
                return end;
            }
            if self.cut && self.expect.is_some_and(|n| self.received >= n) {
                break;
            }
            match next_chunk(&mut self.resp, STALL).await {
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
                return RelayEnd::Failed(Failure::Mismatch);
            }
        }
        if let Err(end) = self.flush(&tx, 0).await {
            return end;
        }
        let _ = tx.send(Msg::Done).await;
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
                if let Some(mut url) = doc
                    .pds_endpoint()
                    .and_then(|p| p.join("/xrpc/com.atproto.sync.getBlob").ok())
                {
                    url.query_pairs_mut()
                        .append_pair("did", &req.did)
                        .append_pair("cid", &cid);
                    out.push(source(0, url));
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

    /// Answer a gated request.
    pub(crate) async fn serve(self: Arc<Self>, req: MediaRequest) -> Response {
        let sources = self.sources(&req).await;
        let known_image = req.declared.declares_image();
        let span = req
            .range
            .as_deref()
            .and_then(Span::parse)
            .filter(|_| !known_image);
        let mut worst: Option<Failure> = None;
        for s in &sources {
            let r = match span {
                Some(sp) => self.try_range(&req, s, sp).await,
                None => self.try_whole(&req, s).await,
            };
            match r {
                Ok(resp) => return resp,
                Err(f) => worst = worst.max(Some(f)),
            }
        }
        worst.unwrap_or(Failure::Unavailable).refusal()
    }

    async fn open(
        &self,
        req: &MediaRequest,
        s: &Source,
        range: Option<&str>,
    ) -> Result<reqwest::Response, Failure> {
        let mut h = reqwest::header::HeaderMap::new();
        if let Some(r) = range.and_then(|r| reqwest::header::HeaderValue::from_str(r).ok()) {
            h.insert(reqwest::header::RANGE, r);
        }
        self.http
            .open(&s.url, h, FIRST_BYTE)
            .await
            .map_err(|e| fetch_failed(req, s, &e))
    }

    /// A whole request to `s`.
    async fn try_whole(&self, req: &MediaRequest, s: &Source) -> Result<Response, Failure> {
        let resp = self.open(req, s, None).await?;
        if resp.status().as_u16() != 200 {
            return Err(status_failure(resp.status().as_u16()));
        }
        self.whole_from(req, s, resp).await
    }

    /// A checked whole response from an open `200`: its head chooses the
    /// path.
    async fn whole_from(
        &self,
        req: &MediaRequest,
        s: &Source,
        mut resp: reqwest::Response,
    ) -> Result<Response, Failure> {
        let expect = declared_length(&resp);
        let (head, ended) = read_head(&mut resp).await?;
        let ty = head_type(&head).ok_or(Failure::Type)?;
        if ty.is_image() || req.declared.declares_image() {
            return self.image(req, s, resp, expect, head, ended).await;
        }
        let cap = self.cfg.max_video_bytes;
        if expect.is_some_and(|n| n > cap) {
            return Err(Failure::Cap);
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
            out,
            Relay::new(resp, head, cap, expect, true, *req.cid.digest()),
        ))
    }

    /// Spawn `relay` feeding `out`'s body.
    fn start_relay(
        &self,
        req: &MediaRequest,
        s: &Source,
        mut out: Response,
        relay: Relay,
    ) -> Response {
        let (tx, rx) = mpsc::channel(1);
        *out.body_mut() = relay_body(rx);
        let req = req.clone();
        let s = s.clone();
        tokio::spawn(async move {
            match relay.run(tx).await {
                RelayEnd::Failed(Failure::Mismatch) => log_mismatch(&req, &s),
                RelayEnd::Failed(f) => {
                    tracing::info!(
                        event = "media_relay_aborted",
                        source = s.index,
                        failure = f.column()
                    );
                }
                RelayEnd::ClientGone => {
                    tracing::info!(event = "media_client_gone", source = s.index)
                }
                RelayEnd::Complete => {}
            }
        });
        out
    }

    /// The image path: the whole blob, checked before any byte is sent.
    async fn image(
        &self,
        req: &MediaRequest,
        s: &Source,
        mut resp: reqwest::Response,
        expect: Option<u64>,
        head: Vec<u8>,
        ended: bool,
    ) -> Result<Response, Failure> {
        let ty = head_type(&head).ok_or(Failure::Type)?;
        let cap = self.cfg.max_image_bytes;
        if expect.is_some_and(|n| n > cap) {
            return Err(Failure::Cap);
        }
        let mut hasher = Sha256::new();
        hasher.update(&head);
        let mut copy = head;
        let over = |n: u64| n > cap || expect.is_some_and(|e| n > e);
        if over(copy.len() as u64) {
            return Err(Failure::Cap);
        }
        if !ended {
            while let Some(c) = next_chunk(&mut resp, STALL).await? {
                if over((copy.len() + c.len()) as u64) {
                    return Err(Failure::Cap);
                }
                hasher.update(&c);
                copy.extend_from_slice(&c);
            }
        }
        drop(resp);
        if expect.is_some_and(|n| (copy.len() as u64) < n) {
            return Err(Failure::Unavailable);
        }
        let got: [u8; 32] = hasher.finalize().into();
        if &got != req.cid.digest() {
            log_mismatch(req, s);
            return Err(Failure::Mismatch);
        }
        let mut out = Response::new(Body::from(copy));
        set_headers(out.headers_mut(), ty, req.path, &req.cid);
        Ok(out)
    }

    /// A range request to `s` (module docs).
    async fn try_range(
        &self,
        req: &MediaRequest,
        s: &Source,
        span: Span,
    ) -> Result<Response, Failure> {
        let open_ended = span == Span::From(0, None);
        let head_range = if open_ended {
            span.header()
        } else {
            format!("bytes=0-{}", HEAD_BYTES - 1)
        };
        let mut resp = self.open(req, s, Some(&head_range)).await?;
        match resp.status().as_u16() {
            // The source ignores `Range`: a checked whole response from it.
            200 => return self.whole_from(req, s, resp).await,
            206 => {}
            other => return Err(status_failure(other)),
        }
        let cr = content_range(&resp).ok_or(Failure::Unavailable)?;
        let total = cr.total.ok_or(Failure::Unavailable)?;
        if cr.start != 0 {
            return Err(Failure::Unavailable);
        }
        let (head, _) = read_head(&mut resp).await?;
        if (head.len() as u64) < total.min(HEAD_BYTES as u64) {
            return Err(Failure::Unavailable);
        }
        let ty = head_type(&head).ok_or(Failure::Type)?;
        if ty.is_image() {
            // An image is never answered with a range: one whole request
            // to the same source, whose own head chooses the path again.
            drop(resp);
            return self.try_whole(req, s).await;
        }
        let cap = self.cfg.max_video_bytes;
        if total > cap {
            return Err(Failure::Cap);
        }
        if open_ended {
            // The request's own answer: it must be the full span.
            if cr.end + 1 != total {
                return Err(Failure::Unavailable);
            }
            return Ok(self.full_span(req, s, ty, total, resp, head));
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
            200 if covering => self.whole_from(req, s, resp).await,
            206 => {
                let cr = content_range(&resp).ok_or(Failure::Unavailable)?;
                if cr.total != Some(total) {
                    return Err(Failure::Unavailable);
                }
                if covering {
                    if cr.start != 0 || cr.end + 1 != total {
                        return Err(Failure::Unavailable);
                    }
                    let (head, _) = read_head(&mut resp).await?;
                    if head_type(&head) != Some(ty) {
                        return Err(Failure::Unavailable);
                    }
                    return Ok(self.full_span(req, s, ty, total, resp, head));
                }
                let (first, last) = span.bounds(total);
                if cr.start != first || cr.end > last {
                    return Err(Failure::Unavailable);
                }
                Ok(self.partial(req, s, ty, total, cr, resp))
            }
            other => Err(status_failure(other)),
        }
    }

    /// A full-span `206`, relayed and checked like a whole response.
    fn full_span(
        &self,
        req: &MediaRequest,
        s: &Source,
        ty: MediaType,
        total: u64,
        resp: reqwest::Response,
        head: Vec<u8>,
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
        .cut_at_span();
        self.start_relay(req, s, out, relay)
    }

    /// A partial `206`, relayed unchecked and cut off at its span.
    fn partial(
        &self,
        req: &MediaRequest,
        s: &Source,
        ty: MediaType,
        total: u64,
        cr: ContentRange,
        resp: reqwest::Response,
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
        .cut_at_span();
        self.start_relay(req, s, out, relay)
    }
}

fn source(index: usize, url: Url) -> Source {
    let host = match (url.host_str(), url.port()) {
        (Some(h), Some(p)) => format!("{h}:{p}"),
        (Some(h), None) => h.to_owned(),
        _ => String::new(),
    };
    Source { index, url, host }
}
