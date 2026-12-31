//! The blob divert's outside calls: each blob downloaded from the author's
//! PDS and streamed to the divert service
//! (`com.atproto.unspecced.reportBlob?did=&uri=`, HTTP Basic
//! `admin:<password>`), as Ozone's diverter does.
//!
//! - **Download**: `com.atproto.sync.getBlob` through the media client (its
//!   address rules, following a redirect to where the PDS keeps its blobs), a [`GET_BLOB_HEADERS`] headers timeout and a
//!   [`GET_BLOB_IDLE`] idle timer between chunks, capped at `max_bytes`,
//!   the bytes hashed as they arrive. Nothing is buffered whole or written
//!   anywhere.
//! - **Upload**: the chunks are passed on one behind, and the last is sent
//!   only once the whole blob's CID matches, so a CID mismatch, an overrun
//!   or a download error mid-stream aborts the upload before the service
//!   has the whole blob. The answer's headers get [`UPLOAD_HEADERS`] from
//!   the request body's last byte; its body is read under a
//!   [`UPLOAD_ANSWER_IDLE`] idle timer. Both body timers are idle timers,
//!   so a large blob that keeps arriving is never cut off.
//! - **Retries**: each blob's download-and-upload is one unit, run up to
//!   [`ATTEMPTS`] times ([`BACKOFF`] apart), retried exactly when Ozone's
//!   `retryHttp` would retry it ([`Attempt::retry`]).
//! - **Outcome**: each attempt is classified ([`Attempt`], the upload's
//!   answer by the divert's own classifier); a blob is uploaded
//!   when an attempt answered `200`, definitely refused only when every
//!   attempt was a definite refusal, and `unknown` otherwise ([`BlobEnd`]).

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Bytes;
use base64::Engine as _;
use reqwest::header::{AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, HeaderMap, HeaderValue};
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, watch};
use url::Url;
use zeroize::Zeroizing;

use crate::clients::did::{DidResolver, Freshness};
use crate::clients::http::{Answer, FetchError, HttpClient};
use crate::clients::pds::{PushOutcome, divert_upload_outcome};
use crate::communication::send::RETRY_STATUSES;
use crate::config::BlobDivertConfig;

/// The upload method's path on the divert service.
pub const REPORT_BLOB: &str = "/xrpc/com.atproto.unspecced.reportBlob";
/// `getBlob`'s headers timeout.
pub const GET_BLOB_HEADERS: Duration = Duration::from_secs(30);
/// The longest wait between two chunks of `getBlob`'s body.
pub const GET_BLOB_IDLE: Duration = Duration::from_secs(120);
/// The upload's headers timeout, from the request body's last byte.
pub const UPLOAD_HEADERS: Duration = Duration::from_secs(420);
/// The longest wait between two chunks of the upload's answer.
pub const UPLOAD_ANSWER_IDLE: Duration = Duration::from_secs(10);
/// The largest upload answer read.
pub const UPLOAD_ANSWER_MAX: usize = 64 * 1024;
/// Attempts per blob in all (the first and three retries).
pub const ATTEMPTS: usize = 4;
/// The pauses before the second, third and fourth attempt.
pub const BACKOFF: [Duration; 3] = [
    Duration::from_millis(100),
    Duration::from_millis(200),
    Duration::from_millis(400),
];

/// One attempt's class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attempt {
    /// The service answered `200` and its body was read.
    pub uploaded: bool,
    /// Ozone's `retryHttp` would run the unit again.
    pub retry: bool,
    /// The service may hold the blob (not a definite refusal).
    pub may_have_applied: bool,
    /// What happened, for the logs (never content).
    pub why: String,
}

impl Attempt {
    fn refused(retry: bool, why: impl Into<String>) -> Self {
        Self {
            uploaded: false,
            retry,
            may_have_applied: false,
            why: why.into(),
        }
    }
}

/// Whether Ozone retries an answer of `status` (one in its transient set,
/// or one outside 400–599 other than `200`, which it turns into a `502`).
pub fn retried_status(status: u16) -> bool {
    RETRY_STATUSES.contains(&status) || !(400..=599).contains(&status)
}

/// An attempt that opened no upload: `getBlob` failed before its answer's
/// headers (retried), answered other than `200` (retried by status), or
/// declared a length over the cap (not retried). Each is a definite
/// refusal.
pub fn download_attempt(
    result: &Result<(u16, Option<u64>), FetchError>,
    max_bytes: u64,
) -> Attempt {
    match result {
        Err(e) => Attempt::refused(true, format!("getBlob: {e}")),
        Ok((status, _)) if *status != 200 => {
            Attempt::refused(retried_status(*status), format!("getBlob: status {status}"))
        }
        Ok((_, Some(n))) if *n > max_bytes => {
            Attempt::refused(false, format!("getBlob: {n} bytes over the cap"))
        }
        Ok(_) => Attempt::refused(false, "getBlob: no failure"),
    }
}

/// An attempt that opened an upload. `aborted`: the download failed and
/// aborted the upload before the service had the whole blob (the held-back
/// last chunk), so an upload error is a definite refusal (retried); an
/// answer the upload gave is classified as it is.
pub fn upload_attempt(answer: Result<Answer, FetchError>, aborted: Option<&str>) -> Attempt {
    if let (Err(e), Some(why)) = (&answer, aborted) {
        return Attempt::refused(true, format!("download aborted ({why}); upload: {e}"));
    }
    let retry = match &answer {
        Ok(a) => a.status != 200 && retried_status(a.status),
        // The upload's headers timeout ("may have succeeded") and a failure
        // reading its answer are not retried; a connect error, an error
        // after sending and a redirect are.
        Err(FetchError::Timeout | FetchError::Body | FetchError::TooLarge(_)) => false,
        Err(_) => true,
    };
    let why = match &answer {
        Ok(a) => format!("upload: status {}", a.status),
        Err(e) => format!("upload: {e}"),
    };
    match divert_upload_outcome(answer) {
        PushOutcome::Success => Attempt {
            uploaded: true,
            retry: false,
            may_have_applied: true,
            why,
        },
        PushOutcome::MayHaveApplied(_) | PushOutcome::RateLimited { .. } => Attempt {
            uploaded: false,
            retry,
            may_have_applied: true,
            why,
        },
        PushOutcome::Unreachable(_) | PushOutcome::Failure(_) => Attempt::refused(retry, why),
    }
}

/// How one blob ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlobEnd {
    /// An attempt answered `200`.
    Uploaded,
    /// Every attempt was a definite refusal.
    Refused,
    /// Not uploaded, and some attempt may have reached the service.
    Unknown,
}

/// A blob's end from its attempts.
pub fn blob_end(attempts: &[Attempt]) -> BlobEnd {
    if attempts.iter().any(|a| a.uploaded) {
        BlobEnd::Uploaded
    } else if attempts.iter().any(|a| a.may_have_applied) {
        BlobEnd::Unknown
    } else {
        BlobEnd::Refused
    }
}

/// One blob's divert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobResult {
    /// Its CID.
    pub cid: String,
    /// How it ended.
    pub end: BlobEnd,
    /// Its attempts.
    pub attempts: Vec<Attempt>,
}

/// A boxed future, for the object-safe [`Diverter`].
pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The divert's outside side, as the event path holds it (tests script
/// it).
pub trait Diverter: Send + Sync + std::fmt::Debug {
    /// The divert service's origin (`meta.divertService`, the intent's
    /// host).
    fn origin(&self) -> String;

    /// The author's PDS, resolved fresh; `None` when the DID or its PDS
    /// does not resolve.
    fn resolve_pds<'a>(&'a self, did: &'a str) -> BoxFut<'a, Option<Url>>;

    /// Divert one blob of the record `uri` by `did`, with every retry.
    fn divert_blob<'a>(
        &'a self,
        pds: &'a Url,
        did: &'a str,
        uri: &'a str,
        cid: &'a str,
    ) -> BoxFut<'a, BlobResult>;
}

/// The diverter over HTTP.
pub struct HttpDiverter {
    media: HttpClient,
    upload: HttpClient,
    resolver: DidResolver,
    url: Url,
    origin: String,
    password: Zeroizing<String>,
    max_bytes: u64,
}

/// Never the password.
impl std::fmt::Debug for HttpDiverter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpDiverter")
            .field("origin", &self.origin)
            .field("max_bytes", &self.max_bytes)
            .finish_non_exhaustive()
    }
}

impl HttpDiverter {
    /// A diverter to `config`'s service with `password`: downloads through
    /// `http`'s media client, uploads through `http`, and resolves PDSes
    /// with `resolver`.
    ///
    /// # Errors
    ///
    /// `config.url` does not parse as a URL.
    pub fn new(
        config: &BlobDivertConfig,
        password: Zeroizing<String>,
        http: &HttpClient,
        resolver: DidResolver,
    ) -> Result<Self, url::ParseError> {
        let url = Url::parse(config.url.as_str())?;
        let origin = format!("{}://{}", config.url.scheme(), config.url.authority());
        Ok(Self {
            media: http.for_media(),
            upload: http.clone(),
            resolver,
            url,
            origin,
            password,
            max_bytes: config.max_bytes,
        })
    }

    fn upload_url(&self, did: &str, uri: &str) -> Url {
        let mut u = self.url.clone();
        u.set_path(REPORT_BLOB);
        u.query_pairs_mut()
            .clear()
            .append_pair("did", did)
            .append_pair("uri", uri);
        u
    }

    fn get_blob_url(pds: &Url, did: &str, cid: &str) -> Url {
        let mut u = pds.clone();
        u.set_path("/xrpc/com.atproto.sync.getBlob");
        u.query_pairs_mut()
            .clear()
            .append_pair("did", did)
            .append_pair("cid", cid);
        u
    }

    fn basic(&self) -> Option<HeaderValue> {
        let token = base64::engine::general_purpose::STANDARD
            .encode(format!("admin:{}", self.password.as_str()));
        let mut v = HeaderValue::from_str(&format!("Basic {token}")).ok()?;
        v.set_sensitive(true);
        Some(v)
    }

    /// One attempt: download and upload as one unit.
    async fn attempt(
        &self,
        pds: &Url,
        did: &str,
        uri: &str,
        digest: [u8; 32],
        cid: &str,
    ) -> Attempt {
        let opened = self
            .media
            .open_following(&Self::get_blob_url(pds, did, cid), None, GET_BLOB_HEADERS)
            .await;
        // Object storage's 400 is about the redirect's signature, which the
        // next attempt asks for anew.
        if let Ok(o) = &opened
            && o.redirected
            && o.response.status().as_u16() == 400
        {
            return Attempt::refused(true, "getBlob: status 400 after a redirect".to_owned());
        }
        let opened = opened.map(|o| o.response);
        let resp = match opened {
            Ok(r)
                if r.status().as_u16() == 200
                    && r.content_length().is_none_or(|n| n <= self.max_bytes) =>
            {
                r
            }
            Ok(r) => {
                return download_attempt(
                    &Ok((r.status().as_u16(), r.content_length())),
                    self.max_bytes,
                );
            }
            Err(e) => return download_attempt(&Err(e), self.max_bytes),
        };
        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .cloned()
            .unwrap_or_else(|| HeaderValue::from_static("application/octet-stream"));
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, content_type);
        if let Some(auth) = self.basic() {
            headers.insert(AUTHORIZATION, auth);
        }
        headers.remove(CONTENT_LENGTH);

        let (tx, rx) = mpsc::channel(1);
        let (sent_tx, mut sent_rx) = watch::channel(false);
        let aborted = Arc::new(std::sync::Mutex::new(None::<String>));
        let body = reqwest::Body::wrap(ChannelBody { rx, sent: sent_tx });
        let pump = pump(resp, tx, digest, self.max_bytes, aborted.clone());
        let url = self.upload_url(did, uri);
        let upload = async {
            let send = self.upload.post_stream(&url, headers, body);
            let headers_timer = async {
                let _ = sent_rx.wait_for(|s| *s).await;
                tokio::time::sleep(UPLOAD_HEADERS).await;
            };
            let resp = tokio::select! {
                r = send => r,
                () = headers_timer => Err(FetchError::Timeout),
            }?;
            read_answer(resp).await
        };
        tokio::pin!(pump, upload);
        let mut pumped = false;
        let answer = loop {
            tokio::select! {
                () = &mut pump, if !pumped => pumped = true,
                a = &mut upload => break a,
            }
        };
        let why = aborted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        upload_attempt(answer, why.as_deref())
    }
}

/// The upload's answer: its status and headers, and its body read under
/// the idle timer and the cap.
async fn read_answer(mut resp: reqwest::Response) -> Result<Answer, FetchError> {
    let status = resp.status().as_u16();
    let headers = std::mem::take(resp.headers_mut());
    let mut body = Vec::new();
    loop {
        match tokio::time::timeout(UPLOAD_ANSWER_IDLE, HttpClient::chunk(&mut resp)).await {
            Err(_) => return Err(FetchError::Timeout),
            Ok(Err(e)) => return Err(e),
            Ok(Ok(None)) => break,
            Ok(Ok(Some(c))) => {
                if body.len() + c.len() > UPLOAD_ANSWER_MAX {
                    return Err(FetchError::TooLarge(UPLOAD_ANSWER_MAX));
                }
                body.extend_from_slice(&c);
            }
        }
    }
    Ok(Answer {
        status,
        headers,
        body,
    })
}

/// Why the download aborted the upload.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{0}")]
pub struct PumpError(String);

/// Read `resp`'s body into `tx`, one chunk behind, the last only once the
/// bytes hash to `digest`. A failure is noted in `aborted` and sent as an
/// error, which ends the upload's request body without its last chunk. An
/// upload that has ended (its body dropped) ends the read.
async fn pump(
    mut resp: reqwest::Response,
    tx: mpsc::Sender<Result<Bytes, PumpError>>,
    digest: [u8; 32],
    max_bytes: u64,
    aborted: Arc<std::sync::Mutex<Option<String>>>,
) {
    let fail = |why: &str| {
        *aborted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(why.to_owned());
        why.to_owned()
    };
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    let mut held: Option<Bytes> = None;
    loop {
        let chunk = match tokio::time::timeout(GET_BLOB_IDLE, HttpClient::chunk(&mut resp)).await {
            Err(_) => {
                let _ = tx
                    .send(Err(PumpError(fail("getBlob body idle timeout"))))
                    .await;
                return;
            }
            Ok(Err(e)) => {
                let _ = tx
                    .send(Err(PumpError(fail(&format!("getBlob body: {e}")))))
                    .await;
                return;
            }
            Ok(Ok(None)) => break,
            Ok(Ok(Some(c))) => c,
        };
        total = total.saturating_add(chunk.len() as u64);
        if total > max_bytes {
            let _ = tx
                .send(Err(PumpError(fail("getBlob body over the cap"))))
                .await;
            return;
        }
        hasher.update(&chunk);
        if let Some(prev) = held.replace(chunk)
            && tx.send(Ok(prev)).await.is_err()
        {
            return;
        }
    }
    let got: [u8; 32] = hasher.finalize().into();
    if got != digest {
        let _ = tx
            .send(Err(PumpError(fail(
                "the blob's bytes do not match its CID",
            ))))
            .await;
        return;
    }
    if let Some(last) = held {
        let _ = tx.send(Ok(last)).await;
    }
}

/// The upload's request body: the chunks [`pump`] passes on, ending when
/// it drops its sender (and marking `sent` then, which starts the headers
/// timer).
struct ChannelBody {
    rx: mpsc::Receiver<Result<Bytes, PumpError>>,
    sent: watch::Sender<bool>,
}

impl http_body::Body for ChannelBody {
    type Data = Bytes;
    type Error = PumpError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, PumpError>>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(Ok(b))) => Poll::Ready(Some(Ok(http_body::Frame::data(b)))),
            Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(e))),
            Poll::Ready(None) => {
                self.sent.send_replace(true);
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Diverter for HttpDiverter {
    fn origin(&self) -> String {
        self.origin.clone()
    }

    fn resolve_pds<'a>(&'a self, did: &'a str) -> BoxFut<'a, Option<Url>> {
        Box::pin(async move {
            match self.resolver.resolve(did, Freshness::Fresh).await {
                Ok(doc) => doc.pds_endpoint(),
                Err(e) => {
                    tracing::warn!(event = "did_resolution_failed", did, error = %e);
                    None
                }
            }
        })
    }

    fn divert_blob<'a>(
        &'a self,
        pds: &'a Url,
        did: &'a str,
        uri: &'a str,
        cid: &'a str,
    ) -> BoxFut<'a, BlobResult> {
        Box::pin(async move {
            let mut attempts = Vec::new();
            let Ok(parsed) = crate::model::cid::BlobCid::parse(cid) else {
                attempts.push(Attempt::refused(false, "not a blob CID"));
                return BlobResult {
                    cid: cid.to_owned(),
                    end: BlobEnd::Refused,
                    attempts,
                };
            };
            let digest = *parsed.digest();
            for n in 0..ATTEMPTS {
                if n > 0 {
                    tokio::time::sleep(BACKOFF[n - 1]).await;
                }
                let a = self.attempt(pds, did, uri, digest, cid).await;
                let (done, retry) = (a.uploaded, a.retry);
                attempts.push(a);
                if done || !retry {
                    break;
                }
            }
            BlobResult {
                cid: cid.to_owned(),
                end: blob_end(&attempts),
                attempts,
            }
        })
    }
}

/// A scripted diverter for tests: each blob's end, and whether the PDS
/// resolves. It records every blob it was asked to divert.
#[cfg(test)]
#[derive(Debug, Default)]
pub struct FakeDiverter {
    /// Each CID's end; a CID not listed is uploaded.
    pub ends: std::collections::HashMap<String, BlobEnd>,
    /// The author's PDS does not resolve.
    pub unresolvable: bool,
    /// The CIDs asked for, in order.
    pub asked: std::sync::Mutex<Vec<String>>,
    /// Held until released, when set (a divert in flight).
    pub hold: Option<Arc<tokio::sync::Notify>>,
}

#[cfg(test)]
impl Diverter for FakeDiverter {
    fn origin(&self) -> String {
        "https://divert.example".to_owned()
    }

    fn resolve_pds<'a>(&'a self, _did: &'a str) -> BoxFut<'a, Option<Url>> {
        Box::pin(async move {
            (!self.unresolvable).then(|| Url::parse("https://pds.example").expect("a URL"))
        })
    }

    fn divert_blob<'a>(
        &'a self,
        _pds: &'a Url,
        _did: &'a str,
        _uri: &'a str,
        cid: &'a str,
    ) -> BoxFut<'a, BlobResult> {
        Box::pin(async move {
            self.asked
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(cid.to_owned());
            if let Some(h) = &self.hold {
                h.notified().await;
            }
            let end = self.ends.get(cid).copied().unwrap_or(BlobEnd::Uploaded);
            BlobResult {
                cid: cid.to_owned(),
                end,
                attempts: vec![Attempt {
                    uploaded: end == BlobEnd::Uploaded,
                    retry: false,
                    may_have_applied: end != BlobEnd::Refused,
                    why: "scripted".to_owned(),
                }],
            }
        })
    }
}

#[cfg(test)]
mod tests;
