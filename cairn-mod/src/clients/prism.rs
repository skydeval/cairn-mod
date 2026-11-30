//! The prism clients: the shared base every E1, E5 and E6
//! call goes through. The methods themselves build on [`PrismClient::query`]:
//! [`e1`] (`getMemberships`, the scope and membership source), [`e5`]
//! (`getRecordVersions`, the index source, and `listKryphocronPosts`) and [`e6`]
//! (`getRestoreStates`, the restore signal), each answer checked against the
//! committed `tools.cairn.appview.*` lexicons ([`crate::clients::lexicon`]).
//!
//! **Two labelers.** Every call is the public labeler's, with
//! one exception: `getRestoreStates` for `tools.kryphocron.*` subjects goes
//! through the kryphocron twin's client ([`PrismClient::kryphocron_labeler`]),
//! signed as the kryphocron twin and drawing on its own bucket, which may
//! call no other method.
//!
//! **Trust.** The base URL is the `#bsky_appview` endpoint of the
//! configured `[prism] did`'s DID document (either id form), resolved through
//! the 5-minute DID cache on every call. If `[prism] url` is set it must
//! equal that endpoint after normalization; a mismatch, or a document that
//! cannot be resolved or has no such endpoint, is a failed read, never an
//! exit. A mismatch is logged as `event = "prism_endpoint_mismatch"` and
//! kept as a flag for the UI status header. Calls are https only through the
//! hardened client, never follow a redirect, and are capped (1 MiB for E1
//! and the listing, 16 MiB for E5 versions).
//!
//! **Auth.** Each call carries a fresh service JWT: the labeler `iss`, `aud`
//! prism's bare DID, `lxm` the method's NSID, 60 s.
//!
//! **Rate limit.** One client-side token bucket for every prism
//! call: 15 tokens a second, a burst of 60. [`CallClass::Interactive`] calls
//! take a token at once when one is free and otherwise wait up to 2 s;
//! [`CallClass::Background`] calls take one only while at least
//! [`BACKGROUND_RESERVE`] remain, and otherwise wait ([`CallClass::BackgroundNow`],
//! the scheduler's, does not wait: no token at once is no call); the scope watcher and
//! the probe ([`CallClass::Exempt`]) take tokens like interactive calls. A
//! `429` from prism is a failed read of that call and pauses the bucket for
//! its `Retry-After` (at most 60 s), or 5 s without one.

pub mod e1;
pub mod e5;
pub mod e6;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use tokio::time::Instant;
use url::Url;

use super::did::{DidResolver, Freshness};
use super::http::{Answer, FetchError, HttpClient, Limits};
use crate::auth::outbound::ServiceSigner;
use crate::config::{NormalizedUrl, normalize_url};

/// Tokens added per second.
pub const RATE_PER_SEC: f64 = 15.0;
/// The bucket's size.
pub const BURST: f64 = 60.0;
/// Background calls take a token only while at least this many remain.
pub const BACKGROUND_RESERVE: f64 = 20.0;
/// How long an interactive call waits for a token.
pub const INTERACTIVE_WAIT: Duration = Duration::from_secs(2);
/// The pause after a `429` without `Retry-After`.
pub const DEFAULT_PAUSE: Duration = Duration::from_secs(5);
/// The longest pause a `Retry-After` can set.
pub const MAX_PAUSE: Duration = Duration::from_secs(60);

/// The body cap of E1 and the E5 listing.
pub const SMALL_CAP: usize = 1024 * 1024;
/// The body cap of E5 versions.
pub const VERSIONS_CAP: usize = 16 * 1024 * 1024;

/// Which share of the bucket a call draws on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallClass {
    /// Report intake, moderator events and their captures, reveal-time
    /// fetches, pages a moderator opened.
    Interactive,
    /// Worker retries, re-reads, refreshes.
    Background,
    /// The scope watcher and the E5 probe: like interactive, never held back
    /// by the reserve.
    Exempt,
    /// The scheduler: the background reserve
    /// rule, but never waiting. With no token at once the call is not sent
    /// ([`BucketBusy`]): a failed E5 read on neither failure clock, which
    /// rests on the PDS read.
    BackgroundNow,
}

#[derive(Debug)]
struct BucketState {
    tokens: f64,
    last: Instant,
    paused_until: Option<Instant>,
}

/// The client-side token bucket shared by every prism call.
#[derive(Debug)]
pub struct Bucket {
    state: Mutex<BucketState>,
}

/// No token within the interactive wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("no prism request token within the wait")]
pub struct BucketBusy;

impl Default for Bucket {
    fn default() -> Self {
        Self::new()
    }
}

impl Bucket {
    /// A full bucket.
    pub fn new() -> Self {
        Self {
            state: Mutex::new(BucketState {
                tokens: BURST,
                last: Instant::now(),
                paused_until: None,
            }),
        }
    }

    /// One attempt: the tokens left after taking one, or how long to wait.
    fn try_take(&self, class: CallClass) -> Result<f64, Duration> {
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(s.last).as_secs_f64();
        s.tokens = (s.tokens + elapsed * RATE_PER_SEC).min(BURST);
        s.last = now;
        if let Some(until) = s.paused_until {
            if now < until {
                return Err(until - now);
            }
            s.paused_until = None;
        }
        let needed = match class {
            CallClass::Interactive | CallClass::Exempt => 1.0,
            CallClass::Background | CallClass::BackgroundNow => BACKGROUND_RESERVE.max(1.0),
        };
        if s.tokens >= needed {
            s.tokens -= 1.0;
            Ok(s.tokens)
        } else {
            Err(Duration::from_secs_f64(
                ((needed - s.tokens) / RATE_PER_SEC).max(0.001),
            ))
        }
    }

    /// Take a token for a call of `class`; returns the tokens left.
    ///
    /// # Errors
    ///
    /// [`BucketBusy`] when an interactive or exempt call found none within
    /// [`INTERACTIVE_WAIT`], or a [`CallClass::BackgroundNow`] call none at
    /// once. A background call waits as long as it takes.
    pub async fn acquire(&self, class: CallClass) -> Result<f64, BucketBusy> {
        let deadline = match class {
            CallClass::Interactive | CallClass::Exempt => Some(Instant::now() + INTERACTIVE_WAIT),
            CallClass::BackgroundNow => Some(Instant::now()),
            CallClass::Background => None,
        };
        loop {
            let wait = match self.try_take(class) {
                Ok(left) => return Ok(left),
                Err(wait) => wait,
            };
            let wake = Instant::now() + wait;
            match deadline {
                Some(d) if wake > d => {
                    tokio::time::sleep_until(d).await;
                    return self.try_take(class).map_err(|_| BucketBusy);
                }
                _ => tokio::time::sleep_until(wake).await,
            }
        }
    }

    /// Pause the bucket for `for_` (a `429`); a pause never shortens one
    /// already running.
    pub fn pause(&self, for_: Duration) {
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let until = Instant::now() + for_.min(MAX_PAUSE);
        s.paused_until = Some(s.paused_until.map_or(until, |u| u.max(until)));
    }
}

/// The pause a `429` answer asks for: its `Retry-After` seconds, at most
/// [`MAX_PAUSE`], else [`DEFAULT_PAUSE`].
pub fn pause_for(answer: &Answer) -> Duration {
    answer
        .header("retry-after")
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map_or(DEFAULT_PAUSE, |s| Duration::from_secs(s).min(MAX_PAUSE))
}

/// A failed prism read. Every variant is a failed read for the caller's
/// path.
#[derive(Debug, thiserror::Error)]
pub enum PrismReadError {
    /// prism's DID document could not be resolved.
    #[error("prism's DID document cannot be resolved")]
    Unresolvable,
    /// The document has no usable `#bsky_appview` endpoint.
    #[error("prism's DID document has no #bsky_appview endpoint")]
    NoEndpoint,
    /// `[prism] url` differs from the document's endpoint.
    #[error("[prism] url does not match prism's #bsky_appview endpoint")]
    EndpointMismatch,
    /// No bucket token in time.
    #[error(transparent)]
    Busy(#[from] BucketBusy),
    /// The fetch failed (redirects included).
    #[error("prism read failed: {0}")]
    Fetch(#[from] FetchError),
    /// prism answered `429`; the bucket is paused.
    #[error("prism answered 429")]
    RateLimited,
    /// This client may not call the method (the kryphocron twin's client
    /// calls `getRestoreStates` only). Nothing was sent.
    #[error("this prism client may not call {0}")]
    NotAllowed(String),
}

/// The shared base of the prism clients.
#[derive(Debug)]
pub struct PrismClient {
    http: HttpClient,
    resolver: DidResolver,
    signer: ServiceSigner,
    prism_did: String,
    configured_url: Option<NormalizedUrl>,
    bucket: Arc<Bucket>,
    mismatch: AtomicBool,
    /// The one method this client may call, when restricted.
    only: Option<&'static str>,
}

impl PrismClient {
    /// The kryphocron twin's client: its own signer (`iss =
    /// <kryphocron DID>#atproto_labeler`, its own label key) and its own
    /// bucket of the same size and rules, and it may call
    /// `getRestoreStates` only; any other method is refused before anything
    /// is sent.
    pub fn kryphocron_labeler(
        http: HttpClient,
        resolver: DidResolver,
        signer: ServiceSigner,
        prism_did: &str,
        configured_url: Option<NormalizedUrl>,
    ) -> Self {
        Self {
            only: Some(e6::NSID),
            ..Self::new(http, resolver, signer, prism_did, configured_url)
        }
    }

    /// A client for `prism_did`, checking `configured_url` when set.
    pub fn new(
        http: HttpClient,
        resolver: DidResolver,
        signer: ServiceSigner,
        prism_did: &str,
        configured_url: Option<NormalizedUrl>,
    ) -> Self {
        Self {
            http,
            resolver,
            signer,
            prism_did: prism_did.to_owned(),
            configured_url,
            bucket: Arc::new(Bucket::new()),
            mismatch: AtomicBool::new(false),
            only: None,
        }
    }

    /// The shared bucket.
    pub fn bucket(&self) -> &Arc<Bucket> {
        &self.bucket
    }

    /// Whether the last endpoint resolution found `[prism] url` different
    /// from the document (for the UI status header).
    pub fn endpoint_mismatch(&self) -> bool {
        self.mismatch.load(Ordering::Relaxed)
    }

    /// prism's endpoint: the `#bsky_appview` of its DID document, checked
    /// against `[prism] url`.
    ///
    /// # Errors
    ///
    /// [`PrismReadError::Unresolvable`], [`PrismReadError::NoEndpoint`] or
    /// [`PrismReadError::EndpointMismatch`].
    pub async fn endpoint(&self) -> Result<Url, PrismReadError> {
        let doc = self
            .resolver
            .resolve(&self.prism_did, Freshness::Cached)
            .await
            .map_err(|_| PrismReadError::Unresolvable)?;
        let endpoint = doc.appview_endpoint().ok_or(PrismReadError::NoEndpoint)?;
        if let Some(configured) = &self.configured_url {
            let found = normalize_url(endpoint.as_str()).map_err(|_| PrismReadError::NoEndpoint)?;
            if &found != configured {
                self.mismatch.store(true, Ordering::Relaxed);
                tracing::warn!(
                    event = "prism_endpoint_mismatch",
                    configured = %configured,
                    document = %found,
                    "[prism] url differs from prism's #bsky_appview endpoint; the read failed"
                );
                return Err(PrismReadError::EndpointMismatch);
            }
        }
        self.mismatch.store(false, Ordering::Relaxed);
        Ok(endpoint)
    }

    /// `GET <endpoint>/xrpc/<nsid>?<params>` with service auth, under the
    /// bucket. Repeated keys are sent as repeated parameters (`dids=…`).
    /// Answers other than `429` are returned whatever their status; the
    /// method clients parse them.
    ///
    /// # Errors
    ///
    /// Any [`PrismReadError`].
    pub async fn query(
        &self,
        nsid: &str,
        params: &[(&str, &str)],
        class: CallClass,
        limits: Limits,
    ) -> Result<Answer, PrismReadError> {
        if self.only.is_some_and(|only| only != nsid) {
            return Err(PrismReadError::NotAllowed(nsid.to_owned()));
        }
        let endpoint = self.endpoint().await?;
        let mut url = endpoint
            .join(&format!("/xrpc/{nsid}"))
            .map_err(|_| PrismReadError::NoEndpoint)?;
        if !params.is_empty() {
            url.query_pairs_mut().extend_pairs(params);
        }
        self.bucket.acquire(class).await?;
        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&self.signer.bearer(&self.prism_did, nsid))
                .expect("a JWT is a valid header value"),
        );
        let answer = self.http.get(&url, headers, limits).await?;
        self.after(nsid, answer)
    }

    /// `POST <endpoint>/xrpc/<nsid>` with the JSON `body`, service auth and
    /// the bucket, as [`Self::query`] sends a `GET`: for a parameter that
    /// must not travel in a URL (an Umbrae post's URI).
    ///
    /// # Errors
    ///
    /// Any [`PrismReadError`].
    pub async fn procedure(
        &self,
        nsid: &str,
        body: &serde_json::Value,
        class: CallClass,
        limits: Limits,
    ) -> Result<Answer, PrismReadError> {
        if self.only.is_some_and(|only| only != nsid) {
            return Err(PrismReadError::NotAllowed(nsid.to_owned()));
        }
        let endpoint = self.endpoint().await?;
        let url = endpoint
            .join(&format!("/xrpc/{nsid}"))
            .map_err(|_| PrismReadError::NoEndpoint)?;
        self.bucket.acquire(class).await?;
        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&self.signer.bearer(&self.prism_did, nsid))
                .expect("a JWT is a valid header value"),
        );
        let answer = self.http.post_json(&url, headers, body, limits).await?;
        self.after(nsid, answer)
    }

    /// A `429` pauses the bucket and is a failed read; any other answer is
    /// returned.
    fn after(&self, nsid: &str, answer: Answer) -> Result<Answer, PrismReadError> {
        if answer.status == 429 {
            let pause = pause_for(&answer);
            self.bucket.pause(pause);
            tracing::warn!(
                event = "prism_rate_limited",
                lxm = nsid,
                pause_secs = pause.as_secs()
            );
            return Err(PrismReadError::RateLimited);
        }
        Ok(answer)
    }
}

/// Test helpers for the method clients.
#[cfg(test)]
pub(crate) mod test_support {
    use std::sync::Arc;

    use chrono::Utc;
    use url::Url;

    use super::PrismClient;
    use crate::auth::key::SigningKey;
    use crate::auth::outbound::ServiceSigner;
    use crate::clients::did::DidResolver;
    use crate::clients::http::{FetchPolicy, HttpClient};
    use crate::clock::ManualClock;
    use crate::testing::{Reply, StubServer};

    /// prism's DID in the tests.
    pub const PRISM: &str = "did:plc:prismzaaaaaaaaaaaaaaaaaa";

    /// The kryphocron twin's DID in the tests.
    pub const KRYPHOCRON: &str = "did:web:kryphocron.mod.example";

    /// [`stub_prism`] plus the kryphocron twin's client for the same stub
    /// (its own key and bucket, `getRestoreStates` only).
    pub async fn stub_prism_pair() -> (StubServer, Arc<PrismClient>, Arc<PrismClient>) {
        let (stub, public) = stub_prism().await;
        let clock = ManualClock::at(Utc::now());
        let http = HttpClient::with_policy(FetchPolicy {
            allow_http: true,
            allow_private: true,
        });
        let resolver = DidResolver::with(
            http.clone(),
            Url::parse(&stub.url()).unwrap(),
            Arc::new(clock.clone()),
        );
        let signer = ServiceSigner::new(
            KRYPHOCRON,
            Arc::new(SigningKey::from_bytes([0x43; 32])),
            Arc::new(clock),
        );
        let kryphocron = PrismClient::kryphocron_labeler(http, resolver, signer, PRISM, None);
        (stub, public, Arc::new(kryphocron))
    }

    /// A stub serving prism's DID document (endpoint: the stub) and a
    /// client for it; the caller scripts the methods.
    pub async fn stub_prism() -> (StubServer, Arc<PrismClient>) {
        let stub = StubServer::start().await;
        let clock = ManualClock::at(Utc::now());
        let http = HttpClient::with_policy(FetchPolicy {
            allow_http: true,
            allow_private: true,
        });
        let resolver = DidResolver::with(
            http.clone(),
            Url::parse(&stub.url()).unwrap(),
            Arc::new(clock.clone()),
        );
        stub.script(
            "GET",
            &format!("/{PRISM}"),
            [Reply::json(
                200,
                &serde_json::json!({
                    "id": PRISM,
                    "service": [{"id": "#bsky_appview", "type": "BskyAppView",
                                 "serviceEndpoint": stub.url()}]
                }),
            )],
        );
        let signer = ServiceSigner::new(
            "did:web:mod.example",
            Arc::new(SigningKey::from_bytes([0x42; 32])),
            Arc::new(clock),
        );
        let client = PrismClient::new(http, resolver, signer, PRISM, None);
        (stub, Arc::new(client))
    }
}

#[cfg(test)]
mod tests {
    use chrono::Utc;

    use super::*;
    use crate::auth::jwt;
    use crate::auth::key::SigningKey;
    use crate::clients::http::FetchPolicy;
    use crate::clock::ManualClock;
    use crate::testing::{Reply, StubServer};

    const PRISM: &str = "did:plc:prismzaaaaaaaaaaaaaaaaaa";
    const E1: &str = "tools.cairn.appview.getMemberships";
    const LIMITS: Limits = Limits {
        timeout: Duration::from_secs(5),
        max_bytes: SMALL_CAP,
    };

    async fn setup(configured: Option<&str>) -> (StubServer, PrismClient) {
        let stub = StubServer::start().await;
        let clock = ManualClock::at(Utc::now());
        let http = HttpClient::with_policy(FetchPolicy {
            allow_http: true,
            allow_private: true,
        });
        let resolver = DidResolver::with(
            http.clone(),
            Url::parse(&stub.url()).unwrap(),
            Arc::new(clock.clone()),
        );
        stub.script(
            "GET",
            "/did:plc:prismzaaaaaaaaaaaaaaaaaa",
            [Reply::json(
                200,
                &serde_json::json!({
                    "id": PRISM,
                    "service": [{"id": "#bsky_appview", "type": "BskyAppView",
                                 "serviceEndpoint": stub.url()}]
                }),
            )],
        );
        let signer = ServiceSigner::new(
            "did:web:mod.example",
            Arc::new(SigningKey::from_bytes([0x42; 32])),
            Arc::new(clock),
        );
        let configured = configured.map(|u| NormalizedUrl::parse(u).unwrap());
        (
            stub,
            PrismClient::new(http, resolver, signer, PRISM, configured),
        )
    }

    #[tokio::test]
    async fn a_call_carries_the_labeler_token_for_prism_and_the_method() {
        let (stub, prism) = setup(None).await;
        stub.script(
            "GET",
            &format!("/xrpc/{E1}"),
            [Reply::json(
                200,
                &serde_json::json!({"publicScope": "community"}),
            )],
        );
        let answer = prism
            .query(
                E1,
                &[
                    ("dids", "did:plc:azaaaaaaaaaaaaaaaaaaaaaa"),
                    ("dids", "did:plc:bzaaaaaaaaaaaaaaaaaaaaaa"),
                ],
                CallClass::Interactive,
                LIMITS,
            )
            .await
            .unwrap();
        assert_eq!(answer.status, 200);
        let req = &stub.requests_to(&format!("/xrpc/{E1}"))[0];
        assert_eq!(
            req.query.as_deref(),
            Some(
                "dids=did%3Aplc%3Aazaaaaaaaaaaaaaaaaaaaaaa&dids=did%3Aplc%3Abzaaaaaaaaaaaaaaaaaaaaaa"
            )
        );
        let bearer = req.headers["authorization"].to_str().unwrap();
        let token = jwt::parse(bearer.strip_prefix("Bearer ").unwrap()).unwrap();
        assert_eq!(token.claims.iss, "did:web:mod.example#atproto_labeler");
        assert_eq!(token.claims.aud, PRISM, "the bare prism DID");
        assert_eq!(token.claims.lxm, E1);
        assert_eq!(token.claims.exp - token.claims.iat, 60);
    }

    #[tokio::test]
    async fn an_endpoint_mismatch_is_a_failed_read_and_flagged() {
        let (stub, prism) = setup(Some("https://impostor.example")).await;
        stub.script("GET", &format!("/xrpc/{E1}"), [Reply::status(200)]);
        let err = prism
            .query(E1, &[], CallClass::Exempt, LIMITS)
            .await
            .unwrap_err();
        assert!(matches!(err, PrismReadError::EndpointMismatch), "{err}");
        assert!(prism.endpoint_mismatch());
        assert!(
            stub.requests_to(&format!("/xrpc/{E1}")).is_empty(),
            "nothing sent to an unchecked endpoint"
        );
    }

    #[tokio::test]
    async fn a_matching_configured_url_passes_and_clears_the_flag() {
        let (stub, prism) = setup(None).await;
        // The document's endpoint is the stub's URL; configure the same.
        let configured = NormalizedUrl::parse(&stub.url()).unwrap();
        let prism = PrismClient {
            configured_url: Some(configured),
            ..prism
        };
        prism.mismatch.store(true, Ordering::Relaxed);
        stub.script("GET", &format!("/xrpc/{E1}"), [Reply::status(200)]);
        prism
            .query(E1, &[], CallClass::Exempt, LIMITS)
            .await
            .unwrap();
        assert!(!prism.endpoint_mismatch());
    }

    #[tokio::test]
    async fn a_redirect_from_prism_is_a_failed_read() {
        let (stub, prism) = setup(None).await;
        stub.script(
            "GET",
            &format!("/xrpc/{E1}"),
            [Reply::status(307).header("location", "https://impostor.example/xrpc/x")],
        );
        let err = prism
            .query(E1, &[], CallClass::Exempt, LIMITS)
            .await
            .unwrap_err();
        assert!(
            matches!(err, PrismReadError::Fetch(FetchError::Redirect(307))),
            "{err}"
        );
    }

    #[tokio::test]
    async fn no_document_or_no_endpoint_is_a_failed_read() {
        let (stub, prism) = setup(None).await;
        stub.script(
            "GET",
            "/did:plc:prismzaaaaaaaaaaaaaaaaaa",
            [Reply::status(500)],
        );
        // The second setup script takes the first's place before any resolution.
        assert!(matches!(
            prism.endpoint().await.unwrap_err(),
            PrismReadError::Unresolvable
        ));
        stub.script(
            "GET",
            "/did:plc:prismzaaaaaaaaaaaaaaaaaa",
            [Reply::json(200, &serde_json::json!({"id": PRISM}))],
        );
        assert!(matches!(
            prism.endpoint().await.unwrap_err(),
            PrismReadError::NoEndpoint
        ));
    }

    #[test]
    fn retry_after_sets_the_pause_capped_at_60_s() {
        let answer = |h: Option<&str>| {
            let mut headers = HeaderMap::new();
            if let Some(v) = h {
                headers.insert("retry-after", HeaderValue::from_str(v).unwrap());
            }
            Answer {
                status: 429,
                headers,
                body: Vec::new(),
            }
        };
        assert_eq!(pause_for(&answer(Some("3"))), Duration::from_secs(3));
        assert_eq!(pause_for(&answer(Some("600"))), MAX_PAUSE);
        assert_eq!(pause_for(&answer(None)), DEFAULT_PAUSE);
        assert_eq!(
            pause_for(&answer(Some("Wed, 21 Oct 2026 07:28:00 GMT"))),
            DEFAULT_PAUSE
        );
    }

    #[tokio::test]
    async fn a_429_is_a_failed_read_and_pauses_the_bucket() {
        let (stub, prism) = setup(None).await;
        stub.script(
            "GET",
            &format!("/xrpc/{E1}"),
            [
                Reply::xrpc_error(429, "RateLimitExceeded", "slow down").header("retry-after", "1"),
                Reply::status(200),
            ],
        );
        let err = prism
            .query(E1, &[], CallClass::Exempt, LIMITS)
            .await
            .unwrap_err();
        assert!(matches!(err, PrismReadError::RateLimited), "{err}");
        let started = std::time::Instant::now();
        prism
            .query(E1, &[], CallClass::Exempt, LIMITS)
            .await
            .unwrap();
        assert!(
            started.elapsed() >= Duration::from_millis(900),
            "the next call waited out the pause: {:?}",
            started.elapsed()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_pause_holds_interactive_calls_too() {
        let bucket = Bucket::new();
        bucket.pause(Duration::from_secs(5));
        assert_eq!(
            bucket.acquire(CallClass::Interactive).await,
            Err(BucketBusy)
        );
        bucket.pause(Duration::from_secs(1));
        // A shorter pause does not shorten the running one (3 s left).
        assert_eq!(bucket.acquire(CallClass::Exempt).await, Err(BucketBusy));
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(bucket.acquire(CallClass::Interactive).await.is_ok());
    }

    /// A burst of the scheduler's calls
    /// never takes the reserve report intake needs, and never waits.
    #[tokio::test(start_paused = true)]
    async fn the_schedulers_class_keeps_the_reserve_and_never_waits() {
        let bucket = Bucket::new();
        let start = Instant::now();
        let mut granted = 0;
        for _ in 0..80 {
            if let Ok(left) = bucket.acquire(CallClass::BackgroundNow).await {
                assert!(left >= BACKGROUND_RESERVE - 1.0, "left {left}");
                granted += 1;
            }
        }
        assert_eq!(start.elapsed(), Duration::ZERO, "never waits");
        assert!(granted <= (BURST - BACKGROUND_RESERVE) as usize + 1);
        // The reserve is still there for an interactive call.
        for _ in 0..(BACKGROUND_RESERVE as usize - 1) {
            assert!(bucket.acquire(CallClass::Interactive).await.is_ok());
        }
        assert_eq!(start.elapsed(), Duration::ZERO, "served at once");
    }

    #[tokio::test(start_paused = true)]
    async fn a_burst_never_exceeds_the_bucket_and_background_yields() {
        let bucket = Arc::new(Bucket::new());
        let start = Instant::now();
        let mut tasks = Vec::new();
        for i in 0..200 {
            let class = if i % 2 == 0 {
                CallClass::Interactive
            } else {
                CallClass::Background
            };
            let b = bucket.clone();
            tasks.push(tokio::spawn(async move {
                let r = b.acquire(class).await;
                (class, r, start.elapsed())
            }));
        }
        let mut grants = Vec::new();
        for t in tasks {
            let (class, r, at) = t.await.unwrap();
            match r {
                Ok(left) => grants.push((class, left, at)),
                Err(BucketBusy) => {
                    assert_eq!(
                        class,
                        CallClass::Interactive,
                        "only interactive calls give up"
                    );
                    assert!(at >= INTERACTIVE_WAIT, "gave up only after 2 s");
                }
            }
        }
        // Never more than burst + rate × elapsed tokens handed out.
        grants.sort_by_key(|g| g.2);
        for (n, g) in grants.iter().enumerate() {
            let allowed = BURST + RATE_PER_SEC * g.2.as_secs_f64() + 1e-6;
            assert!(
                (n + 1) as f64 <= allowed,
                "grant {n} at {:?} exceeds the bucket",
                g.2
            );
        }
        // Background never dipped into the reserve.
        for g in grants.iter().filter(|g| g.0 == CallClass::Background) {
            assert!(
                g.1 >= BACKGROUND_RESERVE - 1.0,
                "background left {} tokens",
                g.1
            );
        }
        // Every background call was served eventually; interactive calls
        // were all served or gave up after the wait.
        let background = grants
            .iter()
            .filter(|g| g.0 == CallClass::Background)
            .count();
        assert_eq!(background, 100);
        // While interactive callers were still waiting (the first 2 s),
        // background got only what the reserve rule allows: none once the
        // bucket was below the reserve.
        let early_bg = grants
            .iter()
            .filter(|g| {
                g.0 == CallClass::Background && g.2 > Duration::ZERO && g.2 < INTERACTIVE_WAIT
            })
            .count();
        let early_int = grants
            .iter()
            .filter(|g| {
                g.0 == CallClass::Interactive && g.2 > Duration::ZERO && g.2 < INTERACTIVE_WAIT
            })
            .count();
        assert!(early_int > 0);
        assert_eq!(
            early_bg, 0,
            "background yields while interactive calls wait"
        );
    }
}
