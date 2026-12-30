//! The SSRF-hardened HTTP client every outbound call goes through.
//!
//! Rules, each enforced here rather than by callers:
//!
//! - **https only.** A URL with another scheme is refused before anything is
//!   sent.
//! - **No private addresses.** Every address a host name resolves to is
//!   checked by [`is_blocked_ip`] inside the client's own DNS step, so only
//!   public addresses are ever connected to (this also closes the
//!   two-record DNS trick); a URL whose host is an IP literal is checked
//!   before sending.
//! - **No redirects.** A `3xx` answer is never followed; it is a failed read
//!   ([`FetchError::Redirect`]).
//! - **Per-call caps.** Each call has its own timeout (the whole exchange,
//!   body included) and a byte cap on the body; a larger body is a failed
//!   read.
//! - **rustls.** TLS is rustls with the bundled web PKI roots; no system
//!   TLS library is linked.
//!
//! Errors never carry the URL (a URL can name a CID known only from
//! decode output).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::HeaderMap;
use url::Url;

/// Whether `ip` may never be connected to: loopback, private, link-local
/// (cloud metadata included), CGNAT, documentation, broadcast, unspecified,
/// multicast, IPv6 unique-local, and any of those IPv4 ranges mapped into
/// IPv6.
#[must_use]
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_blocked_ipv4(v4),
            None => is_blocked_ipv6(v6),
        },
    }
}

fn is_blocked_ipv4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _] = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_documentation()
        || v4.is_unspecified()
        || v4.is_multicast()
        || (a == 100 && (64..=127).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (18..=19).contains(&b))
        || a >= 240
        || a == 0
}

fn is_blocked_ipv6(v6: Ipv6Addr) -> bool {
    let first = v6.segments()[0];
    v6.is_loopback()
        || v6.is_multicast()
        || v6.is_unspecified()
        || (first & 0xffc0) == 0xfe80
        || (first & 0xfe00) == 0xfc00
        || (first & 0xffc0) == 0xfec0
        || embedded_ipv4(v6).is_some_and(|v4| v4.is_none_or(is_blocked_ipv4))
}

/// The IPv4 address an IPv6 one stands for on a network that translates
/// between them (NAT64, 6to4, the old IPv4-compatible form): `Some(None)`
/// for a form whose address cannot be told.
fn embedded_ipv4(v6: Ipv6Addr) -> Option<Option<Ipv4Addr>> {
    let s = v6.segments();
    let v4 = |hi: u16, lo: u16| Ipv4Addr::from_bits(u32::from(hi) << 16 | u32::from(lo));
    match s {
        [0x64, 0xff9b, 0, 0, 0, 0, hi, lo] | [0, 0, 0, 0, 0, 0, hi, lo] => Some(Some(v4(hi, lo))),
        [0x64, 0xff9b, 1, ..] => Some(None),
        [0x2002, hi, lo, ..] => Some(Some(v4(hi, lo))),
        _ => None,
    }
}

/// The DNS step's refusal: every address of a host was blocked.
#[derive(Debug, thiserror::Error)]
#[error("every address of the host is a blocked address")]
pub struct SsrfRejected;

/// A DNS resolver that drops blocked addresses (see [`is_blocked_ip`]).
#[derive(Debug, Default)]
struct SafeDnsResolver;

impl Resolve for SafeDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addrs = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) })?;
            let safe: Vec<SocketAddr> = addrs.filter(|a| !is_blocked_ip(a.ip())).collect();
            if safe.is_empty() {
                return Err(Box::new(SsrfRejected) as Box<dyn std::error::Error + Send + Sync>);
            }
            Ok(Box::new(safe.into_iter()) as Addrs)
        })
    }
}

/// A `stubs` build's DNS step for a client with `[dev] stub_origins`: a
/// configured stub host name (a container on the test run's network) is
/// resolved without the filter, since its addresses are kryphocron by
/// nature; every other name goes through [`SafeDnsResolver`]'s filter.
#[cfg(feature = "stubs")]
#[derive(Debug)]
struct StubDnsResolver {
    origins: Arc<super::stub_origins::StubOrigins>,
}

#[cfg(feature = "stubs")]
impl Resolve for StubDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        if !self.origins.names_host(name.as_str()) {
            return SafeDnsResolver.resolve(name);
        }
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addrs = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) })?;
            Ok(Box::new(addrs.collect::<Vec<_>>().into_iter()) as Addrs)
        })
    }
}

/// What a client may reach. Production code uses [`FetchPolicy::STRICT`];
/// the relaxations exist only for tests against loopback stubs and for an
/// operator-run probe that names them explicitly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FetchPolicy {
    /// Allow `http` URLs.
    pub allow_http: bool,
    /// Allow private, loopback and other blocked addresses.
    pub allow_private: bool,
}

impl FetchPolicy {
    /// https only, public addresses only.
    pub const STRICT: Self = Self {
        allow_http: false,
        allow_private: false,
    };
}

/// A failed fetch. Each is a failed read for the caller; the classes matter
/// to the pusher, which needs to know whether the request may have
/// reached the server.
#[derive(Debug, thiserror::Error)]
pub enum FetchError {
    /// The URL is not `https` (or the policy's allowed schemes).
    #[error("only https URLs are allowed")]
    NotHttps,
    /// The URL could not be used.
    #[error("the URL is not usable")]
    BadUrl,
    /// The host is, or resolves only to, a blocked address.
    #[error("the host is a blocked address")]
    BlockedAddress,
    /// Nothing was sent: the connection could not be made.
    #[error("connect failed")]
    Connect,
    /// The call ran out of time; the request may have been sent.
    #[error("timed out")]
    Timeout,
    /// The connection failed after the request may have been sent.
    #[error("the connection failed after sending")]
    AfterSend,
    /// The server answered with a redirect, which is never followed.
    #[error("redirect refused (status {0})")]
    Redirect(u16),
    /// The body was larger than the call's cap.
    #[error("the answer is larger than {0} bytes")]
    TooLarge(usize),
    /// The body could not be read.
    #[error("the answer body could not be read")]
    Body,
}

impl FetchError {
    /// Whether the request may have reached the server (a timeout or a
    /// connection error after sending).
    pub fn may_have_been_sent(&self) -> bool {
        matches!(self, Self::Timeout | Self::AfterSend | Self::Body)
    }

    fn from_reqwest(e: &reqwest::Error) -> Self {
        let mut source: Option<&(dyn std::error::Error + 'static)> = Some(e);
        while let Some(s) = source {
            if s.is::<SsrfRejected>() {
                return Self::BlockedAddress;
            }
            source = s.source();
        }
        if e.is_connect() {
            Self::Connect
        } else if e.is_timeout() {
            Self::Timeout
        } else if e.is_body() || e.is_decode() {
            Self::Body
        } else if e.is_builder() {
            Self::BadUrl
        } else {
            Self::AfterSend
        }
    }
}

/// One answer: its status, headers and the (capped) body.
#[derive(Debug, Clone)]
pub struct Answer {
    /// The HTTP status.
    pub status: u16,
    /// The headers.
    pub headers: HeaderMap,
    /// The body, at most the call's cap.
    pub body: Vec<u8>,
}

impl Answer {
    /// One header as text.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }
}

/// One call's limits.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// The whole exchange, body included.
    pub timeout: Duration,
    /// The largest body accepted.
    pub max_bytes: usize,
}

/// The hardened client. Cheap to clone.
#[derive(Debug, Clone)]
pub struct HttpClient {
    pub(super) client: reqwest::Client,
    policy: FetchPolicy,
    /// `[dev] stub_origins` (a `stubs` build only).
    #[cfg(feature = "stubs")]
    pub(super) stub_origins: Option<Arc<super::stub_origins::StubOrigins>>,
    /// `[dev] media_root_ca` (a `stubs` build only): test roots
    /// [`Self::for_media`] trusts besides the web PKI roots, DER.
    #[cfg(feature = "stubs")]
    pub(super) media_roots: Arc<Vec<Vec<u8>>>,
    /// `[dev] root_ca` (a `stubs` build only): test roots every request
    /// of this client trusts besides the web PKI roots, DER.
    #[cfg(feature = "stubs")]
    pub(super) roots: Arc<Vec<Vec<u8>>>,
}

impl HttpClient {
    /// A client under [`FetchPolicy::STRICT`].
    pub fn new() -> Self {
        Self::with_policy(FetchPolicy::STRICT)
    }

    /// A client under `policy`. Only tests and the operator-run probe pass
    /// anything but [`FetchPolicy::STRICT`].
    ///
    /// # Panics
    ///
    /// The TLS backend cannot be initialized (a broken build).
    pub fn with_policy(policy: FetchPolicy) -> Self {
        let mut client = Self {
            client: reqwest::Client::new(),
            policy,
            #[cfg(feature = "stubs")]
            stub_origins: None,
            #[cfg(feature = "stubs")]
            media_roots: Arc::default(),
            #[cfg(feature = "stubs")]
            roots: Arc::default(),
        };
        client.client = client.build(false);
        client
    }

    /// The reqwest client for this client's rules: the general one, or
    /// (`media`) the media client (HTTP/1.1 only, 30 s to connect).
    ///
    /// # Panics
    ///
    /// The TLS backend cannot be initialized (a broken build).
    pub(super) fn build(&self, media: bool) -> reqwest::Client {
        let mut builder = reqwest::Client::builder()
            .use_rustls_tls()
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("cairn/", env!("CARGO_PKG_VERSION")));
        builder = if media {
            builder
                .http1_only()
                .connect_timeout(Duration::from_secs(30))
        } else {
            builder.connect_timeout(Duration::from_secs(5))
        };
        if !self.policy.allow_private {
            builder = self.with_resolver(builder);
        }
        #[cfg(feature = "stubs")]
        {
            let media_roots: &[Vec<u8>] = if media { &self.media_roots } else { &[] };
            for der in self.roots.iter().chain(media_roots) {
                builder = builder.add_root_certificate(
                    reqwest::Certificate::from_der(der).expect("a root checked at config load"),
                );
            }
        }
        builder.build().expect("reqwest client")
    }

    /// The DNS step: [`SafeDnsResolver`], or in a `stubs` build with stub
    /// origins the resolver that also admits their host names.
    fn with_resolver(&self, builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
        #[cfg(feature = "stubs")]
        if let Some(origins) = &self.stub_origins {
            return builder.dns_resolver(Arc::new(StubDnsResolver {
                origins: origins.clone(),
            }));
        }
        builder.dns_resolver(Arc::new(SafeDnsResolver))
    }

    /// The policy this client enforces.
    pub fn policy(&self) -> FetchPolicy {
        self.policy
    }

    /// Whether this client would reach `url` by its scheme: https, plain
    /// http under a policy that allows it, or (a `stubs` build) a configured
    /// stub origin. Addresses are still checked at fetch time.
    pub fn admits_scheme(&self, url: &Url) -> bool {
        #[cfg(feature = "stubs")]
        if self
            .stub_origins
            .as_ref()
            .is_some_and(|o| o.admits_fetch(url))
        {
            return true;
        }
        match url.scheme() {
            "https" => true,
            "http" => self.policy.allow_http,
            _ => false,
        }
    }

    fn check_url(&self, url: &Url) -> Result<(), FetchError> {
        // A `stubs` build: plain http (or https) to a configured
        // loopback stub origin (an IP literal, so no DNS answer is involved).
        #[cfg(feature = "stubs")]
        if self
            .stub_origins
            .as_ref()
            .is_some_and(|o| o.admits_fetch(url))
        {
            return Ok(());
        }
        match url.scheme() {
            "https" => {}
            "http" if self.policy.allow_http => {}
            _ => return Err(FetchError::NotHttps),
        }
        if !self.policy.allow_private {
            let ip = match url.host() {
                Some(url::Host::Ipv4(v4)) => Some(IpAddr::V4(v4)),
                Some(url::Host::Ipv6(v6)) => Some(IpAddr::V6(v6)),
                Some(url::Host::Domain(_)) => None,
                None => return Err(FetchError::BadUrl),
            };
            if ip.is_some_and(is_blocked_ip) {
                return Err(FetchError::BlockedAddress);
            }
        }
        Ok(())
    }

    /// `GET url` with `headers`, under `limits`.
    ///
    /// # Errors
    ///
    /// Any [`FetchError`].
    pub async fn get(
        &self,
        url: &Url,
        headers: HeaderMap,
        limits: Limits,
    ) -> Result<Answer, FetchError> {
        self.check_url(url)?;
        let req = self
            .client
            .get(url.clone())
            .headers(headers)
            .timeout(limits.timeout);
        self.exchange(req, limits).await
    }

    /// `POST url` with a JSON `body` and `headers`, under `limits`.
    ///
    /// # Errors
    ///
    /// Any [`FetchError`].
    pub async fn post_json(
        &self,
        url: &Url,
        headers: HeaderMap,
        body: &serde_json::Value,
        limits: Limits,
    ) -> Result<Answer, FetchError> {
        self.check_url(url)?;
        let req = self
            .client
            .post(url.clone())
            .headers(headers)
            .json(body)
            .timeout(limits.timeout);
        self.exchange(req, limits).await
    }

    /// `POST url` with exactly `body` (of `content_type`) and `headers`,
    /// under `limits`: the bytes sent are these bytes, so a hash of them
    /// (the Locus trust link's `bodyHash`) covers what the server reads.
    ///
    /// # Errors
    ///
    /// Any [`FetchError`].
    pub async fn post_bytes(
        &self,
        url: &Url,
        mut headers: HeaderMap,
        content_type: &str,
        body: Vec<u8>,
        limits: Limits,
    ) -> Result<Answer, FetchError> {
        self.check_url(url)?;
        let ct =
            reqwest::header::HeaderValue::from_str(content_type).map_err(|_| FetchError::BadUrl)?;
        headers.insert(reqwest::header::CONTENT_TYPE, ct);
        let req = self
            .client
            .post(url.clone())
            .headers(headers)
            .body(body)
            .timeout(limits.timeout);
        self.exchange(req, limits).await
    }

    /// `POST url` with no body and `headers`, under `limits` (an XRPC
    /// procedure without input).
    ///
    /// # Errors
    ///
    /// Any [`FetchError`].
    pub async fn post_empty(
        &self,
        url: &Url,
        headers: HeaderMap,
        limits: Limits,
    ) -> Result<Answer, FetchError> {
        self.check_url(url)?;
        let req = self
            .client
            .post(url.clone())
            .headers(headers)
            .timeout(limits.timeout);
        self.exchange(req, limits).await
    }

    /// `POST url` with a form body (`application/x-www-form-urlencoded`) and
    /// `headers`, under `limits`.
    ///
    /// # Errors
    ///
    /// Any [`FetchError`].
    pub async fn post_form(
        &self,
        url: &Url,
        headers: HeaderMap,
        form: &[(&str, &str)],
        limits: Limits,
    ) -> Result<Answer, FetchError> {
        self.check_url(url)?;
        let req = self
            .client
            .post(url.clone())
            .headers(headers)
            .form(form)
            .timeout(limits.timeout);
        self.exchange(req, limits).await
    }

    /// The media fetch client: the same rules, HTTP/1.1 only (so a
    /// source's unread bytes wait in the kernel's socket buffers, not in an
    /// HTTP/2 stream window) and 30 s to connect. It trusts the web PKI
    /// roots only; a `stubs` build with `[dev] media_root_ca` adds those
    /// test roots.
    ///
    /// # Panics
    ///
    /// The TLS backend cannot be initialized (a broken build).
    pub fn for_media(&self) -> Self {
        Self {
            client: self.build(true),
            policy: self.policy,
            #[cfg(feature = "stubs")]
            stub_origins: self.stub_origins.clone(),
            #[cfg(feature = "stubs")]
            media_roots: self.media_roots.clone(),
            #[cfg(feature = "stubs")]
            roots: self.roots.clone(),
        }
    }

    /// `GET url` with `headers`, for a streamed body: the answer's status
    /// and headers must arrive within `first_byte`; the body is the
    /// caller's to read (and to bound). A `3xx` is [`FetchError::Redirect`].
    ///
    /// # Errors
    ///
    /// Any [`FetchError`].
    pub async fn open(
        &self,
        url: &Url,
        headers: HeaderMap,
        first_byte: Duration,
    ) -> Result<reqwest::Response, FetchError> {
        self.check_url(url)?;
        let send = self.client.get(url.clone()).headers(headers).send();
        let resp = tokio::time::timeout(first_byte, send)
            .await
            .map_err(|_| FetchError::Timeout)?
            .map_err(|e| FetchError::from_reqwest(&e))?;
        let status = resp.status().as_u16();
        if (300..400).contains(&status) {
            return Err(FetchError::Redirect(status));
        }
        Ok(resp)
    }

    /// `POST url` with `headers` and a streamed `body`, with no time bound
    /// of its own (the caller times the answer's headers and reads the
    /// body): the answer once its status and headers arrive. A `3xx` is
    /// [`FetchError::Redirect`].
    ///
    /// # Errors
    ///
    /// Any [`FetchError`].
    pub async fn post_stream(
        &self,
        url: &Url,
        headers: HeaderMap,
        body: reqwest::Body,
    ) -> Result<reqwest::Response, FetchError> {
        self.check_url(url)?;
        let resp = self
            .client
            .post(url.clone())
            .headers(headers)
            .body(body)
            .send()
            .await
            .map_err(|e| FetchError::from_reqwest(&e))?;
        let status = resp.status().as_u16();
        if (300..400).contains(&status) {
            return Err(FetchError::Redirect(status));
        }
        Ok(resp)
    }

    /// One chunk of a streamed body, mapped like every other error (no
    /// URL).
    ///
    /// # Errors
    ///
    /// The body failed.
    pub async fn chunk(
        resp: &mut reqwest::Response,
    ) -> Result<Option<axum::body::Bytes>, FetchError> {
        resp.chunk().await.map_err(|e| FetchError::from_reqwest(&e))
    }

    async fn exchange(
        &self,
        req: reqwest::RequestBuilder,
        limits: Limits,
    ) -> Result<Answer, FetchError> {
        let mut resp = req.send().await.map_err(|e| FetchError::from_reqwest(&e))?;
        let status = resp.status().as_u16();
        if (300..400).contains(&status) {
            return Err(FetchError::Redirect(status));
        }
        if resp
            .content_length()
            .is_some_and(|n| n > limits.max_bytes as u64)
        {
            return Err(FetchError::TooLarge(limits.max_bytes));
        }
        let headers = std::mem::take(resp.headers_mut());
        let mut body = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| FetchError::from_reqwest(&e))?
        {
            if body.len() + chunk.len() > limits.max_bytes {
                return Err(FetchError::TooLarge(limits.max_bytes));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Answer {
            status,
            headers,
            body,
        })
    }
}

impl Default for HttpClient {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{Reply, StubServer};

    /// Loopback stubs speak http on 127.0.0.1.
    const STUB: FetchPolicy = FetchPolicy {
        allow_http: true,
        allow_private: true,
    };

    const LIMITS: Limits = Limits {
        timeout: Duration::from_secs(5),
        max_bytes: 1024,
    };

    fn v4(s: &str) -> IpAddr {
        IpAddr::V4(s.parse().unwrap())
    }

    fn v6(s: &str) -> IpAddr {
        IpAddr::V6(s.parse().unwrap())
    }

    #[test]
    fn blocked_ranges() {
        for ip in [
            v4("127.0.0.1"),
            v4("10.1.2.3"),
            v4("172.16.0.1"),
            v4("172.31.255.255"),
            v4("192.168.1.1"),
            v4("169.254.169.254"),
            v4("100.64.0.1"),
            v4("100.127.255.254"),
            v4("0.0.0.0"),
            v4("0.1.2.3"),
            v4("255.255.255.255"),
            v4("224.0.0.1"),
            v4("192.0.2.1"),
            v6("::1"),
            v6("::"),
            v6("fe80::1"),
            v6("fc00::1"),
            v6("fd12::1"),
            v6("ff02::1"),
            v6("::ffff:10.0.0.1"),
            v6("::ffff:169.254.169.254"),
            v6("::ffff:127.0.0.1"),
            v4("192.0.0.1"),
            v4("198.18.0.1"),
            v4("198.19.255.255"),
            v4("240.0.0.1"),
            v6("fec0::1"),
            // A blocked IPv4 address inside an IPv6 one.
            v6("64:ff9b::a9fe:a9fe"),
            v6("64:ff9b::10.0.0.1"),
            v6("2002:a9fe:a9fe::1"),
            v6("2002:7f00:1::"),
            v6("::127.0.0.1"),
            v6("::169.254.169.254"),
            // A network's own NAT64 prefix: what it stands for is unknown.
            v6("64:ff9b:1::8.8.8.8"),
        ] {
            assert!(is_blocked_ip(ip), "{ip} must be blocked");
        }
        for ip in [
            v4("1.1.1.1"),
            v4("8.8.8.8"),
            v4("100.128.0.1"),
            v4("172.32.0.1"),
            v6("2606:4700:4700::1111"),
            v6("2001:4860:4860::8888"),
            v4("192.0.1.1"),
            v4("198.17.255.255"),
            v4("198.20.0.1"),
            v4("223.255.255.255"),
            // How a NAT64 network reaches a public IPv4 host.
            v6("64:ff9b::8.8.8.8"),
            v6("2002:808:808::1"),
        ] {
            assert!(!is_blocked_ip(ip), "{ip} must be allowed");
        }
    }

    #[tokio::test]
    async fn plain_http_is_refused_before_sending() {
        let stub = StubServer::start().await;
        stub.script("GET", "/x", [Reply::status(200)]);
        let url = Url::parse(&format!("{}/x", stub.url())).unwrap();
        let err = HttpClient::new()
            .get(&url, HeaderMap::new(), LIMITS)
            .await
            .unwrap_err();
        assert!(matches!(err, FetchError::NotHttps), "{err}");
        assert!(stub.requests().is_empty(), "nothing was sent");
    }

    #[tokio::test]
    async fn private_ip_literals_are_refused_before_sending() {
        for host in [
            "https://127.0.0.1:9/x",
            "https://10.0.0.1/x",
            "https://169.254.169.254/latest/meta-data",
            "https://[::1]:9/x",
            "https://[::ffff:192.168.0.1]/x",
        ] {
            let err = HttpClient::new()
                .get(&Url::parse(host).unwrap(), HeaderMap::new(), LIMITS)
                .await
                .unwrap_err();
            assert!(matches!(err, FetchError::BlockedAddress), "{host}: {err}");
        }
    }

    #[tokio::test]
    async fn a_name_resolving_only_to_loopback_is_refused_by_the_dns_step() {
        let stub = StubServer::start().await;
        stub.script("GET", "/x", [Reply::status(200)]);
        // `localhost` resolves to loopback only; the DNS step drops it, so
        // no connection is made (the stub sees nothing even over https).
        let url = Url::parse(&format!("https://localhost:{}/x", stub.addr().port())).unwrap();
        let err = HttpClient::new()
            .get(&url, HeaderMap::new(), LIMITS)
            .await
            .unwrap_err();
        assert!(matches!(err, FetchError::BlockedAddress), "{err}");
        assert!(stub.requests().is_empty());
    }

    #[tokio::test]
    async fn a_redirect_is_a_failed_read_and_never_followed() {
        let stub = StubServer::start().await;
        stub.script(
            "GET",
            "/start",
            [Reply::status(302).header("location", &format!("{}/target", stub.url()))],
        );
        stub.script("GET", "/target", [Reply::status(200).body("impostor")]);
        let url = Url::parse(&format!("{}/start", stub.url())).unwrap();
        let err = HttpClient::with_policy(STUB)
            .get(&url, HeaderMap::new(), LIMITS)
            .await
            .unwrap_err();
        assert!(matches!(err, FetchError::Redirect(302)), "{err}");
        assert!(stub.requests_to("/target").is_empty(), "not followed");
    }

    #[tokio::test]
    async fn the_body_cap_holds_with_and_without_a_content_length() {
        let stub = StubServer::start().await;
        stub.script("GET", "/big", [Reply::status(200).body(vec![b'a'; 1025])]);
        stub.script("GET", "/fits", [Reply::status(200).body(vec![b'a'; 1024])]);
        let client = HttpClient::with_policy(STUB);
        let big = Url::parse(&format!("{}/big", stub.url())).unwrap();
        assert!(matches!(
            client
                .get(&big, HeaderMap::new(), LIMITS)
                .await
                .unwrap_err(),
            FetchError::TooLarge(1024)
        ));
        let fits = Url::parse(&format!("{}/fits", stub.url())).unwrap();
        let ok = client.get(&fits, HeaderMap::new(), LIMITS).await.unwrap();
        assert_eq!(ok.body.len(), 1024);
    }

    #[tokio::test]
    async fn a_chunked_body_over_the_cap_is_refused() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // No content-length: a chunked answer of 10 × 200 bytes.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let mut out = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n".to_vec();
            for _ in 0..10 {
                out.extend_from_slice(b"c8\r\n");
                out.extend_from_slice(&[b'x'; 200]);
                out.extend_from_slice(b"\r\n");
            }
            out.extend_from_slice(b"0\r\n\r\n");
            let _ = sock.write_all(&out).await;
        });
        let url = Url::parse(&format!("http://{addr}/s")).unwrap();
        let err = HttpClient::with_policy(STUB)
            .get(&url, HeaderMap::new(), LIMITS)
            .await
            .unwrap_err();
        assert!(matches!(err, FetchError::TooLarge(1024)), "{err}");
        server.abort();
    }

    #[tokio::test]
    async fn timeouts_and_connect_failures_are_told_apart() {
        let stub = StubServer::start().await;
        stub.script(
            "GET",
            "/slow",
            [Reply::status(200).delay(Duration::from_secs(3))],
        );
        let client = HttpClient::with_policy(STUB);
        let slow = Url::parse(&format!("{}/slow", stub.url())).unwrap();
        let err = client
            .get(
                &slow,
                HeaderMap::new(),
                Limits {
                    timeout: Duration::from_millis(200),
                    max_bytes: 1024,
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err, FetchError::Timeout), "{err}");
        assert!(err.may_have_been_sent());

        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        let closed = Url::parse(&format!("http://127.0.0.1:{port}/x")).unwrap();
        let err = client
            .get(&closed, HeaderMap::new(), LIMITS)
            .await
            .unwrap_err();
        assert!(matches!(err, FetchError::Connect), "{err}");
        assert!(!err.may_have_been_sent());
    }

    /// A default or release build cannot relax the SSRF
    /// rules. `HttpClient::STUB_ORIGINS_BUILT` is an inherent constant of
    /// the stub-origins module, which the `stubs` feature alone compiles.
    /// An inherent constant takes precedence over a trait's, so if that
    /// module (and with it the relaxation) were ever built without the
    /// feature, this sees `true` and fails.
    #[cfg(not(feature = "stubs"))]
    #[test]
    // The constants are the point: which one resolves is decided at compile
    // time.
    #[allow(clippy::assertions_on_constants)]
    fn a_build_without_the_stubs_feature_has_no_fetch_relaxation() {
        trait Absent {
            const STUB_ORIGINS_BUILT: bool = false;
        }
        impl Absent for HttpClient {}
        assert!(
            !HttpClient::STUB_ORIGINS_BUILT,
            "the stub-origin relaxation is compiled into a build without the stubs feature"
        );
        assert!(!cfg!(feature = "stubs"));
        // The only clients `cairn serve` builds are strict, and a `[dev]` section is
        // set aside: the http stub URL it would admit is refused (exit 78).
        assert_eq!(HttpClient::new().policy(), FetchPolicy::STRICT);
        let text = r#"
[service]
did = "did:web:mod.example"
public_url = "https://mod.example"
signing_key_path = "/k"
[kryphocron_labeler]
did = "did:web:labels-kryphocron.mod.example"
public_url = "https://labels-kryphocron.mod.example"
signing_key_path = "/pk"
[prism]
did = "did:web:prism.example"
url = "http://127.0.0.1:7100"
[ui]
oauth_key_path = "/o"
[dev]
stub_origins = ["http://127.0.0.1:7100"]
"#;
        let env = |n: &str| (n == "CAIRN_DATABASE_URL").then(|| "postgres://u@h/d".to_owned());
        let err = crate::config::load(text, &env).unwrap_err();
        assert!(err.to_string().contains("prism.url"), "{err}");
        let loaded = crate::config::load(
            &text.replace("url = \"http://127.0.0.1:7100\"\n[ui]", "[ui]"),
            &env,
        )
        .unwrap();
        assert!(
            loaded.set_aside.iter().any(|s| s.key == "dev"),
            "{:?}",
            loaded.set_aside
        );
    }

    /// The detection above works: in a `stubs` build it sees the constant.
    #[cfg(feature = "stubs")]
    #[test]
    #[allow(clippy::assertions_on_constants)]
    fn the_relaxation_detection_sees_a_stubs_build() {
        #[allow(dead_code)]
        trait Absent {
            const STUB_ORIGINS_BUILT: bool = false;
        }
        impl Absent for HttpClient {}
        assert!(HttpClient::STUB_ORIGINS_BUILT);
    }

    #[test]
    fn no_system_tls_library_is_in_the_build() {
        let lock = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.lock"))
            .expect("Cargo.lock");
        for name in ["openssl-sys", "openssl", "native-tls"] {
            assert!(
                !lock.contains(&format!("name = \"{name}\"")),
                "{name} is in the dependency graph"
            );
        }
    }
}
