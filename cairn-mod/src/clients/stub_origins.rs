//! The dev-only fetch relaxation for stub runs. This
//! module exists only in a build with the `stubs` feature; a default or
//! release build has none of it.
//!
//! `cairn serve` reaches only https and wss URLs at public addresses
//! ([`super::http`]). The test stubs (`cairn stubs`) serve plain
//! http and ws on loopback. With `[dev] stub_origins` set, serve's clients
//! also admit a URL whose origin (scheme, address and port) is exactly one
//! of the configured origins, and nothing more:
//!
//! - an origin is `http://` or `ws://`, a loopback IP literal
//!   (`127.0.0.0/8` or `[::1]`) and an explicit port, with no path, query,
//!   credentials or fragment;
//! - every other URL keeps the strict rules (https or wss, public addresses,
//!   the DNS step's filter), so a DID document naming another loopback
//!   port, a private address, or plain http anywhere else is still refused;
//! - an origin is an IP literal, so no DNS answer is trusted for it;
//! - a redirect, where one is followed at all
//!   ([`HttpClient::open_following`]), may lead to a stub origin only when
//!   the first URL was at one: a public server cannot send a client to a
//!   stub.
//!
//! **The test run's containers.** A stub origin's host may also be a
//! container's name on a sandboxed test run's internal network: one DNS
//! label (`stubs`, never `localhost`) or a name under the reserved `.test`
//! domain (`labeler.sandbox.test`), neither of which the public DNS can
//! answer. Its port may be left out for `https` (443), and must be given
//! otherwise. The client resolves exactly those names without the private
//! address filter (the container's address is private by nature); every
//! other name keeps the filter.
//!
//! **`root_ca = "/path/ca.pem"`**: every request of serve's clients trusts
//! these root certificates as well as the web PKI roots (the run's test
//! CA, which signs the https stubs' certificates). A file that cannot be
//! read or holds no usable certificate fails the load.
//!
//! An origin may also be `https://` (the TLS media source stub,
//! [`crate::stubs::tls`]): https to that loopback address and port is then
//! admitted. TLS is still verified, so only a client that trusts the stub's
//! test CA completes the handshake: the media client with `[dev]
//! media_root_ca` (below).
//!
//! **Two test switches for the media checks**, both off unless set, both
//! logged loudly at startup (`media_test_switch`):
//!
//! - `media_root_ca = "/path/ca.pem"`: the media client
//!   ([`HttpClient::for_media`]) trusts these root certificates as well as
//!   the web PKI roots. No other client does. A file that cannot be read or
//!   holds no usable certificate fails the load.
//! - `media_allow_http10 = true`: `/ui/media/` answers HTTP/1.0
//!   instead of `505` ([`crate::media::Media`]), for a positive
//!   control test. Anything below HTTP/1.0 is still `505`.
//!
//! In a build without the feature, a `[dev]` section is set aside (logged
//! as `config_set_aside`) and the strict rules apply to everything: the
//! media client trusts the web PKI roots only and `/ui/media/` refuses
//! anything below HTTP/1.1 with `505`.

use std::net::IpAddr;
use std::sync::Arc;

use url::{Host, Url};

use super::http::{FetchPolicy, HttpClient};
use crate::config::NormalizedUrl;

/// A stub origin's host.
#[derive(Debug, Clone, PartialEq, Eq)]
enum StubHost {
    /// A loopback IP literal.
    Ip(IpAddr),
    /// A test run container's name (lower-case).
    Name(String),
}

/// Whether `name` is a test run container's name: one DNS label other
/// than `localhost`, or a name ending in the reserved `.test` domain.
pub fn is_container_name(name: &str) -> bool {
    let label = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && l.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !l.starts_with('-')
            && !l.ends_with('-')
    };
    let labels: Vec<&str> = name.split('.').collect();
    match labels.as_slice() {
        [one] => label(one) && *one != "localhost" && !one.bytes().all(|b| b.is_ascii_digit()),
        [rest @ .., "test"] => !rest.is_empty() && rest.iter().all(|l| label(l)),
        _ => false,
    }
}

/// One configured stub origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StubOrigin {
    scheme: &'static str,
    host: StubHost,
    port: u16,
}

impl StubOrigin {
    /// Parse `http://`, `https://` or `ws://` `<loopback IP>:<port>`.
    ///
    /// # Errors
    ///
    /// Anything else, with the reason.
    pub fn parse(input: &str) -> Result<Self, String> {
        let url = Url::parse(input.trim()).map_err(|e| format!("not a URL: {e}"))?;
        let scheme = match url.scheme() {
            "http" => "http",
            "https" => "https",
            "ws" => "ws",
            _ => return Err("a stub origin is http://, https:// or ws://".to_owned()),
        };
        if !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || !matches!(url.path(), "" | "/")
        {
            return Err("a stub origin is scheme://address:port and nothing else".to_owned());
        }
        const HOST: &str =
            "a stub origin's host is a loopback IP literal or a test run container's name";
        let host = match url.host() {
            Some(Host::Ipv4(v4)) => StubHost::Ip(IpAddr::V4(v4)),
            Some(Host::Ipv6(v6)) => StubHost::Ip(IpAddr::V6(v6)),
            Some(Host::Domain(d)) if is_container_name(d) => StubHost::Name(d.to_owned()),
            _ => return Err(HOST.to_owned()),
        };
        if let StubHost::Ip(ip) = host
            && !ip.is_loopback()
        {
            return Err(HOST.to_owned());
        }
        let port = match (&host, scheme) {
            (StubHost::Name(_), "https") => url.port_or_known_default(),
            _ => url.port(),
        }
        .ok_or("a stub origin names its port (not the scheme's default)")?;
        Ok(Self { scheme, host, port })
    }

    fn admits(&self, url: &Url) -> bool {
        let host_ok = match (&self.host, url.host()) {
            (StubHost::Ip(ip), Some(Host::Ipv4(v4))) => *ip == IpAddr::V4(v4),
            (StubHost::Ip(ip), Some(Host::Ipv6(v6))) => *ip == IpAddr::V6(v6),
            (StubHost::Name(n), Some(Host::Domain(d))) => n == d,
            _ => false,
        };
        url.scheme() == self.scheme && host_ok && url.port_or_known_default() == Some(self.port)
    }
}

impl std::fmt::Display for StubOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.host {
            StubHost::Ip(IpAddr::V4(v4)) => write!(f, "{}://{v4}:{}", self.scheme, self.port),
            StubHost::Ip(IpAddr::V6(v6)) => write!(f, "{}://[{v6}]:{}", self.scheme, self.port),
            StubHost::Name(n) => write!(f, "{}://{n}:{}", self.scheme, self.port),
        }
    }
}

/// `[dev] stub_origins`: the only origins the relaxation admits.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StubOrigins(Vec<StubOrigin>);

impl StubOrigins {
    /// The origins.
    pub fn new(origins: Vec<StubOrigin>) -> Self {
        Self(origins)
    }

    /// No origins: nothing is relaxed.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The origins, for the startup warning.
    pub fn iter(&self) -> impl Iterator<Item = &StubOrigin> {
        self.0.iter()
    }

    /// Whether `name` is the host name of a configured origin (a test run
    /// container), which the client resolves without the address filter.
    pub fn names_host(&self, name: &str) -> bool {
        self.0
            .iter()
            .any(|o| matches!(&o.host, StubHost::Name(n) if n.eq_ignore_ascii_case(name)))
    }

    /// Whether `url` is at a configured origin of scheme `scheme` (`http`
    /// or `ws`).
    pub fn admits(&self, url: &Url, scheme: &str) -> bool {
        url.scheme() == scheme && self.0.iter().any(|o| o.admits(url))
    }

    /// Whether a fetch of `url` is admitted: an `http` or `https` URL at a
    /// configured origin of its own scheme.
    pub fn admits_fetch(&self, url: &Url) -> bool {
        self.admits(url, "http") || self.admits(url, "https")
    }

    /// Whether the text `input` is a URL at a configured origin of scheme
    /// `scheme` (the config's URL checks).
    pub fn admits_text(&self, input: &str, scheme: &str) -> bool {
        Url::parse(input.trim()).is_ok_and(|u| self.admits(&u, scheme))
    }

    /// The policy for the relay consumer of `relay`: loopback ws only when
    /// `relay` is a configured `ws://` origin, else strict. A consumer
    /// connects only to its own URL, so this relaxes that one connection.
    pub fn relay_policy(&self, relay: &NormalizedUrl) -> FetchPolicy {
        if self.admits_text(relay.as_str(), "ws") {
            FetchPolicy {
                allow_http: true,
                allow_private: true,
            }
        } else {
            FetchPolicy::STRICT
        }
    }
}

impl HttpClient {
    /// Set only in a build with the `stubs` feature; a build without it
    /// has no such constant. A test of the default build checks that.
    pub const STUB_ORIGINS_BUILT: bool = true;

    /// A [`FetchPolicy::STRICT`] client that also admits plain http to
    /// `origins` (and only to them).
    pub fn with_stub_origins(origins: Arc<StubOrigins>) -> Self {
        let mut client = Self::with_policy(FetchPolicy::STRICT);
        client.stub_origins = Some(origins);
        client.client = client.build(false);
        client
    }

    /// This client, every request of which also trusts `roots` (DER,
    /// `[dev] root_ca`), its media client included.
    pub fn with_root_ca(mut self, roots: Arc<Vec<Vec<u8>>>) -> Self {
        self.roots = roots;
        self.client = self.build(false);
        self
    }

    /// This client, whose [`Self::for_media`] also trusts `roots` (DER,
    /// `[dev] media_root_ca`). Every other request keeps the web PKI
    /// roots only.
    pub fn with_media_roots(mut self, roots: Arc<Vec<Vec<u8>>>) -> Self {
        self.media_roots = roots;
        self
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use reqwest::header::HeaderMap;

    use super::*;
    use crate::clients::http::{FetchError, Limits};
    use crate::config::Did;
    use crate::testing::{Reply, StubServer};

    const LIMITS: Limits = Limits {
        timeout: Duration::from_secs(5),
        max_bytes: 1024,
    };

    fn origins(list: &[&str]) -> StubOrigins {
        StubOrigins::new(list.iter().map(|o| StubOrigin::parse(o).unwrap()).collect())
    }

    #[test]
    fn only_loopback_http_or_ws_origins_with_a_port_parse() {
        for ok in [
            "http://127.0.0.1:7100",
            "ws://127.0.0.1:7103/",
            "http://[::1]:7101",
            "https://127.0.0.1:7108",
        ] {
            StubOrigin::parse(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
        for bad in [
            "https://127.0.0.1",
            "https://10.0.0.1:7108",
            "https://localhost:7108",
            "wss://127.0.0.1:7103",
            "http://10.0.0.1:7100",
            "http://169.254.169.254:80",
            "http://192.168.1.1:7100",
            "http://localhost:7100",
            "http://stub.example:7100",
            "http://127.0.0.1",
            "http://127.0.0.1:80",
            "http://127.0.0.1:7100/xrpc",
            "http://127.0.0.1:7100/?a=b",
            "http://u:p@127.0.0.1:7100",
            "http://[::ffff:127.0.0.1]:7100",
        ] {
            assert!(StubOrigin::parse(bad).is_err(), "{bad} must be refused");
        }
    }

    #[test]
    fn a_test_run_container_name_is_an_origin_and_a_public_name_is_not() {
        for ok in [
            "http://stubs:7101",
            "ws://stubs:7103",
            "https://labeler.sandbox.test",
            "https://api-1.run.test:8443",
            "http://ozone-api:3000",
        ] {
            StubOrigin::parse(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
        for bad in [
            "http://stubs",
            "http://localhost:7101",
            "http://stub.example:7100",
            "https://cloudfront.amazonaws.com",
            "http://Stubs:7101x",
            "http://-stubs:7101",
            "http://test:7101/x",
            "https://sandbox.test.example",
        ] {
            assert!(StubOrigin::parse(bad).is_err(), "{bad} must be refused");
        }
        let o = origins(&["http://stubs:7101", "https://labeler.sandbox.test"]);
        let u = |s: &str| Url::parse(s).unwrap();
        assert!(o.admits(&u("http://stubs:7101/xrpc/x"), "http"));
        assert!(!o.admits(&u("http://stubs:7102/xrpc/x"), "http"));
        assert!(!o.admits(&u("http://other:7101/xrpc/x"), "http"));
        assert!(o.admits(
            &u("https://labeler.sandbox.test/.well-known/did.json"),
            "https"
        ));
        assert!(o.names_host("stubs") && o.names_host("labeler.sandbox.test"));
        assert!(!o.names_host("other"));
    }

    #[test]
    fn root_ca_loads_and_a_bad_file_fails_the_load() {
        let tls = crate::stubs::tls::TestTls::generate();
        let ca = temp_file(tls.ca_pem().as_bytes());
        let dev = format!("{DEV}root_ca = \"{}\"\n", ca.display());
        let loaded = config(&dev, "").unwrap();
        assert_eq!(loaded.config.dev.root_ca, [tls.ca_der().to_vec()]);
        let missing = std::env::temp_dir().join("cairn-test-root-ca-missing.pem");
        let dev = format!("{DEV}root_ca = \"{}\"\n", missing.display());
        let err = config(&dev, "").unwrap_err();
        assert!(err.to_string().contains("dev.root_ca"), "{err}");
        let _ = std::fs::remove_file(ca);
    }

    #[tokio::test]
    async fn every_request_trusts_the_root_ca_not_only_media() {
        let tls = crate::stubs::tls::TestTls::generate();
        let (origin, ctl, task) = tls_stub(&tls).await;
        let url = Url::parse(&format!("{origin}/{TLS_KEY}")).unwrap();
        let base = HttpClient::with_stub_origins(Arc::new(origins(&[origin.as_str()])));
        assert!(base.get(&url, HeaderMap::new(), LIMITS).await.is_err());
        let http = base.with_root_ca(Arc::new(vec![tls.ca_der().to_vec()]));
        let big = Limits {
            timeout: Duration::from_secs(10),
            max_bytes: 1 << 20,
        };
        let answer = http.get(&url, HeaderMap::new(), big).await.unwrap();
        assert_eq!(answer.body, tls_blob());
        assert_eq!(ctl.log().len(), 1);
        task.abort();
    }

    #[test]
    fn an_origin_admits_its_own_scheme_address_and_port_only() {
        let o = origins(&["http://127.0.0.1:7100", "ws://127.0.0.1:7103"]);
        let u = |s: &str| Url::parse(s).unwrap();
        assert!(o.admits(&u("http://127.0.0.1:7100/xrpc/x?y=1"), "http"));
        assert!(o.admits(&u("ws://127.0.0.1:7103/xrpc/sub"), "ws"));
        assert!(
            !o.admits(&u("http://127.0.0.1:7101/x"), "http"),
            "another port"
        );
        assert!(
            !o.admits(&u("http://127.0.0.2:7100/x"), "http"),
            "another address"
        );
        assert!(
            !o.admits(&u("ws://127.0.0.1:7100/x"), "ws"),
            "an http origin is not ws"
        );
        assert!(
            !o.admits(&u("http://127.0.0.1:7103/x"), "http"),
            "a ws origin is not http"
        );
        assert!(!o.admits(&u("https://127.0.0.1:7100/x"), "http"));
        assert!(
            !o.admits(&u("http://localhost:7100/x"), "http"),
            "names never match"
        );
    }

    /// A redirect leads to a stub origin only in a chain that began at one.
    #[tokio::test]
    async fn a_public_start_is_not_redirected_to_a_stub() {
        let stub = StubServer::start().await;
        let to = format!("{}/blob", stub.url());
        stub.script(
            "GET",
            "/start",
            [Reply::status(302).header("location", &to)],
        );
        stub.script("GET", "/blob", [Reply::status(200)]);
        let client = HttpClient::with_stub_origins(Arc::new(origins(&[
            stub.url().as_str(),
            "https://store.run.test",
        ])));
        let start = Url::parse(&format!("{}/start", stub.url())).unwrap();
        let got = client
            .open_following(&start, None, LIMITS.timeout)
            .await
            .unwrap();
        assert!(got.redirected);

        let public = Url::parse("https://pds.example/x").unwrap();
        let next = |to: &str| {
            let mut h = HeaderMap::new();
            h.insert("location", to.parse().unwrap());
            client.redirect_target(&public, &public, 302, &h)
        };
        assert!(matches!(next(&to), Err(FetchError::NotHttps)));
        for to in ["https://store.run.test/b", "https://store.run.test:8443/b"] {
            assert!(
                matches!(next(to), Err(FetchError::BlockedAddress)),
                "{to}: its name is resolved without the filter"
            );
        }
        assert!(next("https://store.example/b").is_ok());
    }

    #[tokio::test]
    async fn the_client_reaches_a_configured_stub_and_nothing_else() {
        let configured = StubServer::start().await;
        let other = StubServer::start().await;
        configured.script("GET", "/x", [Reply::status(200).body("ok")]);
        other.script("GET", "/x", [Reply::status(200).body("ok")]);
        let client = HttpClient::with_stub_origins(Arc::new(origins(&[configured.url().as_str()])));
        assert_eq!(client.policy(), FetchPolicy::STRICT);

        let ok = Url::parse(&format!("{}/x", configured.url())).unwrap();
        let answer = client.get(&ok, HeaderMap::new(), LIMITS).await.unwrap();
        assert_eq!(answer.body, b"ok");
        assert_eq!(configured.requests_to("/x").len(), 1);

        // Another loopback port: still the strict rules, nothing sent.
        let elsewhere = Url::parse(&format!("{}/x", other.url())).unwrap();
        let err = client
            .get(&elsewhere, HeaderMap::new(), LIMITS)
            .await
            .unwrap_err();
        assert!(matches!(err, FetchError::NotHttps), "{err}");
        let https_loopback = Url::parse(&format!("https://127.0.0.1:{}/x", other.addr().port()));
        let err = client
            .get(&https_loopback.unwrap(), HeaderMap::new(), LIMITS)
            .await
            .unwrap_err();
        assert!(matches!(err, FetchError::BlockedAddress), "{err}");
        // A name resolving to the configured address is not the origin.
        let by_name = Url::parse(&format!("http://localhost:{}/x", configured.addr().port()));
        let err = client
            .get(&by_name.unwrap(), HeaderMap::new(), LIMITS)
            .await
            .unwrap_err();
        assert!(matches!(err, FetchError::NotHttps), "{err}");
        for u in ["http://10.0.0.1:7100/x", "http://public.example/x"] {
            let err = client
                .get(&Url::parse(u).unwrap(), HeaderMap::new(), LIMITS)
                .await
                .unwrap_err();
            assert!(matches!(err, FetchError::NotHttps), "{u}: {err}");
        }
        assert!(
            other.requests().is_empty(),
            "nothing reached the other stub"
        );
        assert_eq!(configured.requests().len(), 1);
    }

    #[tokio::test]
    async fn a_redirect_from_a_stub_is_still_refused() {
        let stub = StubServer::start().await;
        let target = StubServer::start().await;
        stub.script(
            "GET",
            "/start",
            [Reply::status(302).header("location", &format!("{}/t", target.url()))],
        );
        let client = HttpClient::with_stub_origins(Arc::new(origins(&[stub.url().as_str()])));
        let url = Url::parse(&format!("{}/start", stub.url())).unwrap();
        let err = client
            .get(&url, HeaderMap::new(), LIMITS)
            .await
            .unwrap_err();
        assert!(matches!(err, FetchError::Redirect(302)), "{err}");
        assert!(target.requests().is_empty());
    }

    #[tokio::test]
    async fn the_relay_policy_relaxes_only_a_configured_ws_origin() {
        let o = origins(&["ws://127.0.0.1:7103"]);
        let n = |s: &str| NormalizedUrl::parse(s).unwrap();
        assert_eq!(
            o.relay_policy(&n("ws://127.0.0.1:7103")),
            FetchPolicy {
                allow_http: true,
                allow_private: true
            }
        );
        for strict in [
            "ws://127.0.0.1:7104",
            "wss://bsky.network",
            "ws://10.0.0.1:7103",
        ] {
            assert_eq!(o.relay_policy(&n(strict)), FetchPolicy::STRICT, "{strict}");
        }
        // An unconfigured loopback relay is refused at connect.
        let policy = o.relay_policy(&n("ws://127.0.0.1:7104"));
        let result =
            crate::relay::stream::connect(&Url::parse("ws://127.0.0.1:7104").unwrap(), policy)
                .await;
        assert!(
            matches!(result, Err(crate::relay::stream::ConnectError::NotWss)),
            "an unconfigured ws relay is refused"
        );
    }

    fn config(dev: &str, rest: &str) -> Result<crate::config::Loaded, crate::config::ConfigError> {
        let text = format!(
            r#"
[service]
did = "did:web:mod.example"
public_url = "https://mod.example"
signing_key_path = "/k"
{kryphocron}
[prism]
did = "did:plc:prismstubzaaaaaaaaaaaaaa"
url = "http://127.0.0.1:7100"
[ui]
oauth_key_path = "/o"
{dev}
{rest}
"#,
            kryphocron = crate::testing::KRYPHOCRON_LABELER_TOML
        );
        crate::config::load(&text, &|n| {
            (n == "CAIRN_DATABASE_URL").then(|| "postgres://u@h/d".to_owned())
        })
    }

    const DEV: &str = r#"
[dev]
stub_origins = ["http://127.0.0.1:7100", "http://127.0.0.1:7101", "http://127.0.0.1:7102",
                "ws://127.0.0.1:7103", "http://127.0.0.1:7105"]
plc_url = "http://127.0.0.1:7102"
"#;

    #[test]
    fn the_config_admits_stub_urls_only_at_the_configured_origins() {
        let rest = r#"
[relays]
urls = ["ws://127.0.0.1:7103", "ws://127.0.0.1:7104"]
[media]
sources = ["http://127.0.0.1:7105/{did}/{cid}", "http://127.0.0.1:7199/{did}/{cid}"]
[snapshot]
public_sources = ["prism", "pds", "appview:http://127.0.0.1:7101"]
[[enforcement.pds]]
url = "http://127.0.0.1:7101"
did = "did:web:pds.example"
"#;
        let loaded = config(DEV, rest).unwrap();
        let c = &loaded.config;
        assert_eq!(c.dev.stub_origins.iter().count(), 5);
        assert_eq!(
            c.dev.plc_url.as_ref().unwrap().as_str(),
            "http://127.0.0.1:7102"
        );
        assert_eq!(
            c.prism.url.as_ref().unwrap().as_str(),
            "http://127.0.0.1:7100"
        );
        assert_eq!(
            c.relays.urls,
            [NormalizedUrl::parse("ws://127.0.0.1:7103").unwrap()],
            "the relay at an unconfigured port is set aside"
        );
        assert_eq!(c.media.sources, ["http://127.0.0.1:7105/{did}/{cid}"]);
        assert_eq!(c.snapshot.public_sources.len(), 3);
        assert_eq!(
            c.enforcement.pds[0].current.url.as_str(),
            "http://127.0.0.1:7101"
        );
        assert_eq!(
            c.enforcement.pds[0].current.did,
            Did::parse("did:web:pds.example").unwrap()
        );
        let aside: Vec<&str> = loaded.set_aside.iter().map(|s| s.key.as_str()).collect();
        assert_eq!(aside, ["relays.urls[1]", "media.sources[1]"]);
    }

    #[test]
    fn without_stub_origins_the_strict_rules_still_apply_in_a_stubs_build() {
        // No [dev]: the http [prism] url is refused (exit 78).
        let err = config("", "").unwrap_err();
        assert!(err.to_string().contains("prism.url"), "{err}");
        // An http URL at an unconfigured origin is refused too.
        let dev = "[dev]\nstub_origins = [\"http://127.0.0.1:7101\"]";
        assert!(config(dev, "").is_err());
        // `[service] public_url` is cairn's own address, never relaxed.
        let text = format!(
            "[service]\ndid = \"did:web:mod.example\"\npublic_url = \"http://127.0.0.1:7100\"\n\
             signing_key_path = \"/k\"\n[prism]\ndid = \"did:plc:prismstubzaaaaaaaaaaaaaa\"\n\
             [ui]\noauth_key_path = \"/o\"\n{DEV}"
        );
        let err = crate::config::load(&text, &|n| {
            (n == "CAIRN_DATABASE_URL").then(|| "postgres://u@h/d".to_owned())
        })
        .unwrap_err();
        assert!(err.to_string().contains("service.public_url"), "{err}");
        // Nor is the kryphocron twin's.
        let text = format!(
            "[service]\ndid = \"did:web:mod.example\"\npublic_url = \"https://mod.example\"\n\
             signing_key_path = \"/k\"\n[kryphocron_labeler]\ndid = \"did:web:p.example\"\n\
             public_url = \"http://127.0.0.1:7100\"\nsigning_key_path = \"/pk\"\n\
             [prism]\ndid = \"did:plc:prismstubzaaaaaaaaaaaaaa\"\n[ui]\noauth_key_path = \"/o\"\n{DEV}"
        );
        let err = crate::config::load(&text, &|n| {
            (n == "CAIRN_DATABASE_URL").then(|| "postgres://u@h/d".to_owned())
        })
        .unwrap_err();
        assert!(
            err.to_string().contains("kryphocron_labeler.public_url"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn serves_clients_resolve_and_fetch_through_the_configured_stubs() {
        let plc = StubServer::start().await;
        let pds = StubServer::start().await;
        let did = "did:plc:authorstubzaaaaaaaaaaaaa";
        plc.script(
            "GET",
            &format!("/{did}"),
            [Reply::status(200).body(
                serde_json::json!({"id": did, "service": [{"id": "#atproto_pds",
                    "type": "AtprotoPersonalDataServer", "serviceEndpoint": pds.url()}]})
                .to_string(),
            )],
        );
        pds.script("GET", "/xrpc/x", [Reply::status(200).body("ok")]);
        let dev = format!(
            "[dev]\nstub_origins = [\"http://127.0.0.1:7100\", \"{}\", \"{}\"]\nplc_url = \"{}\"",
            plc.url(),
            pds.url(),
            plc.url()
        );
        let loaded = config(&dev, "").unwrap();
        let http = crate::cli::serve::upstream_http(&loaded);
        let resolver = crate::cli::serve::upstream_resolver(&loaded, http.clone());
        let doc = resolver
            .resolve(did, crate::clients::did::Freshness::Fresh)
            .await
            .unwrap();
        let endpoint = doc.pds_endpoint().unwrap().join("xrpc/x").unwrap();
        let answer = http.get(&endpoint, HeaderMap::new(), LIMITS).await.unwrap();
        assert_eq!(answer.body, b"ok");
        assert_eq!(plc.requests().len(), 1);
        assert_eq!(pds.requests().len(), 1);
    }

    #[test]
    fn a_bad_dev_entry_fails_the_load() {
        for dev in [
            "[dev]\nstub_origins = [\"http://10.0.0.1:7100\"]",
            "[dev]\nstub_origins = [\"wss://127.0.0.1:7100\"]",
            "[dev]\nstub_origins = \"http://127.0.0.1:7100\"",
            "[dev]\nstub_origins = [\"http://127.0.0.1:7100\"]\nplc_url = \"http://127.0.0.1:7102\"",
        ] {
            let err = config(dev, "").unwrap_err();
            assert!(err.to_string().contains("dev."), "{dev}: {err}");
        }
    }

    // The TLS media source and `[dev] media_root_ca`.

    const TLS_KEY: &str = "did:plc:tlsstubzaaaaaaaaaaaaaaaa/bafytlsblob";

    fn tls_blob() -> Vec<u8> {
        (0..200_000u32)
            .map(|i| u8::try_from(i % 253).unwrap())
            .collect()
    }

    /// The TLS media source with one blob, and its origin.
    async fn tls_stub(
        tls: &crate::stubs::tls::TestTls,
    ) -> (String, crate::stubs::Ctl, tokio::task::JoinHandle<()>) {
        use base64::Engine;
        let ctl = crate::stubs::Ctl::new(crate::stubs::media::initial());
        ctl.update(|s| {
            s["blobs"][TLS_KEY] =
                serde_json::json!(base64::engine::general_purpose::STANDARD.encode(tls_blob()));
        });
        let (addr, task) = crate::stubs::tls::spawn(
            crate::stubs::media::router(ctl.clone()),
            "127.0.0.1:0".parse().unwrap(),
            tls,
            crate::stubs::tls::RECORD_BYTES,
            ctl.clone(),
        )
        .await;
        (format!("https://{addr}"), ctl, task)
    }

    async fn read_all(resp: &mut reqwest::Response) -> Vec<u8> {
        let mut body = Vec::new();
        while let Some(c) = HttpClient::chunk(resp).await.unwrap() {
            body.extend_from_slice(&c);
        }
        body
    }

    #[tokio::test]
    async fn only_the_media_client_with_the_test_root_reaches_the_tls_stub_over_http_1_1() {
        let tls = crate::stubs::tls::TestTls::generate();
        let (origin, ctl, task) = tls_stub(&tls).await;
        let url = Url::parse(&format!("{origin}/{TLS_KEY}")).unwrap();
        let first = Duration::from_secs(10);
        let base = HttpClient::with_stub_origins(Arc::new(origins(&[origin.as_str()])));

        // The web PKI roots only (a production build's media client): the
        // handshake fails and the stub serves nothing.
        assert!(
            base.for_media()
                .open(&url, HeaderMap::new(), first)
                .await
                .is_err()
        );
        // The test root reaches the media client only: every other request
        // keeps the web PKI roots.
        let http = base.with_media_roots(Arc::new(vec![tls.ca_der().to_vec()]));
        assert!(http.get(&url, HeaderMap::new(), LIMITS).await.is_err());
        assert!(ctl.log().is_empty(), "{:?}", ctl.log());

        // The media client: the stub offers h2 first, the fetch is HTTP/1.1,
        // and the 16-byte records arrive whole.
        let media = http.for_media();
        let mut resp = media.open(&url, HeaderMap::new(), first).await.unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.version(), reqwest::Version::HTTP_11);
        assert_eq!(read_all(&mut resp).await, tls_blob());
        let log = ctl.log();
        assert_eq!(log.len(), 1, "{log:?}");
        assert_eq!(log[0]["tls"], true);
        assert_eq!(log[0]["alpn"], "http/1.1");
        assert_eq!(log[0]["done"], true);

        // An https URL at a loopback port that is not a configured origin
        // is still refused before anything is sent.
        let elsewhere = Url::parse("https://127.0.0.1:9/x").unwrap();
        let err = media
            .open(&elsewhere, HeaderMap::new(), first)
            .await
            .unwrap_err();
        assert!(matches!(err, FetchError::BlockedAddress), "{err}");
        task.abort();
    }

    fn temp_file(contents: &[u8]) -> std::path::PathBuf {
        let name = format!(
            "cairn-test-ca-{}.pem",
            hex::encode(proto_blue::crypto::random_bytes(8))
        );
        let path = std::env::temp_dir().join(name);
        std::fs::write(&path, contents).unwrap();
        path
    }

    #[test]
    fn the_media_test_switches_load_and_default_off() {
        let loaded = config(DEV, "").unwrap();
        assert!(loaded.config.dev.media_root_ca.is_empty());
        assert!(!loaded.config.dev.media_allow_http10);

        let tls = crate::stubs::tls::TestTls::generate();
        let ca = temp_file(tls.ca_pem().as_bytes());
        let dev = format!(
            "{DEV}media_root_ca = \"{}\"\nmedia_allow_http10 = true\n",
            ca.display()
        );
        let loaded = config(&dev, "").unwrap();
        assert_eq!(loaded.config.dev.media_root_ca, [tls.ca_der().to_vec()]);
        assert!(loaded.config.dev.media_allow_http10);
        assert!(loaded.set_aside.is_empty(), "{:?}", loaded.set_aside);
        let _ = std::fs::remove_file(ca);
    }

    #[test]
    fn a_bad_media_test_switch_fails_the_load() {
        let missing = std::env::temp_dir().join("cairn-test-ca-missing.pem");
        let garbage = temp_file(b"not a certificate\n");
        let empty = temp_file(b"");
        let bad_der = temp_file(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
        for path in [&missing, &garbage, &empty, &bad_der] {
            let dev = format!("{DEV}media_root_ca = \"{}\"\n", path.display());
            let err = config(&dev, "").unwrap_err();
            assert!(
                err.to_string().contains("dev.media_root_ca"),
                "{}: {err}",
                path.display()
            );
        }
        for v in ["\"true\"", "1"] {
            let dev = format!("{DEV}media_allow_http10 = {v}\n");
            let err = config(&dev, "").unwrap_err();
            assert!(
                err.to_string().contains("dev.media_allow_http10"),
                "{v}: {err}"
            );
        }
        for p in [garbage, empty, bad_der] {
            let _ = std::fs::remove_file(p);
        }
    }

    #[tokio::test]
    async fn serves_media_client_trusts_the_configured_test_root_only_for_media() {
        let tls = crate::stubs::tls::TestTls::generate();
        let (origin, ctl, task) = tls_stub(&tls).await;
        let ca = temp_file(tls.ca_pem().as_bytes());
        let dev = format!(
            "[dev]\nstub_origins = [\"http://127.0.0.1:7100\", \"{origin}\"]\nmedia_root_ca = \"{}\"\n",
            ca.display()
        );
        let rest = format!("[media]\nsources = [\"{origin}/{{did}}/{{cid}}\"]\n");
        let loaded = config(&dev, &rest).unwrap();
        assert_eq!(
            loaded.config.media.sources.len(),
            1,
            "{:?}",
            loaded.set_aside
        );
        let http = crate::cli::serve::upstream_http(&loaded);
        let url = Url::parse(&format!("{origin}/{TLS_KEY}")).unwrap();
        assert!(http.get(&url, HeaderMap::new(), LIMITS).await.is_err());
        let mut resp = http
            .for_media()
            .open(&url, HeaderMap::new(), Duration::from_secs(10))
            .await
            .unwrap();
        assert_eq!(resp.version(), reqwest::Version::HTTP_11);
        assert_eq!(read_all(&mut resp).await, tls_blob());
        assert_eq!(ctl.log().len(), 1);
        assert_eq!(ctl.log()[0]["alpn"], "http/1.1");

        // Without `media_root_ca`, the same config's media client refuses
        // the stub's certificate.
        let dev = format!("[dev]\nstub_origins = [\"http://127.0.0.1:7100\", \"{origin}\"]\n");
        let loaded = config(&dev, &rest).unwrap();
        let media = crate::cli::serve::upstream_http(&loaded).for_media();
        assert!(
            media
                .open(&url, HeaderMap::new(), Duration::from_secs(10))
                .await
                .is_err()
        );
        assert_eq!(ctl.log().len(), 1);
        let _ = std::fs::remove_file(ca);
        task.abort();
    }
}
