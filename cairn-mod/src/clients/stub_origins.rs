//! The dev-only fetch relaxation for stub runs. This
//! module exists only in a build with the `stubs` feature; a default or
//! release build has none of it.
//!
//! `cairn serve` reaches only https and wss URLs at public addresses
//!. The verification stubs (`cairn stubs`) serve plain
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
//! - redirects stay refused for every URL.
//!
//! In a build without the feature, a `[dev]` section is set aside and the
//! strict rules apply to everything.

use std::net::IpAddr;
use std::sync::Arc;

use url::{Host, Url};

use super::http::{FetchPolicy, HttpClient};
use crate::config::NormalizedUrl;

/// One configured stub origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StubOrigin {
    scheme: &'static str,
    ip: IpAddr,
    port: u16,
}

impl StubOrigin {
    /// Parse `http://<loopback IP>:<port>` or `ws://<loopback IP>:<port>`.
    ///
    /// # Errors
    ///
    /// Anything else, with the reason.
    pub fn parse(input: &str) -> Result<Self, String> {
        let url = Url::parse(input.trim()).map_err(|e| format!("not a URL: {e}"))?;
        let scheme = match url.scheme() {
            "http" => "http",
            "ws" => "ws",
            _ => return Err("a stub origin is http:// or ws://".to_owned()),
        };
        if !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || !matches!(url.path(), "" | "/")
        {
            return Err("a stub origin is scheme://address:port and nothing else".to_owned());
        }
        let ip = match url.host() {
            Some(Host::Ipv4(v4)) => IpAddr::V4(v4),
            Some(Host::Ipv6(v6)) => IpAddr::V6(v6),
            _ => return Err("a stub origin's host is a loopback IP literal".to_owned()),
        };
        if !ip.is_loopback() {
            return Err("a stub origin's host is a loopback IP literal".to_owned());
        }
        let port = url
            .port()
            .ok_or("a stub origin names its port (other than 80)")?;
        Ok(Self { scheme, ip, port })
    }

    fn admits(&self, url: &Url) -> bool {
        let ip = match url.host() {
            Some(Host::Ipv4(v4)) => IpAddr::V4(v4),
            Some(Host::Ipv6(v6)) => IpAddr::V6(v6),
            _ => return false,
        };
        url.scheme() == self.scheme
            && ip == self.ip
            && url.port_or_known_default() == Some(self.port)
    }
}

impl std::fmt::Display for StubOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.ip {
            IpAddr::V4(v4) => write!(f, "{}://{v4}:{}", self.scheme, self.port),
            IpAddr::V6(v6) => write!(f, "{}://[{v6}]:{}", self.scheme, self.port),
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

    /// Whether `url` is at a configured origin of scheme `scheme` (`http`
    /// or `ws`).
    pub fn admits(&self, url: &Url, scheme: &str) -> bool {
        url.scheme() == scheme && self.0.iter().any(|o| o.admits(url))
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
        client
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
        ] {
            StubOrigin::parse(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
        for bad in [
            "https://127.0.0.1:7100",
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
{private}
[prism]
did = "did:plc:prismstub"
url = "http://127.0.0.1:7100"
[ui]
oauth_key_path = "/o"
{dev}
{rest}
"#,
            private = crate::testing::PRIVATE_LABELER_TOML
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
             signing_key_path = \"/k\"\n[prism]\ndid = \"did:plc:prismstub\"\n\
             [ui]\noauth_key_path = \"/o\"\n{DEV}"
        );
        let err = crate::config::load(&text, &|n| {
            (n == "CAIRN_DATABASE_URL").then(|| "postgres://u@h/d".to_owned())
        })
        .unwrap_err();
        assert!(err.to_string().contains("service.public_url"), "{err}");
        // Nor is the private labeler's.
        let text = format!(
            "[service]\ndid = \"did:web:mod.example\"\npublic_url = \"https://mod.example\"\n\
             signing_key_path = \"/k\"\n[private_labeler]\ndid = \"did:web:p.example\"\n\
             public_url = \"http://127.0.0.1:7100\"\nsigning_key_path = \"/pk\"\n\
             [prism]\ndid = \"did:plc:prismstub\"\n[ui]\noauth_key_path = \"/o\"\n{DEV}"
        );
        let err = crate::config::load(&text, &|n| {
            (n == "CAIRN_DATABASE_URL").then(|| "postgres://u@h/d".to_owned())
        })
        .unwrap_err();
        assert!(
            err.to_string().contains("private_labeler.public_url"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn serves_clients_resolve_and_fetch_through_the_configured_stubs() {
        let plc = StubServer::start().await;
        let pds = StubServer::start().await;
        let did = "did:plc:authorstub";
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
            "[dev]\nstub_origins = [\"https://127.0.0.1:7100\"]",
            "[dev]\nstub_origins = \"http://127.0.0.1:7100\"",
            "[dev]\nstub_origins = [\"http://127.0.0.1:7100\"]\nplc_url = \"http://127.0.0.1:7102\"",
        ] {
            let err = config(dev, "").unwrap_err();
            assert!(err.to_string().contains("dev."), "{dev}: {err}");
        }
    }
}
