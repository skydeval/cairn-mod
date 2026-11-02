//! DID resolution.
//!
//! - **Methods.** `did:plc` from the PLC directory ([`PLC_DIRECTORY`]),
//!   `did:web` from `https://<host>/.well-known/did.json`, or
//!   `https://<host>/<path…>/did.json` when the DID has path components.
//!   Every fetch goes through the hardened client (https only, public
//!   addresses, no redirects) with [`DOC_LIMITS`]. A document whose `id` is
//!   not the DID asked for is a failed resolution.
//! - **Cache.** A resolved document is cached for [`CACHE_TTL`] (5 min).
//!   [`Freshness::Cached`] answers from a live entry; [`Freshness::Fresh`]
//!   always fetches, and refreshes
//!   the entry on success. Expired entries are kept, so a caller that needs
//!   *any* answer can fall back to one.
//! - **Fallback.** [`DidResolver::resolve_with_fallback`]
//!   tries a fresh resolution, then a cached one however old, then the
//!   document stored with the subject's snapshot (`stored_did_document`),
//!   and says which one it used.
//! - **Reading a document.** Service endpoints by id (`#atproto_pds`,
//!   `#bsky_appview`), in both the bare `#id` and the `<did>#id` form;
//!   verification methods by id the same way; the handle from
//!   `alsoKnownAs`.
//! - **PLC audit log**: [`DidResolver::plc_audit_log`], in
//!   [`plc_audit`].

pub mod plc_audit;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use reqwest::header::HeaderMap;
use serde::Deserialize;
use url::Url;

use super::http::{FetchError, HttpClient, Limits};
use crate::clock::{Clock, SystemClock};

/// The PLC directory cairn resolves `did:plc` against.
pub const PLC_DIRECTORY: &str = "https://plc.directory";

/// How long a resolved document is served from the cache.
pub const CACHE_TTL: Duration = Duration::from_secs(5 * 60);

/// The limits of one document fetch.
pub const DOC_LIMITS: Limits = Limits {
    timeout: Duration::from_secs(5),
    max_bytes: 1024 * 1024,
};

/// The service id of a PDS endpoint.
pub const ATPROTO_PDS: &str = "atproto_pds";
/// The service id of an appview endpoint.
pub const BSKY_APPVIEW: &str = "bsky_appview";

/// A DID document: the parts cairn reads. Unknown fields are ignored.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, serde::Serialize)]
pub struct DidDocument {
    /// The DID.
    pub id: String,
    /// `alsoKnownAs`; the handle is the first `at://` entry.
    #[serde(rename = "alsoKnownAs", default)]
    pub also_known_as: Vec<String>,
    /// `verificationMethod`.
    #[serde(rename = "verificationMethod", default)]
    pub verification_method: Vec<VerificationMethod>,
    /// `service`.
    #[serde(default)]
    pub service: Vec<Service>,
}

/// One verification method.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, serde::Serialize)]
pub struct VerificationMethod {
    /// `#atproto` or `<did>#atproto`, and so on.
    pub id: String,
    /// The method type (`Multikey`).
    #[serde(rename = "type")]
    pub kind: String,
    /// The multibase public key.
    #[serde(rename = "publicKeyMultibase", default)]
    pub public_key_multibase: Option<String>,
}

/// One service entry.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, serde::Serialize)]
pub struct Service {
    /// `#atproto_pds` or `<did>#atproto_pds`, and so on.
    pub id: String,
    /// The service type.
    #[serde(rename = "type")]
    pub kind: String,
    /// The endpoint (a string for every service cairn reads).
    #[serde(rename = "serviceEndpoint")]
    pub service_endpoint: serde_json::Value,
}

impl DidDocument {
    /// Whether `id` names `fragment` in this document: `#fragment` or
    /// `<did>#fragment`.
    fn names(&self, id: &str, fragment: &str) -> bool {
        match id.split_once('#') {
            Some((prefix, frag)) => frag == fragment && (prefix.is_empty() || prefix == self.id),
            None => false,
        }
    }

    /// The endpoint URL of service `fragment` (e.g. [`ATPROTO_PDS`]), in
    /// either id form. `None` when absent or not a URL.
    pub fn service_endpoint(&self, fragment: &str) -> Option<Url> {
        self.service
            .iter()
            .find(|s| self.names(&s.id, fragment))
            .and_then(|s| s.service_endpoint.as_str())
            .and_then(|e| Url::parse(e).ok())
    }

    /// The `#atproto_pds` endpoint.
    pub fn pds_endpoint(&self) -> Option<Url> {
        self.service_endpoint(ATPROTO_PDS)
    }

    /// The `#bsky_appview` endpoint.
    pub fn appview_endpoint(&self) -> Option<Url> {
        self.service_endpoint(BSKY_APPVIEW)
    }

    /// The multibase key of verification method `fragment` (e.g. `atproto`,
    /// `atproto_label`), in either id form.
    pub fn verification_key(&self, fragment: &str) -> Option<&str> {
        self.verification_method
            .iter()
            .find(|m| self.names(&m.id, fragment))
            .and_then(|m| m.public_key_multibase.as_deref())
    }

    /// The handle: the first `at://` entry of `alsoKnownAs`.
    pub fn handle(&self) -> Option<&str> {
        self.also_known_as
            .iter()
            .find_map(|a| a.strip_prefix("at://"))
            .filter(|h| !h.is_empty())
    }
}

/// Why a DID could not be resolved.
#[derive(Debug, thiserror::Error)]
pub enum ResolveError {
    /// Not a `did:plc` or `did:web`, or malformed.
    #[error("unsupported or malformed DID")]
    Unsupported,
    /// The fetch failed.
    #[error("fetch failed: {0}")]
    Fetch(#[from] FetchError),
    /// A non-200 answer.
    #[error("status {0}")]
    Status(u16),
    /// The answer is not a DID document.
    #[error("not a DID document")]
    Parse,
    /// The document's `id` is not the DID asked for.
    #[error("the document is for another DID")]
    WrongId,
}

/// The URL a `did:web` is resolved at.
///
/// # Errors
///
/// [`ResolveError::Unsupported`] for anything that is not a usable
/// `did:web`.
pub fn did_web_url(did: &str) -> Result<Url, ResolveError> {
    let rest = did
        .strip_prefix("did:web:")
        .filter(|r| !r.is_empty())
        .ok_or(ResolveError::Unsupported)?;
    let mut parts = rest.split(':');
    let host = parts.next().unwrap_or_default().replace("%3A", ":");
    let path: Vec<&str> = parts.collect();
    if host.is_empty() || path.iter().any(|p| p.is_empty()) {
        return Err(ResolveError::Unsupported);
    }
    let text = if path.is_empty() {
        format!("https://{host}/.well-known/did.json")
    } else {
        format!("https://{host}/{}/did.json", path.join("/"))
    };
    let url = Url::parse(&text).map_err(|_| ResolveError::Unsupported)?;
    if url.host_str().is_none() || url.query().is_some() || url.fragment().is_some() {
        return Err(ResolveError::Unsupported);
    }
    Ok(url)
}

/// Whether a lookup may use the cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freshness {
    /// A live cache entry (younger than [`CACHE_TTL`]) is enough.
    Cached,
    /// Always fetch.
    Fresh,
}

/// Where a document came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// A resolution made now.
    Fresh,
    /// The cache, however old.
    Cached,
    /// The document stored with a snapshot.
    Stored,
}

#[derive(Debug, Clone)]
struct Entry {
    doc: Arc<DidDocument>,
    fetched_at: DateTime<Utc>,
}

/// The resolver: fetches, the cache, the fallback order.
#[derive(Debug, Clone)]
pub struct DidResolver {
    http: HttpClient,
    plc: Url,
    cache: Arc<Mutex<HashMap<String, Entry>>>,
    clock: Arc<dyn Clock>,
}

impl DidResolver {
    /// A resolver against [`PLC_DIRECTORY`] on the process clock.
    pub fn new(http: HttpClient) -> Self {
        Self::with(
            http,
            Url::parse(PLC_DIRECTORY).expect("PLC URL"),
            Arc::new(SystemClock),
        )
    }

    /// A resolver with its PLC directory and clock given (tests).
    pub fn with(http: HttpClient, plc: Url, clock: Arc<dyn Clock>) -> Self {
        Self {
            http,
            plc,
            cache: Arc::default(),
            clock,
        }
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, HashMap<String, Entry>> {
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn document_url(&self, did: &str) -> Result<Url, ResolveError> {
        if let Some(id) = did.strip_prefix("did:plc:") {
            if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return Err(ResolveError::Unsupported);
            }
            // Not `Url::join`: "did:plc:…" would parse as an absolute URL.
            let base = self.plc.as_str().trim_end_matches('/');
            Url::parse(&format!("{base}/{did}")).map_err(|_| ResolveError::Unsupported)
        } else if did.starts_with("did:web:") {
            did_web_url(did)
        } else {
            Err(ResolveError::Unsupported)
        }
    }

    async fn fetch(&self, did: &str) -> Result<DidDocument, ResolveError> {
        let url = self.document_url(did)?;
        let answer = self.http.get(&url, HeaderMap::new(), DOC_LIMITS).await?;
        if answer.status != 200 {
            return Err(ResolveError::Status(answer.status));
        }
        let doc: DidDocument =
            serde_json::from_slice(&answer.body).map_err(|_| ResolveError::Parse)?;
        if doc.id != did {
            return Err(ResolveError::WrongId);
        }
        Ok(doc)
    }

    /// Resolve `did`, from a live cache entry when `freshness` allows.
    ///
    /// # Errors
    ///
    /// The fetch failed (a failed resolution is never cached).
    pub async fn resolve(
        &self,
        did: &str,
        freshness: Freshness,
    ) -> Result<Arc<DidDocument>, ResolveError> {
        if freshness == Freshness::Cached
            && let Some(e) = self.cache().get(did)
            && self.clock.now() - e.fetched_at < TimeDelta::from_std(CACHE_TTL).expect("ttl")
        {
            return Ok(e.doc.clone());
        }
        let doc = Arc::new(self.fetch(did).await?);
        self.cache().insert(
            did.to_owned(),
            Entry {
                doc: doc.clone(),
                fetched_at: self.clock.now(),
            },
        );
        Ok(doc)
    }

    /// The cached document for `did`, however old.
    pub fn cached_any_age(&self, did: &str) -> Option<Arc<DidDocument>> {
        self.cache().get(did).map(|e| e.doc.clone())
    }

    ///: a fresh resolution, else the cached document however
    /// old, else the document stored with a snapshot. `None` when none is
    /// available (the caller answers `503 PdsResolutionUnavailable`).
    ///
    /// # Errors
    ///
    /// Reading the stored document failed.
    pub async fn resolve_with_fallback(
        &self,
        did: &str,
        pool: &sqlx::PgPool,
    ) -> Result<Option<(Arc<DidDocument>, Source)>, sqlx::Error> {
        match self.resolve(did, Freshness::Fresh).await {
            Ok(doc) => return Ok(Some((doc, Source::Fresh))),
            Err(e) => tracing::warn!(event = "did_resolution_failed", did, error = %e),
        }
        if let Some(doc) = self.cached_any_age(did) {
            return Ok(Some((doc, Source::Cached)));
        }
        Ok(load_stored(pool, did)
            .await?
            .map(|doc| (Arc::new(doc), Source::Stored)))
    }
}

/// The document stored for `did` with a snapshot, if any. A stored value
/// that no longer parses counts as absent.
///
/// # Errors
///
/// The query failed.
pub async fn load_stored(
    pool: &sqlx::PgPool,
    did: &str,
) -> Result<Option<DidDocument>, sqlx::Error> {
    let row: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT document FROM stored_did_document WHERE did = $1")
            .bind(did)
            .fetch_optional(pool)
            .await?;
    Ok(row.and_then(|v| serde_json::from_value(v).ok()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clients::http::FetchPolicy;
    use crate::clock::ManualClock;
    use crate::testing::{Reply, StubServer};

    const STUB: FetchPolicy = FetchPolicy {
        allow_http: true,
        allow_private: true,
    };

    fn doc_json(did: &str, pds: &str) -> serde_json::Value {
        serde_json::json!({
            "id": did,
            "alsoKnownAs": ["at://alice.example"],
            "verificationMethod": [
                {"id": format!("{did}#atproto"), "type": "Multikey",
                 "controller": did, "publicKeyMultibase": "zRepo"},
                {"id": "#atproto_label", "type": "Multikey",
                 "controller": did, "publicKeyMultibase": "zLabel"}
            ],
            "service": [
                {"id": "#atproto_pds", "type": "AtprotoPersonalDataServer",
                 "serviceEndpoint": pds},
                {"id": format!("{did}#bsky_appview"), "type": "BskyAppView",
                 "serviceEndpoint": "https://appview.example"}
            ]
        })
    }

    async fn setup() -> (StubServer, DidResolver, ManualClock) {
        let stub = StubServer::start().await;
        let clock = ManualClock::at(Utc::now());
        let resolver = DidResolver::with(
            HttpClient::with_policy(STUB),
            Url::parse(&stub.url()).unwrap(),
            Arc::new(clock.clone()),
        );
        (stub, resolver, clock)
    }

    #[test]
    fn did_web_urls() {
        assert_eq!(
            did_web_url("did:web:example.com").unwrap().as_str(),
            "https://example.com/.well-known/did.json"
        );
        assert_eq!(
            did_web_url("did:web:example.com:users:alice")
                .unwrap()
                .as_str(),
            "https://example.com/users/alice/did.json"
        );
        assert_eq!(
            did_web_url("did:web:localhost%3A8443").unwrap().as_str(),
            "https://localhost:8443/.well-known/did.json"
        );
        for bad in [
            "did:plc:x",
            "did:web:",
            "did:web:a::b",
            "did:web:a.example#x",
        ] {
            assert!(did_web_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn both_service_id_forms_and_the_handle_are_read() {
        let doc: DidDocument =
            serde_json::from_value(doc_json("did:plc:abc", "https://pds.example")).unwrap();
        assert_eq!(doc.pds_endpoint().unwrap().as_str(), "https://pds.example/");
        assert_eq!(
            doc.appview_endpoint().unwrap().as_str(),
            "https://appview.example/"
        );
        assert_eq!(doc.verification_key("atproto"), Some("zRepo"));
        assert_eq!(doc.verification_key("atproto_label"), Some("zLabel"));
        assert_eq!(doc.handle(), Some("alice.example"));
        // Another DID's prefix does not name this document's entry.
        let mut other = doc.clone();
        other.service[1].id = "did:plc:zzz#bsky_appview".into();
        assert!(other.appview_endpoint().is_none());
        // `#atproto` does not match `#atproto_pds` or `#atproto_label`.
        assert!(doc.service_endpoint("atproto").is_none());
    }

    #[tokio::test]
    async fn the_cache_serves_within_the_ttl_and_refetches_after() {
        let (stub, resolver, clock) = setup().await;
        stub.script(
            "GET",
            "/did:plc:abc",
            [
                Reply::json(200, &doc_json("did:plc:abc", "https://one.example")),
                Reply::json(200, &doc_json("did:plc:abc", "https://two.example")),
            ],
        );
        let a = resolver
            .resolve("did:plc:abc", Freshness::Cached)
            .await
            .unwrap();
        assert_eq!(a.pds_endpoint().unwrap().host_str(), Some("one.example"));
        clock.advance(TimeDelta::seconds(299));
        let b = resolver
            .resolve("did:plc:abc", Freshness::Cached)
            .await
            .unwrap();
        assert_eq!(b.pds_endpoint().unwrap().host_str(), Some("one.example"));
        assert_eq!(stub.requests().len(), 1, "served from the cache");
        clock.advance(TimeDelta::seconds(2));
        let c = resolver
            .resolve("did:plc:abc", Freshness::Cached)
            .await
            .unwrap();
        assert_eq!(c.pds_endpoint().unwrap().host_str(), Some("two.example"));
        assert_eq!(stub.requests().len(), 2, "refetched after 5 minutes");
    }

    #[tokio::test]
    async fn fresh_mode_bypasses_the_cache_and_updates_it() {
        let (stub, resolver, _clock) = setup().await;
        stub.script(
            "GET",
            "/did:plc:abc",
            [
                Reply::json(200, &doc_json("did:plc:abc", "https://one.example")),
                Reply::json(200, &doc_json("did:plc:abc", "https://two.example")),
            ],
        );
        resolver
            .resolve("did:plc:abc", Freshness::Cached)
            .await
            .unwrap();
        let fresh = resolver
            .resolve("did:plc:abc", Freshness::Fresh)
            .await
            .unwrap();
        assert_eq!(
            fresh.pds_endpoint().unwrap().host_str(),
            Some("two.example")
        );
        assert_eq!(stub.requests().len(), 2);
        let cached = resolver
            .resolve("did:plc:abc", Freshness::Cached)
            .await
            .unwrap();
        assert_eq!(
            cached.pds_endpoint().unwrap().host_str(),
            Some("two.example")
        );
        assert_eq!(stub.requests().len(), 2);
    }

    #[tokio::test]
    async fn wrong_id_status_and_parse_failures_are_not_cached() {
        let (stub, resolver, _clock) = setup().await;
        stub.script(
            "GET",
            "/did:plc:abc",
            [
                Reply::json(200, &doc_json("did:plc:other", "https://x.example")),
                Reply::status(404),
                Reply::status(200).body("not json"),
            ],
        );
        for want in ["id", "status", "parse"] {
            let err = resolver
                .resolve("did:plc:abc", Freshness::Cached)
                .await
                .unwrap_err();
            let ok = match want {
                "id" => matches!(err, ResolveError::WrongId),
                "status" => matches!(err, ResolveError::Status(404)),
                _ => matches!(err, ResolveError::Parse),
            };
            assert!(ok, "{want}: {err}");
        }
        assert!(resolver.cached_any_age("did:plc:abc").is_none());
        assert!(matches!(
            resolver
                .resolve("did:key:zabc", Freshness::Cached)
                .await
                .unwrap_err(),
            ResolveError::Unsupported
        ));
        assert!(matches!(
            resolver
                .resolve("did:plc:../x", Freshness::Cached)
                .await
                .unwrap_err(),
            ResolveError::Unsupported
        ));
    }

    #[tokio::test]
    async fn a_redirecting_directory_is_a_failed_resolution() {
        let (stub, resolver, _clock) = setup().await;
        stub.script(
            "GET",
            "/did:plc:abc",
            [Reply::status(301).header("location", &format!("{}/elsewhere", stub.url()))],
        );
        let err = resolver
            .resolve("did:plc:abc", Freshness::Fresh)
            .await
            .unwrap_err();
        assert!(
            matches!(err, ResolveError::Fetch(FetchError::Redirect(301))),
            "{err}"
        );
        assert!(stub.requests_to("/elsewhere").is_empty());
    }

    #[sqlx::test]
    async fn fallback_goes_fresh_then_cached_then_stored(pool: sqlx::PgPool) {
        let (stub, resolver, clock) = setup().await;
        // Nothing anywhere.
        stub.script("GET", "/did:plc:abc", [Reply::status(500)]);
        assert!(
            resolver
                .resolve_with_fallback("did:plc:abc", &pool)
                .await
                .unwrap()
                .is_none()
        );

        // Stored only.
        sqlx::query(
            "INSERT INTO stored_did_document (did, document, handle, resolved_at)
             VALUES ($1, $2, 'alice.example', clock_timestamp())",
        )
        .bind("did:plc:abc")
        .bind(doc_json("did:plc:abc", "https://stored.example"))
        .execute(&pool)
        .await
        .unwrap();
        let (doc, source) = resolver
            .resolve_with_fallback("did:plc:abc", &pool)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(source, Source::Stored);
        assert_eq!(
            doc.pds_endpoint().unwrap().host_str(),
            Some("stored.example")
        );

        // Fresh works: it wins and fills the cache.
        stub.script(
            "GET",
            "/did:plc:abc",
            [
                Reply::json(200, &doc_json("did:plc:abc", "https://fresh.example")),
                Reply::status(503),
            ],
        );
        let (doc, source) = resolver
            .resolve_with_fallback("did:plc:abc", &pool)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(source, Source::Fresh);
        assert_eq!(
            doc.pds_endpoint().unwrap().host_str(),
            Some("fresh.example")
        );

        // Fresh fails a day later: the stale cache entry beats the stored one.
        clock.advance(TimeDelta::days(1));
        let (doc, source) = resolver
            .resolve_with_fallback("did:plc:abc", &pool)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(source, Source::Cached);
        assert_eq!(
            doc.pds_endpoint().unwrap().host_str(),
            Some("fresh.example")
        );
    }
}
