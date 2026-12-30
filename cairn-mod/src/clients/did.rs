//! DID resolution.
//!
//! - **Methods.** `did:plc` from the PLC directory ([`PLC_DIRECTORY`]),
//!   `did:web` from `https://<host>/.well-known/did.json`, or
//!   `https://<host>/<path…>/did.json` when the DID has path components.
//!   Every fetch goes through the hardened client (https only, public
//!   addresses, no redirects) with [`DOC_LIMITS`]. A document whose `id` is
//!   not the DID asked for is a failed resolution.
//! - **Cache.** A resolved document is cached for [`CACHE_TTL`] (5 min)
//!   from its fetch's start. [`Freshness::Cached`] answers from a live
//!   entry; [`Freshness::Fresh`] always fetches (the purge's confirmation
//!   needs it), and refreshes the entry on success. A write never
//!   replaces an entry whose fetch started later (newest-fetch-start-wins).
//!   Expired entries are kept, so a caller that needs *any* answer can fall
//!   back to one, up to [`CACHE_MAX_DOCS`] documents and [`CACHE_MAX_BYTES`]:
//!   anyone can have cairn resolve a DID, so past either the oldest go. Clones share the cache; `serve` hands the relay log and
//!   the intake clones of one resolver, so a takedown's fresh fetch
//!   refreshes the relay log's entry.
//! - **Relay verification.**
//!   [`DidResolver::current`] and [`DidResolver::current_for_relay`] read
//!   the cache without ever fetching (the relay consumer's view; the latter
//!   also honours that relay's last `#identity`,
//!   [`DidResolver::note_identity`]); [`DidResolver::worker_fetch`] is the
//!   relay worker's fetch, with its start on the database clock and the
//!   per-DID `last_fresh_at`.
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
    max_bytes: 64 * 1024,
};

/// The most documents the cache holds.
pub const CACHE_MAX_DOCS: usize = 10_000;
/// The most memory the cached documents may take, by `DidDocument::weight`.
pub const CACHE_MAX_BYTES: usize = 32 * 1024 * 1024;
/// The longest `publicKeyMultibase` read as a key (one is about 50
/// characters). Decoding base58 takes time quadratic in its length.
pub const MAX_MULTIKEY_BYTES: usize = 128;

/// The service id of a PDS endpoint.
pub const ATPROTO_PDS: &str = "atproto_pds";
/// The service id of an appview endpoint (prism's).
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
    /// `atproto_label`), in either id form. `None` when absent, or longer
    /// than any key ([`MAX_MULTIKEY_BYTES`]).
    pub fn verification_key(&self, fragment: &str) -> Option<&str> {
        self.verification_method
            .iter()
            .find(|m| self.names(&m.id, fragment))
            .and_then(|m| m.public_key_multibase.as_deref())
            .filter(|k| k.len() <= MAX_MULTIKEY_BYTES)
    }

    /// About how much memory the document takes, in bytes.
    fn weight(&self) -> usize {
        fn value(v: &serde_json::Value) -> usize {
            let own = size_of::<serde_json::Value>();
            own + match v {
                serde_json::Value::String(s) => s.len(),
                serde_json::Value::Array(a) => a.iter().map(value).sum(),
                serde_json::Value::Object(o) => {
                    o.iter().map(|(k, v)| 48 + k.len() + value(v)).sum()
                }
                _ => 0,
            }
        }
        let aka = |a: &String| size_of::<String>() + a.len();
        let method = |m: &VerificationMethod| {
            size_of::<VerificationMethod>()
                + m.id.len()
                + m.kind.len()
                + m.public_key_multibase.as_ref().map_or(0, String::len)
        };
        let service = |s: &Service| {
            size_of::<Service>() + s.id.len() + s.kind.len() + value(&s.service_endpoint)
        };
        size_of::<Self>()
            + self.id.len()
            + self.also_known_as.iter().map(aka).sum::<usize>()
            + self.verification_method.iter().map(method).sum::<usize>()
            + self.service.iter().map(service).sum::<usize>()
    }

    /// The handle: the first `at://` entry of `alsoKnownAs`, unless it holds
    /// U+0000 (no handle does, and no column stores it).
    pub fn handle(&self) -> Option<&str> {
        self.also_known_as
            .iter()
            .find_map(|a| a.strip_prefix("at://"))
            .filter(|h| !h.is_empty() && !h.contains('\0'))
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

/// A fresh resolution's answer for the purge ([`DidResolver::resolve_for_purge`]).
#[derive(Debug, Clone)]
pub enum FreshAnswer {
    /// The DID's current document.
    Document(Arc<DidDocument>),
    /// The PLC directory holds the DID as tombstoned.
    Tombstoned,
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
    /// When the fetch that produced it started (the process clock). The
    /// entry's age, newest-fetch-start-wins writes and the per-relay
    /// `#identity` rule all use it.
    started_at: DateTime<Utc>,
}

/// The cached documents, bounded.
#[derive(Debug, Default)]
struct Cache {
    docs: HashMap<String, Entry>,
    /// The documents' [`DidDocument::weight`] in all.
    bytes: usize,
}

impl Cache {
    fn get(&self, did: &str) -> Option<&Entry> {
        self.docs.get(did)
    }

    fn insert(&mut self, did: &str, entry: Entry) {
        self.bytes += entry.doc.weight();
        if let Some(old) = self.docs.insert(did.to_owned(), entry) {
            self.bytes -= old.doc.weight();
        }
        if self.docs.len() <= CACHE_MAX_DOCS && self.bytes <= CACHE_MAX_BYTES {
            return;
        }
        // A tenth goes at once, so a full cache is not sorted at every
        // insert.
        let mut by_age: Vec<(DateTime<Utc>, String)> = self
            .docs
            .iter()
            .map(|(k, e)| (e.started_at, k.clone()))
            .collect();
        by_age.sort_unstable();
        for (_, k) in by_age {
            if self.docs.len() <= CACHE_MAX_DOCS / 10 * 9 && self.bytes <= CACHE_MAX_BYTES / 10 * 9
            {
                break;
            }
            if let Some(gone) = self.docs.remove(&k) {
                self.bytes -= gone.doc.weight();
            }
        }
    }
}

/// A current document (no older than [`CACHE_TTL`]) and when its fetch
/// started.
#[derive(Debug, Clone)]
pub struct Current {
    /// The document.
    pub doc: Arc<DidDocument>,
    /// Its fetch's start, process clock.
    pub started_at: DateTime<Utc>,
}

/// A relay worker's fetch: the document, and its
/// start on both clocks.
#[derive(Debug, Clone)]
pub struct WorkerFetch {
    /// The document.
    pub doc: Arc<DidDocument>,
    /// The database clock (`clock_timestamp()`) read just before the fetch
    /// was sent: a parked bundle settles against it only if parked earlier.
    pub db_started_at: DateTime<Utc>,
    /// The process clock at the same point (the cache entry's start).
    pub started_at: DateTime<Utc>,
}

/// Why a worker fetch failed.
#[derive(Debug, thiserror::Error)]
pub enum WorkerFetchError {
    /// Reading the database clock failed (nothing was fetched).
    #[error("database: {0}")]
    Db(#[from] sqlx::Error),
    /// The resolution failed.
    #[error("{0}")]
    Resolve(#[from] ResolveError),
}

/// The resolver: fetches, the cache, the fallback order.
#[derive(Debug, Clone)]
pub struct DidResolver {
    http: HttpClient,
    plc: Url,
    cache: Arc<Mutex<Cache>>,
    /// Per DID: when the relay worker last fetched it (process clock).
    /// Set only by [`DidResolver::worker_fetch`].
    last_fresh: Arc<Mutex<HashMap<String, DateTime<Utc>>>>,
    /// Per (relay, DID): when that relay last delivered `#identity` for the
    /// DID (process clock; in memory only).
    identity_seen: Arc<Mutex<IdentitySeen>>,
    clock: Arc<dyn Clock>,
    /// Test builds only: a stub host every `did:web` document is read from
    /// ([`DidResolver::with_did_web_host`]).
    #[cfg(test)]
    web_host: Option<Url>,
}

/// `(relay, DID)` → when that relay last delivered `#identity` for the DID.
type IdentitySeen = HashMap<(String, String), DateTime<Utc>>;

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
            last_fresh: Arc::default(),
            identity_seen: Arc::default(),
            clock,
            #[cfg(test)]
            web_host: None,
        }
    }

    /// Test builds only: read every `did:web` document from the stub at
    /// `host` (an `http://` loopback base) instead of its `https://` host:
    /// `did:web:a.example` from `<host>/a.example/.well-known/did.json`,
    /// `did:web:a.example:u:x` from `<host>/a.example/u/x/did.json` (the
    /// DID's host, with its port when it has one, becomes the first path
    /// segment). Everything else about the fetch is unchanged.
    #[cfg(test)]
    pub fn with_did_web_host(mut self, host: Url) -> Self {
        self.web_host = Some(host);
        self
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, Cache> {
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn live(&self, started_at: DateTime<Utc>) -> bool {
        self.clock.now() - started_at < TimeDelta::from_std(CACHE_TTL).expect("ttl")
    }

    /// Cache `doc`, fetched from `started_at`, unless the entry already
    /// holds a fetch that started later (newest-fetch-start-wins: an older
    /// fetch finishing last never overwrites a newer one).
    fn store(&self, did: &str, doc: Arc<DidDocument>, started_at: DateTime<Utc>) {
        let mut cache = self.cache();
        if cache.get(did).is_some_and(|e| e.started_at > started_at) {
            return;
        }
        cache.insert(did, Entry { doc, started_at });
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
            let url = did_web_url(did)?;
            #[cfg(test)]
            if let Some(host) = &self.web_host {
                let authority = match (url.host_str(), url.port()) {
                    (Some(h), Some(p)) => format!("{h}:{p}"),
                    (Some(h), None) => h.to_owned(),
                    (None, _) => return Err(ResolveError::Unsupported),
                };
                let base = host.as_str().trim_end_matches('/');
                return Url::parse(&format!("{base}/{authority}{}", url.path()))
                    .map_err(|_| ResolveError::Unsupported);
            }
            Ok(url)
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

    /// `did`'s document fetched now, kept whole as JSON (every member, not
    /// only the parts [`DidDocument`] reads): a `2xx` answer whose body is a
    /// JSON object whose `id` is the DID. Not cached.
    ///
    /// # Errors
    ///
    /// The fetch failed, or the body is not such a document.
    pub async fn fetch_whole(&self, did: &str) -> Result<serde_json::Value, ResolveError> {
        let url = self.document_url(did)?;
        let answer = self.http.get(&url, HeaderMap::new(), DOC_LIMITS).await?;
        if !(200..300).contains(&answer.status) {
            return Err(ResolveError::Status(answer.status));
        }
        let doc: serde_json::Value =
            serde_json::from_slice(&answer.body).map_err(|_| ResolveError::Parse)?;
        if !doc.is_object() {
            return Err(ResolveError::Parse);
        }
        if doc.get("id").and_then(serde_json::Value::as_str) != Some(did) {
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
            && let Some(doc) = self.current(did).map(|c| c.doc)
        {
            return Ok(doc);
        }
        let started_at = self.clock.now();
        let doc = Arc::new(self.fetch(did).await?);
        self.store(did, doc.clone(), started_at);
        Ok(doc)
    }

    /// A fresh resolution for the deleted-account purge's confirmation:
    /// always fetched, never the cache or a stored document. The PLC
    /// directory answers `410` for a tombstoned `did:plc`, which is
    /// [`FreshAnswer::Tombstoned`]; every other failure is an error (a failed
    /// check, never a confirmation).
    ///
    /// # Errors
    ///
    /// The resolution failed.
    pub async fn resolve_for_purge(&self, did: &str) -> Result<FreshAnswer, ResolveError> {
        match self.resolve(did, Freshness::Fresh).await {
            Ok(doc) => Ok(FreshAnswer::Document(doc)),
            Err(ResolveError::Status(410)) if did.starts_with("did:plc:") => {
                Ok(FreshAnswer::Tombstoned)
            }
            Err(e) => Err(e),
        }
    }

    /// The cached document for `did`, however old.
    pub fn cached_any_age(&self, did: &str) -> Option<Arc<DidDocument>> {
        self.cache().get(did).map(|e| e.doc.clone())
    }

    /// The current document for `did`: the cached one when its fetch started
    /// less than [`CACHE_TTL`] ago. Never fetches (the
    /// consumer never waits on the network).
    pub fn current(&self, did: &str) -> Option<Current> {
        self.cache()
            .get(did)
            .filter(|e| self.live(e.started_at))
            .map(|e| Current {
                doc: e.doc.clone(),
                started_at: e.started_at,
            })
    }

    /// The current document for `did` as relay `relay` may use it: current,
    /// and fetched from a start after that relay's last `#identity` for the
    /// DID, if any. Never fetches.
    pub fn current_for_relay(&self, relay: &str, did: &str) -> Option<Current> {
        let current = self.current(did)?;
        let seen = self
            .identity_seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(relay.to_owned(), did.to_owned()))
            .copied();
        match seen {
            Some(t) if current.started_at <= t => None,
            _ => Some(current),
        }
    }

    /// Record that `relay` delivered `#identity` for `did` now (a tracked
    /// DID): until a fetch that starts later, that relay's frames for the
    /// DID have no current document. Other relays are unaffected.
    pub fn note_identity(&self, relay: &str, did: &str) {
        let mut seen = self
            .identity_seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        seen.insert((relay.to_owned(), did.to_owned()), self.clock.now());
        // One older than the TTL rules out no document still current.
        if seen.len() > CACHE_MAX_DOCS {
            seen.retain(|_, t| self.live(*t));
        }
    }

    /// The resolver's process clock now: the clock [`Self::last_fresh_at`]
    /// and every cache entry's start are read on (the deferral worker's
    /// once-per-60-s bound and fetch budgets compare against it).
    pub fn now(&self) -> DateTime<Utc> {
        self.clock.now()
    }

    /// When the relay worker last fetched `did` (process clock), if it has.
    pub fn last_fresh_at(&self, did: &str) -> Option<DateTime<Utc>> {
        self.last_fresh
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(did)
            .copied()
    }

    /// The relay worker's fetch: reads the
    /// database clock just before sending, fetches fresh, caches the
    /// document (newest-fetch-start-wins) and sets the DID's
    /// `last_fresh_at` to this fetch's start, whether or not it succeeded,
    /// so the worker's once-per-60-s bound counts every attempt. Only these
    /// fetches set `last_fresh_at` or carry a database-clock start; a
    /// [`Freshness::Fresh`] resolution elsewhere refreshes the cache only.
    ///
    /// # Errors
    ///
    /// The database clock could not be read, or the resolution failed.
    pub async fn worker_fetch(
        &self,
        pool: &sqlx::PgPool,
        did: &str,
    ) -> Result<WorkerFetch, WorkerFetchError> {
        let db_started_at: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(pool)
            .await?;
        let started_at = self.clock.now();
        {
            let mut last = self
                .last_fresh
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            last.insert(did.to_owned(), started_at);
            // Read only for the once-per-60-s bound.
            if last.len() > CACHE_MAX_DOCS {
                last.retain(|_, t| self.live(*t));
            }
        }
        let doc = Arc::new(self.fetch(did).await?);
        self.store(did, doc.clone(), started_at);
        Ok(WorkerFetch {
            doc,
            db_started_at,
            started_at,
        })
    }

    /// A fresh resolution, else the cached document however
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

/// Keep `doc`, with its handle, as the document stored with the subject's
/// snapshot (for a record subject the author's DID document; for
/// an account subject its DID document and handle), replacing an older one;
/// `resolved_at` on the database clock. Called after the chain-tip lock, so
/// two event transactions never wait on each other's row here while one of
/// them waits for that lock. The account's owner writes the document, so
/// U+0000 in it is stored as U+FFFD ([`crate::model::text`]) and never fails
/// the event it is stored with.
///
/// # Errors
///
/// The statement failed.
pub async fn store_with_snapshot(
    conn: &mut sqlx::PgConnection,
    doc: &DidDocument,
) -> Result<(), sqlx::Error> {
    let document = serde_json::to_value(doc).map_err(|e| sqlx::Error::Encode(Box::new(e)))?;
    let document = crate::model::text::storable_json(document);
    sqlx::query(
        "INSERT INTO stored_did_document (did, document, handle, resolved_at)
         VALUES ($1, $2, $3, clock_timestamp())
         ON CONFLICT (did) DO UPDATE
           SET document = EXCLUDED.document, handle = EXCLUDED.handle,
               resolved_at = EXCLUDED.resolved_at",
    )
    .bind(&doc.id)
    .bind(document)
    .bind(doc.handle())
    .execute(conn)
    .await?;
    Ok(())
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

    /// The cache is bounded in documents and in bytes, the oldest going
    /// first; a document replaced is counted once.
    #[test]
    fn the_cache_is_bounded() {
        let t0 = Utc::now();
        let entry = |id: &str, aka: usize, n: usize| Entry {
            doc: Arc::new(DidDocument {
                id: id.to_owned(),
                also_known_as: vec!["x".repeat(aka)],
                verification_method: Vec::new(),
                service: Vec::new(),
            }),
            started_at: t0 + TimeDelta::seconds(i64::try_from(n).unwrap()),
        };
        let sum = |c: &Cache| c.docs.values().map(|e| e.doc.weight()).sum::<usize>();
        let mut c = Cache::default();
        for n in 0..=CACHE_MAX_DOCS {
            let id = format!("did:web:{n}.example");
            c.insert(&id, entry(&id, 10, n));
            c.insert(&id, entry(&id, 20, n));
        }
        assert_eq!(c.docs.len(), CACHE_MAX_DOCS / 10 * 9);
        assert_eq!(c.bytes, sum(&c));
        assert!(c.get("did:web:0.example").is_none(), "the oldest went");
        assert!(
            c.get(&format!("did:web:{CACHE_MAX_DOCS}.example"))
                .is_some()
        );
        let mut c = Cache::default();
        for n in 0..1000 {
            let id = format!("did:web:{n}.example");
            c.insert(&id, entry(&id, 60_000, n));
            assert!(c.bytes <= CACHE_MAX_BYTES);
        }
        assert_eq!(c.bytes, sum(&c));
        assert!(c.get("did:web:999.example").is_some());
    }

    /// A document over the limit is refused, and a key longer than any real
    /// one is no key.
    #[tokio::test]
    async fn an_oversized_document_or_key_is_not_read() {
        let (stub, r, _) = setup().await;
        let did = "did:plc:xzaaaaaaaaaaaaaaaaaaaaaa";
        let mut long = doc_json(did, "https://pds.example");
        long["verificationMethod"][0]["publicKeyMultibase"] =
            format!("z{}", "1".repeat(MAX_MULTIKEY_BYTES)).into();
        let mut huge = doc_json(did, "https://pds.example");
        huge["alsoKnownAs"] = serde_json::json!(["x".repeat(DOC_LIMITS.max_bytes)]);
        stub.script(
            "GET",
            &format!("/{did}"),
            [Reply::json(200, &long), Reply::json(200, &huge)],
        );
        let d = r.resolve(did, Freshness::Fresh).await.unwrap();
        assert_eq!(d.verification_key("atproto"), None);
        assert_eq!(d.verification_key("atproto_label"), Some("zLabel"));
        assert!(matches!(
            r.resolve(did, Freshness::Fresh).await,
            Err(ResolveError::Fetch(_))
        ));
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
            "did:plc:xzaaaaaaaaaaaaaaaaaaaaaa",
            "did:web:",
            "did:web:a::b",
            "did:web:a.example#x",
        ] {
            assert!(did_web_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn both_service_id_forms_and_the_handle_are_read() {
        let doc: DidDocument = serde_json::from_value(doc_json(
            "did:plc:abczaaaaaaaaaaaaaaaaaaaa",
            "https://pds.example",
        ))
        .unwrap();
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
        other.service[1].id = "did:plc:zzzzaaaaaaaaaaaaaaaaaaaa#bsky_appview".into();
        assert!(other.appview_endpoint().is_none());
        // `#atproto` does not match `#atproto_pds` or `#atproto_label`.
        assert!(doc.service_endpoint("atproto").is_none());
    }

    #[tokio::test]
    async fn the_cache_serves_within_the_ttl_and_refetches_after() {
        let (stub, resolver, clock) = setup().await;
        stub.script(
            "GET",
            "/did:plc:abczaaaaaaaaaaaaaaaaaaaa",
            [
                Reply::json(
                    200,
                    &doc_json("did:plc:abczaaaaaaaaaaaaaaaaaaaa", "https://one.example"),
                ),
                Reply::json(
                    200,
                    &doc_json("did:plc:abczaaaaaaaaaaaaaaaaaaaa", "https://two.example"),
                ),
            ],
        );
        let a = resolver
            .resolve("did:plc:abczaaaaaaaaaaaaaaaaaaaa", Freshness::Cached)
            .await
            .unwrap();
        assert_eq!(a.pds_endpoint().unwrap().host_str(), Some("one.example"));
        clock.advance(TimeDelta::seconds(299));
        let b = resolver
            .resolve("did:plc:abczaaaaaaaaaaaaaaaaaaaa", Freshness::Cached)
            .await
            .unwrap();
        assert_eq!(b.pds_endpoint().unwrap().host_str(), Some("one.example"));
        assert_eq!(stub.requests().len(), 1, "served from the cache");
        clock.advance(TimeDelta::seconds(2));
        let c = resolver
            .resolve("did:plc:abczaaaaaaaaaaaaaaaaaaaa", Freshness::Cached)
            .await
            .unwrap();
        assert_eq!(c.pds_endpoint().unwrap().host_str(), Some("two.example"));
        assert_eq!(stub.requests().len(), 2, "refetched after 5 minutes");
    }

    /// The non-fetching accessor serves only a live entry, and
    /// never fetches.
    #[tokio::test]
    async fn the_current_document_never_fetches_and_ends_at_the_ttl() {
        let (stub, resolver, clock) = setup().await;
        stub.script(
            "GET",
            "/did:plc:abczaaaaaaaaaaaaaaaaaaaa",
            [Reply::json(
                200,
                &doc_json("did:plc:abczaaaaaaaaaaaaaaaaaaaa", "https://one.example"),
            )],
        );
        assert!(
            resolver
                .current("did:plc:abczaaaaaaaaaaaaaaaaaaaa")
                .is_none()
        );
        assert!(stub.requests().is_empty(), "no fetch on a miss");
        resolver
            .resolve("did:plc:abczaaaaaaaaaaaaaaaaaaaa", Freshness::Cached)
            .await
            .unwrap();
        let t0 = clock.now();
        let c = resolver
            .current("did:plc:abczaaaaaaaaaaaaaaaaaaaa")
            .unwrap();
        assert_eq!(c.started_at, t0);
        clock.advance(TimeDelta::seconds(299));
        assert!(
            resolver
                .current("did:plc:abczaaaaaaaaaaaaaaaaaaaa")
                .is_some()
        );
        clock.advance(TimeDelta::seconds(1));
        assert!(
            resolver
                .current("did:plc:abczaaaaaaaaaaaaaaaaaaaa")
                .is_none(),
            "past CACHE_TTL"
        );
        assert!(
            resolver
                .current_for_relay("wss://r1", "did:plc:abczaaaaaaaaaaaaaaaaaaaa")
                .is_none()
        );
        assert!(
            resolver
                .cached_any_age("did:plc:abczaaaaaaaaaaaaaaaaaaaa")
                .is_some(),
            "still there for callers that take any age"
        );
        assert_eq!(stub.requests().len(), 1, "the accessor never fetched");
    }

    /// An older fetch finishing last does not overwrite a newer
    /// one.
    #[tokio::test]
    async fn an_older_fetch_finishing_last_never_overwrites_a_newer_one() {
        let (stub, resolver, clock) = setup().await;
        stub.script(
            "GET",
            "/did:plc:abczaaaaaaaaaaaaaaaaaaaa",
            [
                Reply::json(
                    200,
                    &doc_json("did:plc:abczaaaaaaaaaaaaaaaaaaaa", "https://old.example"),
                )
                .delay(Duration::from_millis(400)),
                Reply::json(
                    200,
                    &doc_json("did:plc:abczaaaaaaaaaaaaaaaaaaaa", "https://new.example"),
                ),
            ],
        );
        let older = {
            let r = resolver.clone();
            tokio::spawn(async move {
                r.resolve("did:plc:abczaaaaaaaaaaaaaaaaaaaa", Freshness::Fresh)
                    .await
            })
        };
        while stub.requests().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        clock.advance(TimeDelta::seconds(1));
        let newer = resolver
            .resolve("did:plc:abczaaaaaaaaaaaaaaaaaaaa", Freshness::Fresh)
            .await
            .unwrap();
        assert_eq!(
            newer.pds_endpoint().unwrap().host_str(),
            Some("new.example")
        );
        let old = older.await.unwrap().unwrap();
        assert_eq!(
            old.pds_endpoint().unwrap().host_str(),
            Some("old.example"),
            "it finished last"
        );
        let c = resolver
            .current("did:plc:abczaaaaaaaaaaaaaaaaaaaa")
            .unwrap();
        assert_eq!(
            c.doc.pds_endpoint().unwrap().host_str(),
            Some("new.example"),
            "the newer fetch's start wins"
        );
        assert_eq!(c.started_at, clock.now());
    }

    /// Only the worker's fetch sets `last_fresh_at` and carries a
    /// database-clock start; a `Fresh` fetch on the takedown path refreshes
    /// the cache and sets neither.
    #[crate::testing::cairn_test]
    async fn only_a_worker_fetch_sets_last_fresh_at_and_a_database_start(pool: sqlx::PgPool) {
        let (stub, resolver, clock) = setup().await;
        stub.script(
            "GET",
            "/did:plc:abczaaaaaaaaaaaaaaaaaaaa",
            [
                Reply::json(
                    200,
                    &doc_json("did:plc:abczaaaaaaaaaaaaaaaaaaaa", "https://one.example"),
                ),
                Reply::json(
                    200,
                    &doc_json("did:plc:abczaaaaaaaaaaaaaaaaaaaa", "https://two.example"),
                ),
            ],
        );
        resolver
            .resolve("did:plc:abczaaaaaaaaaaaaaaaaaaaa", Freshness::Fresh)
            .await
            .unwrap();
        assert!(
            resolver
                .current("did:plc:abczaaaaaaaaaaaaaaaaaaaa")
                .is_some(),
            "the cache is refreshed"
        );
        assert_eq!(
            resolver.last_fresh_at("did:plc:abczaaaaaaaaaaaaaaaaaaaa"),
            None
        );

        clock.advance(TimeDelta::seconds(10));
        let before: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&pool)
            .await
            .unwrap();
        let w = resolver
            .worker_fetch(&pool, "did:plc:abczaaaaaaaaaaaaaaaaaaaa")
            .await
            .unwrap();
        let after: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(before <= w.db_started_at && w.db_started_at <= after);
        assert_eq!(w.started_at, clock.now());
        assert_eq!(
            resolver.last_fresh_at("did:plc:abczaaaaaaaaaaaaaaaaaaaa"),
            Some(clock.now())
        );
        assert_eq!(
            resolver
                .current("did:plc:abczaaaaaaaaaaaaaaaaaaaa")
                .unwrap()
                .doc
                .pds_endpoint()
                .unwrap()
                .host_str(),
            Some("two.example")
        );
        // A failed worker fetch still counts toward its once-per-60-s bound.
        stub.script(
            "GET",
            "/did:plc:abczaaaaaaaaaaaaaaaaaaaa",
            [Reply::status(500)],
        );
        clock.advance(TimeDelta::seconds(61));
        assert!(
            resolver
                .worker_fetch(&pool, "did:plc:abczaaaaaaaaaaaaaaaaaaaa")
                .await
                .is_err()
        );
        assert_eq!(
            resolver.last_fresh_at("did:plc:abczaaaaaaaaaaaaaaaaaaaa"),
            Some(clock.now())
        );
    }

    /// Relay A's `#identity` makes no document current for A
    /// until a fetch that starts later; relay B is unaffected.
    #[tokio::test]
    async fn an_identity_frame_holds_back_only_its_own_relay() {
        let (stub, resolver, clock) = setup().await;
        stub.script(
            "GET",
            "/did:plc:abczaaaaaaaaaaaaaaaaaaaa",
            [Reply::json(
                200,
                &doc_json("did:plc:abczaaaaaaaaaaaaaaaaaaaa", "https://one.example"),
            )],
        );
        resolver
            .resolve("did:plc:abczaaaaaaaaaaaaaaaaaaaa", Freshness::Fresh)
            .await
            .unwrap();
        assert!(
            resolver
                .current_for_relay("wss://a", "did:plc:abczaaaaaaaaaaaaaaaaaaaa")
                .is_some()
        );
        clock.advance(TimeDelta::seconds(1));
        resolver.note_identity("wss://a", "did:plc:abczaaaaaaaaaaaaaaaaaaaa");
        assert!(
            resolver
                .current_for_relay("wss://a", "did:plc:abczaaaaaaaaaaaaaaaaaaaa")
                .is_none()
        );
        assert!(
            resolver
                .current_for_relay("wss://b", "did:plc:abczaaaaaaaaaaaaaaaaaaaa")
                .is_some()
        );
        // A fetch that starts at the same instant is not later.
        resolver
            .resolve("did:plc:abczaaaaaaaaaaaaaaaaaaaa", Freshness::Fresh)
            .await
            .unwrap();
        assert!(
            resolver
                .current_for_relay("wss://a", "did:plc:abczaaaaaaaaaaaaaaaaaaaa")
                .is_none()
        );
        clock.advance(TimeDelta::seconds(1));
        resolver
            .resolve("did:plc:abczaaaaaaaaaaaaaaaaaaaa", Freshness::Fresh)
            .await
            .unwrap();
        assert!(
            resolver
                .current_for_relay("wss://a", "did:plc:abczaaaaaaaaaaaaaaaaaaaa")
                .is_some()
        );
    }

    #[tokio::test]
    async fn fresh_mode_bypasses_the_cache_and_updates_it() {
        let (stub, resolver, _clock) = setup().await;
        stub.script(
            "GET",
            "/did:plc:abczaaaaaaaaaaaaaaaaaaaa",
            [
                Reply::json(
                    200,
                    &doc_json("did:plc:abczaaaaaaaaaaaaaaaaaaaa", "https://one.example"),
                ),
                Reply::json(
                    200,
                    &doc_json("did:plc:abczaaaaaaaaaaaaaaaaaaaa", "https://two.example"),
                ),
            ],
        );
        resolver
            .resolve("did:plc:abczaaaaaaaaaaaaaaaaaaaa", Freshness::Cached)
            .await
            .unwrap();
        let fresh = resolver
            .resolve("did:plc:abczaaaaaaaaaaaaaaaaaaaa", Freshness::Fresh)
            .await
            .unwrap();
        assert_eq!(
            fresh.pds_endpoint().unwrap().host_str(),
            Some("two.example")
        );
        assert_eq!(stub.requests().len(), 2);
        let cached = resolver
            .resolve("did:plc:abczaaaaaaaaaaaaaaaaaaaa", Freshness::Cached)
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
            "/did:plc:abczaaaaaaaaaaaaaaaaaaaa",
            [
                Reply::json(
                    200,
                    &doc_json("did:plc:otherzaaaaaaaaaaaaaaaaaa", "https://x.example"),
                ),
                Reply::status(404),
                Reply::status(200).body("not json"),
            ],
        );
        for want in ["id", "status", "parse"] {
            let err = resolver
                .resolve("did:plc:abczaaaaaaaaaaaaaaaaaaaa", Freshness::Cached)
                .await
                .unwrap_err();
            let ok = match want {
                "id" => matches!(err, ResolveError::WrongId),
                "status" => matches!(err, ResolveError::Status(404)),
                _ => matches!(err, ResolveError::Parse),
            };
            assert!(ok, "{want}: {err}");
        }
        assert!(
            resolver
                .cached_any_age("did:plc:abczaaaaaaaaaaaaaaaaaaaa")
                .is_none()
        );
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
            "/did:plc:abczaaaaaaaaaaaaaaaaaaaa",
            [Reply::status(301).header("location", &format!("{}/elsewhere", stub.url()))],
        );
        let err = resolver
            .resolve("did:plc:abczaaaaaaaaaaaaaaaaaaaa", Freshness::Fresh)
            .await
            .unwrap_err();
        assert!(
            matches!(err, ResolveError::Fetch(FetchError::Redirect(301))),
            "{err}"
        );
        assert!(stub.requests_to("/elsewhere").is_empty());
    }

    /// U+0000 in a document neither stops it resolving nor being stored.
    #[crate::testing::cairn_test]
    async fn a_document_holding_nul_is_stored(pool: sqlx::PgPool) {
        const DID: &str = "did:plc:abczaaaaaaaaaaaaaaaaaaaa";
        let mut json = doc_json(DID, "https://pds.example");
        json["alsoKnownAs"] = serde_json::json!(["at://alice\u{0}.example"]);
        json["service"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({"id": "#x\u{0}", "type": "T",
                "serviceEndpoint": {"k\u{0}": "v\u{0}"}}));
        let doc: DidDocument = serde_json::from_value(json).unwrap();
        assert_eq!(doc.handle(), None);
        store_with_snapshot(&mut pool.acquire().await.unwrap(), &doc)
            .await
            .unwrap();
        let stored = load_stored(&pool, DID).await.unwrap().unwrap();
        assert_eq!(stored.pds_endpoint(), doc.pds_endpoint());
        assert_eq!(
            stored.verification_key("atproto"),
            doc.verification_key("atproto")
        );
    }

    #[crate::testing::cairn_test]
    async fn fallback_goes_fresh_then_cached_then_stored(pool: sqlx::PgPool) {
        let (stub, resolver, clock) = setup().await;
        // Nothing anywhere.
        stub.script(
            "GET",
            "/did:plc:abczaaaaaaaaaaaaaaaaaaaa",
            [Reply::status(500)],
        );
        assert!(
            resolver
                .resolve_with_fallback("did:plc:abczaaaaaaaaaaaaaaaaaaaa", &pool)
                .await
                .unwrap()
                .is_none()
        );

        // Stored only.
        sqlx::query(
            "INSERT INTO stored_did_document (did, document, handle, resolved_at)
             VALUES ($1, $2, 'alice.example', clock_timestamp())",
        )
        .bind("did:plc:abczaaaaaaaaaaaaaaaaaaaa")
        .bind(doc_json(
            "did:plc:abczaaaaaaaaaaaaaaaaaaaa",
            "https://stored.example",
        ))
        .execute(&pool)
        .await
        .unwrap();
        let (doc, source) = resolver
            .resolve_with_fallback("did:plc:abczaaaaaaaaaaaaaaaaaaaa", &pool)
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
            "/did:plc:abczaaaaaaaaaaaaaaaaaaaa",
            [
                Reply::json(
                    200,
                    &doc_json("did:plc:abczaaaaaaaaaaaaaaaaaaaa", "https://fresh.example"),
                ),
                Reply::status(503),
            ],
        );
        let (doc, source) = resolver
            .resolve_with_fallback("did:plc:abczaaaaaaaaaaaaaaaaaaaa", &pool)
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
            .resolve_with_fallback("did:plc:abczaaaaaaaaaaaaaaaaaaaa", &pool)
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
