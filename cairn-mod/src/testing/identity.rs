//! Identity stubs for relay verification tests (relay-verification,
//!): a PLC directory and a `did:web` host, both [`StubServer`]s, and a
//! resolver reading from them.
//!
//! **A current document without the consumer fetching.** The consumer only
//! reads the resolver's cache ([`DidResolver::current_for_relay`]). A test
//! makes an author's document current with [`Identity::make_current`]: it
//! scripts the document (naming the repo's key as `#atproto`) at the stub
//! and resolves it once, fresh, through the resolver, as the relay worker
//! would. The consumer, holding a clone of [`Identity::resolver`], then has a
//! current document for that author until [`crate::clients::did::CACHE_TTL`]
//! passes on the resolver's clock, and never fetches itself (count requests
//! with [`Identity::fetches`]). No test-only cache insert exists: the
//! document reaches the cache the way production's does.
//!
//! **Controls.** [`Identity::serve_after`] answers a document
//! slowly (a slow document host); [`Identity::answer`] scripts any status
//! for a DID (`429` from a `did:web` host or the PLC directory, a `5xx`
//! from the directory). `did:web` documents are read from the web stub
//! through [`DidResolver::with_did_web_host`].

use std::sync::Arc;
use std::time::Duration;

use url::Url;

use super::stub::{Reply, StubServer};
use crate::clients::did::{DidResolver, Freshness, ResolveError};
use crate::clients::http::{FetchPolicy, HttpClient};
use crate::clock::{Clock, SystemClock};
use crate::relay::signed_repo::Repo;

/// The stubs a test's resolver reads documents from.
#[derive(Debug)]
pub struct Identity {
    /// The PLC directory.
    pub plc: StubServer,
    /// The `did:web` host (every `did:web` DID's host).
    pub web: StubServer,
    /// A resolver over both, on the given clock, allowing loopback http.
    pub resolver: DidResolver,
}

impl Identity {
    /// Both stubs and a resolver on the system clock.
    pub async fn start() -> Self {
        Self::start_with_clock(Arc::new(SystemClock)).await
    }

    /// Both stubs and a resolver on `clock`.
    pub async fn start_with_clock(clock: Arc<dyn Clock>) -> Self {
        let plc = StubServer::start().await;
        let web = StubServer::start().await;
        let resolver = DidResolver::with(
            HttpClient::with_policy(FetchPolicy {
                allow_http: true,
                allow_private: true,
            }),
            Url::parse(&plc.url()).expect("stub url"),
            clock,
        )
        .with_did_web_host(Url::parse(&web.url()).expect("stub url"));
        Self { plc, web, resolver }
    }

    /// The stub and path a DID's document is read from.
    fn route(&self, did: &str) -> (&StubServer, String) {
        if let Some(rest) = did.strip_prefix("did:web:") {
            let mut parts = rest.split(':');
            let host = parts.next().unwrap_or_default().replace("%3A", ":");
            let path: Vec<&str> = parts.collect();
            let tail = if path.is_empty() {
                "/.well-known/did.json".to_owned()
            } else {
                format!("/{}/did.json", path.join("/"))
            };
            (&self.web, format!("/{host}{tail}"))
        } else {
            (&self.plc, format!("/{did}"))
        }
    }

    /// Serve `repo`'s current document (its key as `#atproto`).
    pub fn serve(&self, repo: &Repo) {
        self.serve_after(repo, Duration::ZERO);
    }

    /// Serve `repo`'s current document after `delay` (a slow host).
    pub fn serve_after(&self, repo: &Repo, delay: Duration) {
        self.answer(
            &repo.did(),
            [Reply::json(200, &repo.document()).delay(delay)],
        );
    }

    /// Script `replies` for `did`'s document, in order (the last repeats):
    /// e.g. `Reply::status(429)` or `Reply::status(502)`.
    pub fn answer(&self, did: &str, replies: impl IntoIterator<Item = Reply>) {
        let (stub, path) = self.route(did);
        stub.script("GET", &path, replies);
    }

    /// Serve `repo`'s document and resolve it once, fresh, so the resolver
    /// holds a current document naming the repo's key.
    ///
    /// # Errors
    ///
    /// The resolution failed.
    pub async fn make_current(&self, repo: &Repo) -> Result<(), ResolveError> {
        self.serve(repo);
        self.resolver
            .resolve(&repo.did(), Freshness::Fresh)
            .await
            .map(|_| ())
    }

    /// How many times `did`'s document was requested.
    pub fn fetches(&self, did: &str) -> usize {
        let (stub, path) = self.route(did);
        stub.requests_to(&path).len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay::signed_repo::{AuthorKey, Curve};

    #[tokio::test]
    async fn make_current_puts_the_authors_key_in_the_resolvers_cache() {
        let id = Identity::start().await;
        for did in ["did:plc:identitystubaaaaaaaaaaaa", "did:web:author.example"] {
            let repo = Repo::new(did, AuthorKey::for_did(Curve::P256, did));
            assert!(id.resolver.current(did).is_none());
            id.make_current(&repo).await.unwrap();
            let current = id
                .resolver
                .current_for_relay("wss://r.example", did)
                .unwrap();
            assert_eq!(
                current.doc.verification_key("atproto"),
                Some(repo.key().multibase().as_str()),
                "{did}"
            );
            assert_eq!(id.fetches(did), 1, "{did}");
            // Reading it as the consumer does fetches nothing.
            let _ = id.resolver.current(did);
            assert_eq!(id.fetches(did), 1);
        }
        assert_eq!(
            id.web.requests()[0].path,
            "/author.example/.well-known/did.json"
        );
    }

    #[tokio::test]
    async fn slow_and_refusing_hosts() {
        let id = Identity::start().await;
        let web = Repo::for_did("did:web:slow.example");
        id.serve_after(&web, Duration::from_millis(300));
        let started = std::time::Instant::now();
        id.resolver
            .resolve(&web.did(), Freshness::Fresh)
            .await
            .unwrap();
        assert!(started.elapsed() >= Duration::from_millis(300));

        for (did, status) in [
            ("did:web:busy.example", 429),
            ("did:plc:busydirectoryaaaaaaaaaa", 429),
            ("did:plc:downdirectoryaaaaaaaaaa", 502),
        ] {
            id.answer(did, [Reply::status(status)]);
            let err = id
                .resolver
                .resolve(did, Freshness::Fresh)
                .await
                .unwrap_err();
            assert!(
                matches!(err, ResolveError::Status(s) if s == status),
                "{did}: {err}"
            );
            assert!(id.resolver.current(did).is_none(), "not cached");
        }
        // A did:web with a path and a port is routed to the stub too.
        let pathed = Repo::for_did("did:web:host.example%3A8443:u:alice");
        id.make_current(&pathed).await.unwrap();
        assert_eq!(
            id.web
                .requests_to("/host.example:8443/u/alice/did.json")
                .len(),
            1
        );
    }
}
