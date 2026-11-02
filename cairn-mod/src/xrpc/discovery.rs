//! The two labelers' origins and discovery ( "Origins and
//! discovery", L66).
//!
//! - **Origin by `Host`.** The request's `Host` (or, without one, the URI's
//!   authority), compared case-insensitively with the private labeler's
//!   `public_url` host and port, selects the private origin; **every other
//!   host** is the public origin. A proxy that rewrites `Host` can only make
//!   the private endpoints unreachable, never serve private labels on the
//!   public origin ([`by_host`]).
//! - **DID documents.** Each labeler's document has `#atproto_labeler` at its
//!   own origin and `#atproto_label` with its own key, plus `#atproto` and
//!   `#atproto_pds` when its `repo_key` and `pds_url` are set. cairn serves
//!   `/.well-known/did.json` on a labeler's origin only when that labeler's
//!   DID is `did:web:<that origin's host>` ([`did_web_of`]); neither document
//!   names the other labeler.
//! - **The document check.** 60 s after the listener binds, then hourly, both
//!   labeler DIDs are resolved fresh and compared with the configuration and
//!   the loaded keys ([`check_documents`]); a mismatch or an unresolvable
//!   document logs `event = "labeler_did_document_mismatch"` and is shown by
//!   the status header ([`DocCheck`]) until a check matches. Never an exit.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::Router;
use axum::extract::Request;
use axum::http::header::HOST;
use axum::response::IntoResponse;
use serde_json::json;

use crate::auth::key::SigningKey;
use crate::clients::did::{DidResolver, Freshness};
use crate::config::NormalizedUrl;
use crate::model::labels::{LabelerKind, Labelers};

/// The delay before the first document check.
pub const FIRST_CHECK: Duration = Duration::from_secs(60);
/// The interval between later checks.
pub const CHECK_EVERY: Duration = Duration::from_secs(3600);

/// The `did:web` an origin's host makes (`did:web:<host>`, a port encoded
/// as `%3A`).
pub fn did_web_of(origin: &NormalizedUrl) -> String {
    format!("did:web:{}", origin.authority().replace(':', "%3A"))
}

/// One labeler's identity as published: its DID, origin, label key and
/// optional repo entries.
#[derive(Debug, Clone, Copy)]
pub struct Published<'a> {
    /// The DID.
    pub did: &'a str,
    /// Its `public_url`.
    pub origin: &'a NormalizedUrl,
    /// Its label key.
    pub key: &'a SigningKey,
    /// Its repo's `#atproto` key, when configured.
    pub repo_key: Option<&'a str>,
    /// Its repo's PDS, when configured.
    pub pds_url: Option<&'a NormalizedUrl>,
}

/// A labeler's DID document: `#atproto_label` and `#atproto_labeler`, plus
/// `#atproto` and `#atproto_pds` when set.
pub fn did_document(p: Published<'_>) -> serde_json::Value {
    let did = p.did;
    let mut methods = Vec::new();
    if let Some(repo_key) = p.repo_key {
        methods.push(json!({
            "id": format!("{did}#atproto"),
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": repo_key
        }));
    }
    methods.push(json!({
        "id": format!("{did}#atproto_label"),
        "type": "Multikey",
        "controller": did,
        "publicKeyMultibase": p.key.public_multibase()
    }));
    let mut services = Vec::new();
    if let Some(pds) = p.pds_url {
        services.push(json!({
            "id": "#atproto_pds",
            "type": "AtprotoPersonalDataServer",
            "serviceEndpoint": pds.as_str()
        }));
    }
    services.push(json!({
        "id": "#atproto_labeler",
        "type": "AtprotoLabeler",
        "serviceEndpoint": p.origin.as_str()
    }));
    json!({
        "@context": [
            "https://www.w3.org/ns/did/v1",
            "https://w3id.org/security/multikey/v1"
        ],
        "id": did,
        "verificationMethod": methods,
        "service": services
    })
}

/// The document cairn serves at its origin's `/.well-known/did.json`, if
/// any: only for `did:web:<that origin's host>`.
pub fn served_document(p: Published<'_>) -> Option<serde_json::Value> {
    (p.did == did_web_of(p.origin)).then(|| did_document(p))
}

/// Whether a request's host (`Host`, else the URI authority) is the private
/// labeler's origin.
pub fn is_private_host(req_host: Option<&str>, private_origin: &NormalizedUrl) -> bool {
    let Some(host) = req_host else {
        return false;
    };
    let host = host.trim().to_ascii_lowercase();
    let want = private_origin.authority();
    // An explicit default port names the same origin.
    host == want || host.strip_suffix(":443") == Some(want)
}

/// Route each request to `private` when its host is `private_origin`'s,
/// else to `public`.
pub fn by_host(private_origin: NormalizedUrl, public: Router, private: Router) -> Router {
    Router::new().fallback(move |req: Request| {
        let host = req
            .headers()
            .get(HOST)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
            .or_else(|| req.uri().authority().map(|a| a.as_str().to_owned()));
        let mut target = if is_private_host(host.as_deref(), &private_origin) {
            private.clone()
        } else {
            public.clone()
        };
        async move {
            // A Router is always ready.
            match tower_service::Service::call(&mut target, req).await {
                Ok(r) => r,
                Err(never) => match never {},
            }
            .into_response()
        }
    })
}

/// The last document check's verdict per labeler, for the status header.
#[derive(Debug, Default)]
pub struct DocCheck {
    mismatch: Mutex<[Option<String>; 2]>,
}

fn slot(kind: LabelerKind) -> usize {
    match kind {
        LabelerKind::Public => 0,
        LabelerKind::Private => 1,
    }
}

impl DocCheck {
    /// Record `kind`'s verdict: `None` when its document matched.
    pub fn set(&self, kind: LabelerKind, mismatch: Option<String>) {
        self.mismatch.lock().unwrap_or_else(PoisonError::into_inner)[slot(kind)] = mismatch;
    }

    /// The labelers whose last check did not match, with why.
    pub fn mismatches(&self) -> Vec<(LabelerKind, String)> {
        let m = self.mismatch.lock().unwrap_or_else(PoisonError::into_inner);
        [LabelerKind::Public, LabelerKind::Private]
            .into_iter()
            .filter_map(|k| m[slot(k)].clone().map(|why| (k, why)))
            .collect()
    }
}

/// What one labeler is expected to publish.
#[derive(Debug, Clone)]
pub struct Expected {
    /// Which labeler.
    pub kind: LabelerKind,
    /// Its DID.
    pub did: String,
    /// Its configured origin.
    pub origin: NormalizedUrl,
    /// Its loaded key's multibase.
    pub key_multibase: String,
}

/// Both labelers' expectations from the configuration and the loaded keys.
pub fn expected(
    labelers: &Labelers,
    public: &NormalizedUrl,
    private: &NormalizedUrl,
) -> [Expected; 2] {
    [
        Expected {
            kind: LabelerKind::Public,
            did: labelers.public.did.clone(),
            origin: public.clone(),
            key_multibase: labelers.public.key.public_multibase(),
        },
        Expected {
            kind: LabelerKind::Private,
            did: labelers.private.did.clone(),
            origin: private.clone(),
            key_multibase: labelers.private.key.public_multibase(),
        },
    ]
}

/// Resolve each labeler's DID fresh and compare `#atproto_labeler` with
/// its origin and `#atproto_label` with its key; record and log each
/// verdict.
pub async fn check_documents(resolver: &DidResolver, expected: &[Expected], status: &DocCheck) {
    for e in expected {
        let why = match resolver.resolve(&e.did, Freshness::Fresh).await {
            Err(err) => Some(format!("the document cannot be resolved: {err}")),
            Ok(doc) => {
                let endpoint = doc
                    .service_endpoint("atproto_labeler")
                    .and_then(|u| NormalizedUrl::parse(u.as_str()).ok());
                if endpoint.as_ref() != Some(&e.origin) {
                    Some(format!(
                        "#atproto_labeler is {}, not {}",
                        endpoint.map_or_else(|| "absent".to_owned(), |u| u.to_string()),
                        e.origin
                    ))
                } else if doc.verification_key("atproto_label") != Some(e.key_multibase.as_str()) {
                    Some("#atproto_label is not the loaded label key".to_owned())
                } else {
                    None
                }
            }
        };
        if let Some(why) = &why {
            tracing::warn!(
                event = "labeler_did_document_mismatch",
                labeler = e.kind.as_str(),
                did = %e.did,
                reason = %why,
            );
        }
        status.set(e.kind, why);
    }
}

/// The check task: `first` after it starts (the listener is bound by then),
/// then every `every`.
pub async fn run_document_check(
    resolver: DidResolver,
    expected: [Expected; 2],
    status: Arc<DocCheck>,
    first: Duration,
    every: Duration,
) {
    tokio::time::sleep(first).await;
    loop {
        check_documents(&resolver, &expected, &status).await;
        tokio::time::sleep(every).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clients::http::{FetchPolicy, HttpClient};
    use crate::testing::{Reply, StubServer};

    fn url(s: &str) -> NormalizedUrl {
        NormalizedUrl::https(s).unwrap()
    }

    #[test]
    fn the_private_host_is_matched_exactly_and_everything_else_is_public() {
        let private = url("https://labels-private.mod.example");
        for h in [
            "labels-private.mod.example",
            "LABELS-PRIVATE.mod.EXAMPLE",
            "labels-private.mod.example:443",
        ] {
            assert!(is_private_host(Some(h), &private), "{h}");
        }
        for h in [
            "mod.example",
            "labels-private.mod.example:8443",
            "labels-private.mod.example.evil",
            "127.0.0.1:8080",
            "",
        ] {
            assert!(!is_private_host(Some(h), &private), "{h}");
        }
        assert!(!is_private_host(None, &private));
        let ported = url("https://labels-private.mod.example:8443");
        assert!(is_private_host(
            Some("labels-private.mod.example:8443"),
            &ported
        ));
        assert!(!is_private_host(
            Some("labels-private.mod.example"),
            &ported
        ));
    }

    #[test]
    fn a_document_is_served_only_for_its_own_origins_did_web() {
        let key = SigningKey::from_bytes([3; 32]);
        let origin = url("https://labels-private.mod.example");
        let p = |did| Published {
            did,
            origin: &origin,
            key: &key,
            repo_key: None,
            pds_url: None,
        };
        let doc = served_document(p("did:web:labels-private.mod.example")).unwrap();
        assert_eq!(doc["service"][0]["serviceEndpoint"], origin.as_str());
        assert_eq!(
            doc["verificationMethod"][0]["publicKeyMultibase"],
            key.public_multibase()
        );
        for other in [
            "did:web:mod.example",
            "did:web:other.example",
            "did:plc:abcdefghijklmnopqrstuvwx",
        ] {
            assert!(served_document(p(other)).is_none(), "{other}");
        }
        let ported = url("https://h.example:8443");
        assert_eq!(did_web_of(&ported), "did:web:h.example%3A8443");
    }

    async fn resolver(stub: &StubServer) -> DidResolver {
        DidResolver::with(
            HttpClient::with_policy(FetchPolicy {
                allow_http: true,
                allow_private: true,
            }),
            url::Url::parse(&stub.url()).unwrap(),
            Arc::new(crate::clock::SystemClock),
        )
    }

    #[tokio::test]
    async fn the_check_flags_a_mismatch_until_a_check_matches() {
        let stub = StubServer::start().await;
        let pk = SigningKey::from_bytes([3; 32]);
        let qk = SigningKey::from_bytes([4; 32]);
        let (pub_did, priv_did) = (
            "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa",
            "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb",
        );
        let pub_url = url("https://mod.example");
        let priv_url = url("https://labels-private.mod.example");
        let doc = |did: &str, origin: &NormalizedUrl, key: &SigningKey| {
            did_document(Published {
                did,
                origin,
                key,
                repo_key: None,
                pds_url: None,
            })
        };
        let labelers = Labelers::new(
            pub_did,
            Arc::new(SigningKey::from_bytes([3; 32])),
            priv_did,
            Arc::new(SigningKey::from_bytes([4; 32])),
        );
        let exp = expected(&labelers, &pub_url, &priv_url);
        // First check: the public document is right; the private one names
        // the public origin, then (second check) the wrong key, then (third)
        // is right. The private DID's first answer is also tried once
        // unresolvable below.
        stub.script(
            "GET",
            &format!("/{pub_did}"),
            [
                Reply::json(200, &doc(pub_did, &pub_url, &pk)),
                Reply::json(200, &doc(pub_did, &pub_url, &pk)),
                Reply::json(200, &doc(pub_did, &pub_url, &pk)),
                Reply::json(200, &doc(pub_did, &pub_url, &pk)),
            ],
        );
        stub.script(
            "GET",
            &format!("/{priv_did}"),
            [
                Reply::json(200, &doc(priv_did, &pub_url, &qk)),
                Reply::json(200, &doc(priv_did, &priv_url, &pk)),
                Reply::json(404, &serde_json::json!({})),
                Reply::json(200, &doc(priv_did, &priv_url, &qk)),
            ],
        );
        let r = resolver(&stub).await;
        let status = DocCheck::default();
        check_documents(&r, &exp, &status).await;
        let m = status.mismatches();
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].0, LabelerKind::Private);
        assert!(m[0].1.contains("#atproto_labeler"), "{}", m[0].1);
        check_documents(&r, &exp, &status).await;
        assert!(status.mismatches()[0].1.contains("#atproto_label "));
        check_documents(&r, &exp, &status).await;
        assert!(status.mismatches()[0].1.contains("cannot be resolved"));
        check_documents(&r, &exp, &status).await;
        assert!(status.mismatches().is_empty(), "a matching check clears it");
    }

    #[tokio::test]
    async fn the_task_waits_before_its_first_check() {
        let stub = StubServer::start().await;
        let labelers = Labelers::new(
            "did:plc:cccccccccccccccccccccccc",
            Arc::new(SigningKey::from_bytes([3; 32])),
            "did:plc:dddddddddddddddddddddddd",
            Arc::new(SigningKey::from_bytes([4; 32])),
        );
        let exp = expected(
            &labelers,
            &url("https://a.example"),
            &url("https://b.example"),
        );
        let status = Arc::new(DocCheck::default());
        let task = tokio::spawn(run_document_check(
            resolver(&stub).await,
            exp,
            status.clone(),
            Duration::from_millis(500),
            Duration::from_secs(3600),
        ));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            stub.requests().is_empty(),
            "nothing resolved before the delay"
        );
        tokio::time::sleep(Duration::from_millis(1000)).await;
        assert_eq!(stub.requests().len(), 2, "both labelers resolved once");
        assert_eq!(status.mismatches().len(), 2, "unresolvable: both flagged");
        task.abort();
    }
}
