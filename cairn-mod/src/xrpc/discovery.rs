//! Labeler identities' discovery.
//!
//! - **Origin by `Host`.** The host map ([`super::hosts`]) picks the
//!   identity whose surface a request is served.
//! - **DID documents.** Each identity's document has `#atproto_labeler` at
//!   its own origin and `#atproto_label` with its own key, plus `#atproto`
//!   and `#atproto_pds` when its `repo_key` and `pds_url` are set. cairn
//!   serves `/.well-known/did.json` on an identity's origin only when its DID
//!   is `did:web:<that origin's host>` ([`did_web_of`]) and its document is
//!   cairn-hosted; no document names another identity. The served document
//!   is built from the identity's registry row, its active key read from the
//!   database ([`identity_document`]), so a `pds_url` or
//!   `repo_key` edited after the import is what is served.
//! - **The document check.** 60 s after the listener binds, then hourly, both
//!   labeler DIDs are resolved fresh and compared with the configuration and
//!   the loaded keys ([`check_documents`]); a mismatch or an unresolvable
//!   document logs `event = "labeler_did_document_mismatch"` and is shown by
//!   the status header ([`DocCheck`]) until a check matches. Never an exit.
//!   Each parsed document's `#atproto_label` also goes to the key ring
//!   ([`check_documents_with`]): naming a key the identity
//!   rotated away from blocks its label writes, and the check then runs
//!   every minute until a document names its active key again. Every
//!   further identity of the registry is checked the same way
//!   ([`check_other_documents`]; a cairn-hosted `did:web` is served from the
//!   registry and not fetched), and every identity's published records are
//!   read back with the hourly check.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde_json::json;

use crate::clients::did::{DidResolver, Freshness};
use crate::config::NormalizedUrl;
use crate::model::labeler::keyring::KeyRing;
use crate::model::labeler::registry::{DocMode, Identity};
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
    /// Its label key's multibase; `None` leaves `#atproto_label` out.
    pub label_key: Option<&'a str>,
    /// Its repo's `#atproto` key, when configured.
    pub repo_key: Option<&'a str>,
    /// Its repo's PDS, when configured.
    pub pds_url: Option<&'a NormalizedUrl>,
    /// Its account's handle, when stored: `alsoKnownAs: ["at://<handle>"]`.
    pub handle: Option<&'a str>,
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
    if let Some(label_key) = p.label_key {
        methods.push(json!({
            "id": format!("{did}#atproto_label"),
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": label_key
        }));
    }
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
    let mut doc = json!({
        "@context": [
            "https://www.w3.org/ns/did/v1",
            "https://w3id.org/security/multikey/v1"
        ],
        "id": did,
        "verificationMethod": methods,
        "service": services
    });
    // Only when a handle is stored, so a document without one is unchanged.
    if let (Some(h), Some(o)) = (p.handle, doc.as_object_mut()) {
        o.insert("alsoKnownAs".into(), json!([format!("at://{h}")]));
    }
    doc
}

/// The DID `/.well-known/atproto-did` answers on an identity's origin, its
/// handle's proof (atproto's HTTPS handle resolution): for a cairn-hosted
/// public `did:web` of its own origin's host whose stored handle is that
/// host. A twin's host serves only its three paths, so never a twin's.
pub fn handle_proof(i: &Identity) -> Option<String> {
    use crate::model::labeler::registry::Side;
    if i.doc_mode != DocMode::CairnWeb || i.side != Side::Public {
        return None;
    }
    let origin = NormalizedUrl::parse(&i.origin).ok()?;
    if i.did != did_web_of(&origin) {
        return None;
    }
    let handle = i.handle.as_deref()?;
    handle
        .eq_ignore_ascii_case(origin.host())
        .then(|| i.did.clone())
}

/// The document cairn serves at its origin's `/.well-known/did.json`, if
/// any: only for `did:web:<that origin's host>`.
pub fn served_document(p: Published<'_>) -> Option<serde_json::Value> {
    (p.did == did_web_of(p.origin)).then(|| did_document(p))
}

/// The multibase of a `did:key` (`did:key:<multibase>`).
pub fn multibase_of(did_key: &str) -> Option<&str> {
    did_key.strip_prefix("did:key:").filter(|m| !m.is_empty())
}

/// The document an identity's origin serves at `/.well-known/did.json`
/// for a cairn-hosted `did:web` of its own origin's
/// host only, built from its registry row: its origin, its active key (an
/// identity with no active key is served without
/// `#atproto_label`, so its account's `#atproto` and `#atproto_pds` still
/// resolve), and its `repo_key` and `pds_url`.
pub fn identity_document(i: &Identity) -> Option<serde_json::Value> {
    if i.doc_mode != DocMode::CairnWeb {
        return None;
    }
    let origin = NormalizedUrl::parse(&i.origin).ok()?;
    let pds_url = match &i.pds_url {
        Some(u) => Some(NormalizedUrl::parse(u).ok()?),
        None => None,
    };
    // The wizard stores the repo key as a `did:key`; the document names its
    // multibase.
    let repo_key = i.repo_key.as_deref().map(|k| multibase_of(k).unwrap_or(k));
    served_document(Published {
        did: &i.did,
        origin: &origin,
        label_key: i.active_key.as_deref().and_then(multibase_of),
        repo_key,
        pds_url: pds_url.as_ref(),
        handle: i.handle.as_deref(),
    })
}

/// The last document check's verdict per labeler, for the status header.
#[derive(Debug, Default)]
pub struct DocCheck {
    mismatch: Mutex<[Option<String>; 2]>,
    /// Every further identity's verdict: DID → (its name in
    /// the header, why).
    others: Mutex<std::collections::BTreeMap<String, (String, String)>>,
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

    /// Record a further identity's verdict: `None` when it matched.
    pub fn set_other(&self, did: &str, name: &str, mismatch: Option<String>) {
        let mut o = self.others.lock().unwrap_or_else(PoisonError::into_inner);
        match mismatch {
            Some(why) => {
                o.insert(did.to_owned(), (name.to_owned(), why));
            }
            None => {
                o.remove(did);
            }
        }
    }

    /// The further identities whose last check did not match: `(name,
    /// why)`.
    pub fn other_mismatches(&self) -> Vec<(String, String)> {
        self.others
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .cloned()
            .collect()
    }
}

/// What the check needs beyond the primary pair: every
/// further identity from the registry, and where the hourly read-back of
/// every identity's records is stored.
#[derive(Debug, Clone)]
pub struct Others {
    /// The registry.
    pub registry: crate::model::labeler::Registry,
    /// The database (the read-backs).
    pub pool: sqlx::PgPool,
    /// The hardened client the read-backs go through.
    pub http: crate::clients::http::HttpClient,
}

/// The document check of every identity beyond the primary pair: a
/// cairn-hosted `did:web` is served from the registry, so it is not fetched
/// (the network fetch is advisory) and never mismatches; any other
/// is resolved fresh, its `#atproto_label` goes to the key ring, and its
/// `#atproto_labeler` and `#atproto_label` are compared with its origin and
/// active key.
pub async fn check_other_documents(
    resolver: &DidResolver,
    registry: &crate::model::labeler::Registry,
    status: &DocCheck,
    ring: Option<&KeyRing>,
) {
    for l in registry.labelers().iter().filter(|l| !l.is_primary) {
        for i in &l.identities {
            let name = format!("{} ({})", l.display_name, i.side.as_str());
            if i.doc_mode == DocMode::CairnWeb {
                status.set_other(&i.did, &name, None);
                continue;
            }
            let why = match resolver.resolve(&i.did, Freshness::Fresh).await {
                Err(err) => Some(format!("the document cannot be resolved: {err}")),
                Ok(doc) => {
                    if let Some(ring) = ring {
                        ring.observe_document(&i.did, doc.verification_key("atproto_label"))
                            .await;
                    }
                    let origin = NormalizedUrl::parse(&i.origin).ok();
                    let endpoint = doc
                        .service_endpoint("atproto_labeler")
                        .and_then(|u| NormalizedUrl::parse(u.as_str()).ok());
                    let active = i.active_key.as_deref().and_then(multibase_of);
                    if endpoint.is_none() || endpoint != origin {
                        Some(format!(
                            "#atproto_labeler is {}, not {}",
                            endpoint.map_or_else(|| "absent".to_owned(), |u| u.to_string()),
                            i.origin
                        ))
                    } else if active.is_some() && doc.verification_key("atproto_label") != active {
                        Some("#atproto_label is not the active label key".to_owned())
                    } else {
                        None
                    }
                }
            };
            if let Some(why) = &why {
                tracing::warn!(
                    event = "labeler_did_document_mismatch",
                    labeler = %l.display_name,
                    did = %i.did,
                    reason = %why,
                );
            }
            status.set_other(&i.did, &name, why);
        }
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
    check_documents_with(resolver, expected, status, None).await;
}

/// [`check_documents`], also telling the key ring each parsed document's
/// `#atproto_label` (a document naming a key the identity
/// rotated away from blocks its label writes; any other mismatch stays this
/// banner).
pub async fn check_documents_with(
    resolver: &DidResolver,
    expected: &[Expected],
    status: &DocCheck,
    ring: Option<&KeyRing>,
) {
    for e in expected {
        let why = match resolver.resolve(&e.did, Freshness::Fresh).await {
            Err(err) => Some(format!("the document cannot be resolved: {err}")),
            Ok(doc) => {
                if let Some(ring) = ring {
                    ring.observe_document(&e.did, doc.verification_key("atproto_label"))
                        .await;
                }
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

/// How often a document is checked while the key ring blocks an identity
/// for a rotated-away document.
pub const BLOCKED_CHECK_EVERY: Duration = Duration::from_secs(60);

/// The check task: `first` after it starts (the listener is bound by then),
/// then every `every`, or every minute while `ring` blocks an identity for
/// a rotated-away document. With `others`, every further identity is
/// checked too, and every identity's published records are read back at
/// most once per `every`.
pub async fn run_document_check(
    resolver: DidResolver,
    expected: [Expected; 2],
    status: Arc<DocCheck>,
    ring: Option<KeyRing>,
    (first, every): (Duration, Duration),
    others: Option<Others>,
) {
    tokio::time::sleep(first).await;
    let mut last_read: Option<tokio::time::Instant> = None;
    loop {
        check_documents_with(&resolver, &expected, &status, ring.as_ref()).await;
        if let Some(o) = &others {
            check_other_documents(&resolver, &o.registry, &status, ring.as_ref()).await;
            if last_read.is_none_or(|t| t.elapsed() >= every) {
                crate::model::labeler::publish::read_back_all(
                    &o.pool,
                    &o.http,
                    &resolver,
                    &o.registry,
                )
                .await;
                last_read = Some(tokio::time::Instant::now());
            }
        }
        let blocked = ring.as_ref().is_some_and(KeyRing::any_rotated_away);
        tokio::time::sleep(if blocked {
            every.min(BLOCKED_CHECK_EVERY)
        } else {
            every
        })
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::key::SigningKey;
    use crate::clients::http::{FetchPolicy, HttpClient};
    use crate::testing::{Reply, StubServer};

    fn url(s: &str) -> NormalizedUrl {
        NormalizedUrl::https(s).unwrap()
    }

    #[test]
    fn a_document_is_served_only_for_its_own_origins_did_web() {
        let key = SigningKey::from_bytes([3; 32]);
        let mb = key.public_multibase();
        let origin = url("https://labels-private.mod.example");
        let p = |did| Published {
            did,
            origin: &origin,
            label_key: Some(&mb),
            repo_key: None,
            pds_url: None,
            handle: None,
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

    fn row(did: &str, origin: &str, doc_mode: DocMode) -> Identity {
        Identity {
            id: 7,
            uuid: "00000000-0000-0000-0000-000000000007".into(),
            side: crate::model::labeler::registry::Side::Public,
            did: did.into(),
            origin: origin.into(),
            host: NormalizedUrl::parse(origin).unwrap().authority().into(),
            doc_mode,
            pds_url: Some("https://pds.example".into()),
            repo_key: Some("zQ3shRepoKey".into()),
            active_key: Some(SigningKey::from_bytes([5; 32]).did_key()),
            handle: None,
        }
    }

    /// A stored handle is named in `alsoKnownAs` (and only then), a stored
    /// `did:key` repo key as its multibase; the handle's proof is served for
    /// a public cairn-hosted `did:web` whose handle is its host, never for a
    /// twin or another handle.
    #[test]
    fn a_stored_handle_is_named_and_proved_on_its_own_host_only() {
        let mut i = row(
            "did:web:eu.mod.example",
            "https://eu.mod.example",
            DocMode::CairnWeb,
        );
        assert!(identity_document(&i).unwrap().get("alsoKnownAs").is_none());
        assert_eq!(handle_proof(&i), None);
        i.handle = Some("eu.mod.example".into());
        i.repo_key = Some("did:key:zQ3shRepoKey".into());
        let doc = identity_document(&i).unwrap();
        assert_eq!(doc["alsoKnownAs"], json!(["at://eu.mod.example"]));
        assert_eq!(
            doc["verificationMethod"][0]["publicKeyMultibase"],
            "zQ3shRepoKey"
        );
        assert_eq!(handle_proof(&i).as_deref(), Some("did:web:eu.mod.example"));
        let mut twin = i.clone();
        twin.side = crate::model::labeler::registry::Side::Private;
        assert_eq!(handle_proof(&twin), None);
        let mut other = i.clone();
        other.handle = Some("someone.example".into());
        assert_eq!(handle_proof(&other), None);
        let mut external = i;
        external.doc_mode = DocMode::ExternalWeb;
        assert_eq!(handle_proof(&external), None);
    }

    /// An identity's document comes from its row, its
    /// active key from the database; only a cairn-hosted `did:web` of its
    /// own host is served.
    #[test]
    fn an_identitys_document_is_built_from_its_row() {
        let key = SigningKey::from_bytes([5; 32]);
        let i = row(
            "did:web:eu.mod.example%3A8443",
            "https://eu.mod.example:8443",
            DocMode::CairnWeb,
        );
        let doc = identity_document(&i).unwrap();
        let mb = key.public_multibase();
        let want = did_document(Published {
            did: &i.did,
            origin: &url("https://eu.mod.example:8443"),
            label_key: Some(&mb),
            repo_key: Some("zQ3shRepoKey"),
            pds_url: Some(&url("https://pds.example")),
            handle: None,
        });
        assert_eq!(doc, want);
        assert_eq!(
            doc["service"][1]["serviceEndpoint"],
            "https://eu.mod.example:8443"
        );
        // No active key: the document without `#atproto_label`.
        let mut keyless = i.clone();
        keyless.active_key = None;
        let d = identity_document(&keyless).unwrap();
        assert!(!d.to_string().contains("#atproto_label\""), "{d}");
        assert!(d.to_string().contains("#atproto_pds"), "{d}");
        // Not served: another host's did:web, an external one, a PLC DID.
        for (did, mode) in [
            ("did:web:eu.mod.example", DocMode::CairnWeb),
            ("did:web:eu.mod.example%3A8443", DocMode::ExternalWeb),
            ("did:plc:abcdefghijklmnopqrstuvwx", DocMode::Plc),
        ] {
            let mut r = i.clone();
            r.did = did.into();
            r.doc_mode = mode;
            assert!(identity_document(&r).is_none(), "{did} {mode:?}");
        }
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
                label_key: Some(&key.public_multibase()),
                repo_key: None,
                pds_url: None,
                handle: None,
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
            None,
            (Duration::from_millis(500), Duration::from_secs(3600)),
            None,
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
