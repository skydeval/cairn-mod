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
/// host. A twin's host serves only its document, its label routes and its
/// profile, so never a twin's.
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
/// resolve), and its `repo_key` and `pds_url`. An imported identity's
/// stored document is served instead, with only cairn's own entries
/// reconciled with the row ([`reconcile`]).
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
    let published = Published {
        did: &i.did,
        origin: &origin,
        label_key: i.active_key.as_deref().and_then(multibase_of),
        repo_key,
        pds_url: pds_url.as_ref(),
        handle: i.handle.as_deref(),
    };
    if published.did != did_web_of(published.origin) {
        return None;
    }
    match &i.did_document_base {
        Some(base) => Some(reconcile(base, published)),
        None => Some(did_document(published)),
    }
}

/// The values of a DID document cairn owns, decoded as cairn stores them:
/// keys as `did:key`s, decoded by the method's `type`; endpoints as
/// origins; the handle as the first `at://` entry of `alsoKnownAs`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OwnedValues {
    /// `#atproto_label`'s key.
    pub label_key: Option<String>,
    /// `#atproto`'s key.
    pub repo_key: Option<String>,
    /// `#atproto_pds`'s endpoint, as an origin.
    pub pds_url: Option<String>,
    /// `#atproto_labeler`'s endpoint, as an origin.
    pub labeler: Option<String>,
    /// The handle.
    pub handle: Option<String>,
}

/// The multicodec prefix of a secp256k1 public key.
const SECP256K1_PREFIX: [u8; 2] = [0xe7, 0x01];
/// The multicodec prefix of a P-256 public key.
const P256_PREFIX: [u8; 2] = [0x80, 0x24];

const BASE58: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn base58_encode(bytes: &[u8]) -> String {
    let zeros = bytes.iter().take_while(|b| **b == 0).count();
    let mut digits: Vec<u8> = Vec::new();
    for &b in &bytes[zeros..] {
        let mut carry = u32::from(b);
        for d in &mut digits {
            carry += u32::from(*d) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = String::with_capacity(zeros + digits.len());
    out.extend(std::iter::repeat_n('1', zeros));
    out.extend(
        digits
            .iter()
            .rev()
            .map(|d| char::from(BASE58[usize::from(*d)])),
    );
    out
}

fn base58_decode(s: &str) -> Option<Vec<u8>> {
    let zeros = s.bytes().take_while(|c| *c == b'1').count();
    let mut bytes: Vec<u8> = Vec::new();
    for c in s.bytes().skip(zeros) {
        let mut carry = u32::try_from(BASE58.iter().position(|a| *a == c)?).ok()?;
        for b in &mut bytes {
            carry += u32::from(*b) * 58;
            *b = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let mut out = vec![0; zeros];
    out.extend(bytes.iter().rev());
    Some(out)
}

/// A curve point as its 33-byte compressed form.
fn compressed(raw: &[u8]) -> Option<Vec<u8>> {
    match raw {
        [0x02 | 0x03, ..] if raw.len() == 33 => Some(raw.to_vec()),
        [0x04, rest @ ..] if raw.len() == 65 => {
            let mut out = Vec::with_capacity(33);
            out.push(0x02 | (rest[63] & 1));
            out.extend_from_slice(&rest[..32]);
            Some(out)
        }
        _ => None,
    }
}

/// A verification method's key as a `did:key`, decoded by its `type` as
/// atproto's readers decode it: `Multikey` by its multicodec prefix; the
/// two 2019 types as the raw key bytes of their curve. `None` for any other
/// type or a key that does not decode.
pub fn method_did_key(method: &serde_json::Value) -> Option<String> {
    let mb = method.get("publicKeyMultibase")?.as_str()?;
    let raw = base58_decode(mb.strip_prefix('z')?)?;
    let (prefix, key) = match method.get("type")?.as_str()? {
        "Multikey" => {
            let prefix = if raw.starts_with(&SECP256K1_PREFIX) {
                SECP256K1_PREFIX
            } else if raw.starts_with(&P256_PREFIX) {
                P256_PREFIX
            } else {
                return None;
            };
            (prefix, compressed(&raw[2..])?)
        }
        "EcdsaSecp256k1VerificationKey2019" => (SECP256K1_PREFIX, compressed(&raw)?),
        "EcdsaSecp256r1VerificationKey2019" => (P256_PREFIX, compressed(&raw)?),
        _ => return None,
    };
    let mut bytes = prefix.to_vec();
    bytes.extend_from_slice(&key);
    Some(format!("did:key:z{}", base58_encode(&bytes)))
}

/// A URL as its origin, `scheme://authority`.
fn origin_of(url: &str) -> Option<String> {
    let u = NormalizedUrl::parse(url).ok()?;
    Some(format!("{}://{}", u.scheme(), u.authority()))
}

/// Whether entry id `id` names `fragment` in the document of `did`: either
/// `#fragment` or `<did>#fragment`.
fn names(did: &str, id: &str, fragment: &str) -> bool {
    id.split_once('#')
        .is_some_and(|(prefix, frag)| frag == fragment && (prefix.is_empty() || prefix == did))
}

/// The position of the entry of `list` (`verificationMethod` or `service`)
/// named `fragment`.
fn entry_of(doc: &serde_json::Value, list: &str, fragment: &str) -> Option<usize> {
    let did = doc
        .get("id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    doc.get(list)?.as_array()?.iter().position(|e| {
        e.get("id")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|id| names(did, id, fragment))
    })
}

fn entry<'a>(
    doc: &'a serde_json::Value,
    list: &str,
    fragment: &str,
) -> Option<&'a serde_json::Value> {
    entry_of(doc, list, fragment).and_then(|n| doc.get(list)?.get(n))
}

fn endpoint(doc: &serde_json::Value, fragment: &str) -> Option<String> {
    entry(doc, "service", fragment)?
        .get("serviceEndpoint")?
        .as_str()
        .and_then(origin_of)
}

/// The handle of `alsoKnownAs`: its first `at://` entry, and that entry's
/// position.
fn handle_entry(doc: &serde_json::Value) -> Option<(usize, String)> {
    doc.get("alsoKnownAs")?
        .as_array()?
        .iter()
        .enumerate()
        .find_map(|(n, a)| {
            a.as_str()?
                .strip_prefix("at://")
                .filter(|h| !h.is_empty())
                .map(|h| (n, h.to_owned()))
        })
}

/// [`OwnedValues`] of a DID document.
pub fn owned_values(doc: &serde_json::Value) -> OwnedValues {
    OwnedValues {
        label_key: entry(doc, "verificationMethod", "atproto_label").and_then(method_did_key),
        repo_key: entry(doc, "verificationMethod", "atproto").and_then(method_did_key),
        pds_url: endpoint(doc, "atproto_pds"),
        labeler: endpoint(doc, "atproto_labeler"),
        handle: handle_entry(doc).map(|(_, h)| h),
    }
}

/// A resolved document's `#atproto_label` key as a `did:key`, decoded by
/// its method's `type`, so a legacy method served unchanged compares equal
/// to the same key.
pub fn label_did_key(doc: &crate::clients::did::DidDocument) -> Option<String> {
    let did = doc.id.as_str();
    doc.verification_method
        .iter()
        .find(|m| names(did, &m.id, "atproto_label"))
        .and_then(|m| {
            method_did_key(&json!({
                "type": m.kind,
                "publicKeyMultibase": m.public_key_multibase,
            }))
        })
}

/// A `did:key` (or a bare multibase) as a `did:key`.
fn as_did_key(k: &str) -> String {
    if k.starts_with("did:key:") {
        k.to_owned()
    } else {
        format!("did:key:{k}")
    }
}

/// Set entry `fragment` of `list` to `cairn` (cairn's form), or remove it
/// when `cairn` is `None`: in place of the base's entry, or added at the
/// end when the base has none.
fn put_entry(
    doc: &mut serde_json::Value,
    list: &str,
    fragment: &str,
    cairn: Option<serde_json::Value>,
) {
    let at = entry_of(doc, list, fragment);
    let Some(obj) = doc.as_object_mut() else {
        return;
    };
    let items = obj
        .entry(list)
        .or_insert_with(|| serde_json::Value::Array(Vec::new()));
    let Some(items) = items.as_array_mut() else {
        return;
    };
    match (at, cairn) {
        (Some(n), Some(v)) => items[n] = v,
        (Some(n), None) => {
            items.remove(n);
        }
        (None, Some(v)) => items.push(v),
        (None, None) => {}
    }
}

/// The stored document `base` as served for the row `p`: each part cairn
/// owns (`#atproto_label` and the active key, `#atproto` and the repo key,
/// `#atproto_pds` and the PDS, `#atproto_labeler` and the origin, the
/// handle in `alsoKnownAs`) is the base's entry, untouched, while it
/// decodes to the row's value, and cairn's own entry when a later act
/// changed the value (added when the base has none, removed when the row
/// has none). Every other part of the base is served as stored.
pub fn reconcile(base: &serde_json::Value, p: Published<'_>) -> serde_json::Value {
    let ours = did_document(p);
    let have = owned_values(base);
    let mut doc = base.clone();
    let label = p.label_key.map(as_did_key);
    if have.label_key != label {
        put_entry(
            &mut doc,
            "verificationMethod",
            "atproto_label",
            entry(&ours, "verificationMethod", "atproto_label").cloned(),
        );
    }
    let repo = p.repo_key.map(as_did_key);
    if have.repo_key != repo {
        put_entry(
            &mut doc,
            "verificationMethod",
            "atproto",
            entry(&ours, "verificationMethod", "atproto").cloned(),
        );
    }
    if have.pds_url != p.pds_url.and_then(|u| origin_of(u.as_str())) {
        put_entry(
            &mut doc,
            "service",
            "atproto_pds",
            entry(&ours, "service", "atproto_pds").cloned(),
        );
    }
    if have.labeler != origin_of(p.origin.as_str()) {
        put_entry(
            &mut doc,
            "service",
            "atproto_labeler",
            entry(&ours, "service", "atproto_labeler").cloned(),
        );
    }
    let same_handle = match (&have.handle, p.handle) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        (None, None) => true,
        _ => false,
    };
    if !same_handle {
        let at = handle_entry(&doc).map(|(n, _)| n);
        if let Some(obj) = doc.as_object_mut() {
            let aka = obj
                .entry("alsoKnownAs")
                .or_insert_with(|| serde_json::Value::Array(Vec::new()));
            if let Some(list) = aka.as_array_mut() {
                match (at, p.handle) {
                    (Some(n), Some(h)) => list[n] = json!(format!("at://{h}")),
                    (Some(n), None) => {
                        list.remove(n);
                    }
                    (None, Some(h)) => list.insert(0, json!(format!("at://{h}"))),
                    (None, None) => {}
                }
            }
        }
    }
    doc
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
        LabelerKind::Kryphocron => 1,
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
        [LabelerKind::Public, LabelerKind::Kryphocron]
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
                    let active = i.active_key.as_deref().map(as_did_key);
                    if endpoint.is_none() || endpoint != origin {
                        Some(format!(
                            "#atproto_labeler is {}, not {}",
                            endpoint.map_or_else(|| "absent".to_owned(), |u| u.to_string()),
                            i.origin
                        ))
                    } else if active.is_some() && label_did_key(&doc) != active {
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
    kryphocron: &NormalizedUrl,
) -> [Expected; 2] {
    [
        Expected {
            kind: LabelerKind::Public,
            did: labelers.public.did.clone(),
            origin: public.clone(),
            key_multibase: labelers.public.key.public_multibase(),
        },
        Expected {
            kind: LabelerKind::Kryphocron,
            did: labelers.kryphocron.did.clone(),
            origin: kryphocron.clone(),
            key_multibase: labelers.kryphocron.key.public_multibase(),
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
                } else if label_did_key(&doc) != Some(as_did_key(&e.key_multibase)) {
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
        let origin = url("https://labels-kryphocron.mod.example");
        let p = |did| Published {
            did,
            origin: &origin,
            label_key: Some(&mb),
            repo_key: None,
            pds_url: None,
            handle: None,
        };
        let doc = served_document(p("did:web:labels-kryphocron.mod.example")).unwrap();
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
            did_document_base: None,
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
        twin.side = crate::model::labeler::registry::Side::Kryphocron;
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

    /// A key decodes to one `did:key` whether its method is a `Multikey` or
    /// a 2019 type holding the raw compressed key; an unknown type decodes
    /// to nothing.
    #[test]
    fn methods_are_decoded_by_their_type() {
        let key = SigningKey::from_bytes([5; 32]);
        let mb = key.public_multibase();
        let bytes = base58_decode(mb.strip_prefix('z').unwrap()).unwrap();
        assert_eq!(
            format!("z{}", base58_encode(&bytes)),
            mb,
            "base58 round trip"
        );
        assert_eq!(&bytes[..2], &SECP256K1_PREFIX);
        let raw = format!("z{}", base58_encode(&bytes[2..]));
        let multikey = json!({"type": "Multikey", "publicKeyMultibase": mb});
        let legacy =
            json!({"type": "EcdsaSecp256k1VerificationKey2019", "publicKeyMultibase": raw});
        assert_eq!(method_did_key(&multikey), Some(key.did_key()));
        assert_eq!(method_did_key(&legacy), Some(key.did_key()));
        let other = json!({"type": "Ed25519VerificationKey2020", "publicKeyMultibase": raw});
        assert_eq!(method_did_key(&other), None);
        assert_eq!(base58_decode("0OIl"), None, "not base58");
    }

    /// An imported identity's stored document is served as stored while
    /// every value cairn owns is the row's, a legacy key type and a foreign
    /// service included; a value a later act changed is written in cairn's
    /// form in place of the base's entry, and one the row no longer has is
    /// removed. The page's check matches the faithfully served legacy key.
    #[test]
    fn a_stored_document_is_served_with_only_cairns_entries_reconciled() {
        let key = SigningKey::from_bytes([5; 32]);
        let bytes = base58_decode(key.public_multibase().strip_prefix('z').unwrap()).unwrap();
        let raw = format!("z{}", base58_encode(&bytes[2..]));
        let did = "did:web:eu.mod.example";
        let base = json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": did,
            "alsoKnownAs": ["https://elsewhere.example", "at://EU.mod.example"],
            "verificationMethod": [{
                "id": "#atproto_label",
                "type": "EcdsaSecp256k1VerificationKey2019",
                "controller": did,
                "publicKeyMultibase": raw
            }],
            "service": [
                {"id": "#atproto_labeler", "type": "AtprotoLabeler",
                 "serviceEndpoint": "https://eu.mod.example/"},
                {"id": "#atproto_pds", "type": "AtprotoPersonalDataServer",
                 "serviceEndpoint": "https://pds.example"},
                {"id": "#other", "type": "Other", "serviceEndpoint": "https://x.example"}
            ]
        });
        let mut i = row(did, "https://eu.mod.example", DocMode::CairnWeb);
        i.repo_key = None;
        i.handle = Some("eu.mod.example".into());
        i.did_document_base = Some(base.clone());
        assert_eq!(identity_document(&i).unwrap(), base, "served as stored");
        assert_eq!(
            owned_values(&base),
            OwnedValues {
                label_key: Some(key.did_key()),
                repo_key: None,
                pds_url: Some("https://pds.example".into()),
                labeler: Some("https://eu.mod.example".into()),
                handle: Some("EU.mod.example".into()),
            }
        );
        let parsed: crate::clients::did::DidDocument =
            serde_json::from_value(base.clone()).unwrap();
        assert_eq!(label_did_key(&parsed), Some(key.did_key()));

        // A rotation and a cleared PDS: the label method in cairn's form,
        // the PDS service gone, every other part as stored.
        let next = SigningKey::from_bytes([6; 32]);
        i.active_key = Some(next.did_key());
        i.pds_url = None;
        let doc = identity_document(&i).unwrap();
        assert_eq!(doc["verificationMethod"][0]["type"], "Multikey");
        assert_eq!(
            doc["verificationMethod"][0]["publicKeyMultibase"],
            next.public_multibase()
        );
        assert_eq!(entry(&doc, "service", "atproto_pds"), None);
        assert_eq!(
            entry(&doc, "service", "other"),
            entry(&base, "service", "other")
        );
        assert_eq!(doc["@context"], base["@context"]);
        assert_eq!(doc["alsoKnownAs"], base["alsoKnownAs"]);
        // A new handle replaces the first at:// entry only.
        i.handle = Some("new.mod.example".into());
        let doc = identity_document(&i).unwrap();
        assert_eq!(
            doc["alsoKnownAs"],
            json!(["https://elsewhere.example", "at://new.mod.example"])
        );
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
        let priv_url = url("https://labels-kryphocron.mod.example");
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
        // First check: the public document is right; the kryphocron one names
        // the public origin, then (second check) the wrong key, then (third)
        // is right. The kryphocron DID's first answer is also tried once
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
        assert_eq!(m[0].0, LabelerKind::Kryphocron);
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
