//! Identity and keys: the public identity's DID document, the kryphocron
//! twin, and the owner.
//!
//! - **The document** ([`document`]). A `did:web` cairn will serve (the
//!   DID of the public URL's own origin, [`doc_mode_of`]) is fetched first
//!   and kept whole; only when the fetch fails is it built, exactly as
//!   Ozone's own route served it, from the env's key and host. Any other
//!   identity's document is fetched, and a failure refuses. The values
//!   cairn stores are decoded from it with [`owned_values`] (keys by their
//!   method's `type`, endpoints as origins, the handle as the first
//!   `at://` entry). A fetched document's `#atproto_label` must be the env's
//!   key (`ImportKeyMismatch`); a served one's `#atproto_labeler` must be the
//!   public origin (`ImportDocumentMismatch`). `--pds-url`, `--repo-key` and
//!   `--handle` (or an existing config's `[service] pds_url` and
//!   `repo_key`) complete a served document that names none of them, are
//!   ignored with an item when they equal its value, and refuse when they
//!   differ, each compared as cairn stores it.
//! - **The twin** ([`generated_kryphocron_twin`], [`existing_kryphocron_twin`]). Generated with no
//!   `--config`: `did:web:<host>` with the host `--kryphocron-host`, or the
//!   public host with `-kryphocron` inserted before its first dot, and a new
//!   key. From an existing config: its `[kryphocron_labeler]`, its key file
//!   loaded where it exists, and a key generated only for a twin whose
//!   document cairn serves.
//! - **The owner** ([`owner`]): a DID resolved, or a handle resolved and
//!   claimed back by its DID's document; never the twin's DID.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{Value, json};

use super::files;
use super::item::Item;
use super::refusal::Refusal;
use super::run::Owner;
use crate::auth::key::SigningKey;
use crate::clients::did::{DidResolver, Freshness, ResolveError};
use crate::clients::handle::{Account, HandleError, HandleResolver};
use crate::config::{Loaded, NormalizedUrl};
use crate::model::labeler::import::doc_mode_of;
use crate::model::labeler::registry::DocMode;
use crate::xrpc::discovery::{did_web_of, method_did_key, multibase_of, owned_values};

/// The twin's host by default: the public host with `-kryphocron` inserted
/// before its first dot (`mod.example.com` → `mod-kryphocron.example.com`).
pub fn default_kryphocron_twin_host(public_host: &str) -> String {
    match public_host.split_once('.') {
        Some((first, rest)) => format!("{first}-kryphocron.{rest}"),
        None => format!("{public_host}-kryphocron"),
    }
}

/// The twin's key: loaded from its file, or generated to be written there.
#[derive(Debug, Clone)]
pub enum KryphocronTwinKey {
    /// The file at the path holds it.
    Loaded(Arc<SigningKey>),
    /// Generated now; the run writes it at the path.
    Generated(Arc<SigningKey>),
}

/// The kryphocron twin.
#[derive(Debug, Clone)]
pub struct KryphocronTwin {
    /// Its DID.
    pub did: String,
    /// Its origin.
    pub origin: NormalizedUrl,
    /// How its document is published.
    pub doc_mode: DocMode,
    /// `pds_url`, from an existing config.
    pub pds_url: Option<NormalizedUrl>,
    /// `repo_key`, from an existing config.
    pub repo_key: Option<String>,
    /// Its `signing_key_path` (absolute).
    pub key_path: PathBuf,
    /// Its key.
    pub key: KryphocronTwinKey,
}

impl KryphocronTwin {
    /// The key, loaded or generated.
    pub fn signing_key(&self) -> &Arc<SigningKey> {
        match &self.key {
            KryphocronTwinKey::Loaded(k) | KryphocronTwinKey::Generated(k) => k,
        }
    }
}

fn kryphocron_twin_invalid(msg: impl Into<String>) -> Refusal {
    Refusal::KryphocronTwinInvalid(msg.into())
}

/// The twin of a generated config, its key file in `config_dir`.
///
/// # Errors
///
/// `ImportBadArgument`: `--kryphocron-host` is not a host. `ImportTwinInvalid`:
/// its host is the public host.
pub fn generated_kryphocron_twin(
    public: &NormalizedUrl,
    kryphocron_host: Option<&str>,
    key_path: PathBuf,
) -> Result<KryphocronTwin, Refusal> {
    let host = kryphocron_host.map_or_else(
        || default_kryphocron_twin_host(public.host()),
        str::to_owned,
    );
    let port = public
        .authority()
        .strip_prefix(public.host())
        .unwrap_or_default();
    let text = if host.contains(':') {
        format!("https://{host}")
    } else {
        format!("https://{host}{port}")
    };
    let origin = NormalizedUrl::https(&text)
        .ok()
        .filter(NormalizedUrl::is_origin)
        .ok_or_else(|| Refusal::BadArgument("--kryphocron-host is not a host name".into()))?;
    if origin.host() == public.host() {
        return Err(kryphocron_twin_invalid(format!(
            "the kryphocron twin's host {} is the public host: it needs its own; name another with --kryphocron-host",
            origin.host()
        )));
    }
    Ok(KryphocronTwin {
        did: did_web_of(&origin),
        origin,
        doc_mode: DocMode::CairnWeb,
        pds_url: None,
        repo_key: None,
        key_path,
        key: KryphocronTwinKey::Generated(Arc::new(SigningKey::generate())),
    })
}

/// A key file the existing config names: loaded under cairn's file rules,
/// or `None` when nothing is at the path (planning `absent` as not there).
fn load_key(path: &Path, absent: &[PathBuf]) -> Result<Option<SigningKey>, Refusal> {
    if !files::exists(path, absent) {
        return Ok(None);
    }
    SigningKey::load(path).map(Some).map_err(|e| {
        Refusal::PathExists(format!(
            "the key file {} exists and does not load: {e}",
            path.display()
        ))
    })
}

/// A `signing_key_path` the import's `toml` key rows need: set and
/// absolute.
fn key_path_of(section: &str, path: Option<&Path>) -> Result<PathBuf, Refusal> {
    let path = path.ok_or_else(|| {
        Refusal::LabelerMismatch(format!(
            "the config's [{section}] sets no signing_key_path: the import's keys are read from it by cairn serve, and the import never edits the file"
        ))
    })?;
    if !path.is_absolute() {
        return Err(Refusal::ConfigInvalid(format!(
            "[{section}] signing_key_path is not an absolute path: cairn serve opens it as written, against its own working directory"
        )));
    }
    Ok(path.to_owned())
}

/// The public identity's key file of an existing config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicKeyFile {
    /// The file there holds the env's key.
    Present(PathBuf),
    /// No file there: the run writes the env's key.
    Write(PathBuf),
}

impl PublicKeyFile {
    /// The path.
    pub fn path(&self) -> &Path {
        match self {
            Self::Present(p) | Self::Write(p) => p,
        }
    }
}

/// An existing config's public identity, checked against the env.
///
/// # Errors
///
/// `ImportLabelerMismatch`, `ImportConfigInvalid`, `ImportPathExists`.
pub fn existing_public(
    loaded: &Loaded,
    did: &str,
    public_url: &NormalizedUrl,
    key: &SigningKey,
    absent: &[PathBuf],
) -> Result<PublicKeyFile, Refusal> {
    let s = &loaded.config.service;
    if s.did.as_str() != did {
        return Err(Refusal::LabelerMismatch(
            "the config's [service] did is not OZONE_SERVER_DID".into(),
        ));
    }
    if &s.public_url != public_url {
        return Err(Refusal::LabelerMismatch(
            "the config's [service] public_url is not OZONE_PUBLIC_URL (or --public-url)".into(),
        ));
    }
    let path = key_path_of("service", s.signing_key_path.as_deref())?;
    match load_key(&path, absent)? {
        None => Ok(PublicKeyFile::Write(path)),
        Some(k) if k.same_key(key) => Ok(PublicKeyFile::Present(path)),
        Some(_) => Err(Refusal::LabelerMismatch(format!(
            "the key file {} is not OZONE_SIGNING_KEY_HEX's key",
            path.display()
        ))),
    }
}

/// An existing config's twin.
///
/// # Errors
///
/// `ImportTwinInvalid`, `ImportLabelerMismatch`, `ImportConfigInvalid`,
/// `ImportPathExists`.
pub fn existing_kryphocron_twin(
    loaded: &Loaded,
    public_key: &SigningKey,
    kryphocron_host: Option<&str>,
    absent: &[PathBuf],
) -> Result<KryphocronTwin, Refusal> {
    let p = &loaded.config.kryphocron_labeler;
    if let Some(h) = kryphocron_host
        && !p
            .public_url
            .host()
            .eq_ignore_ascii_case(h.split(':').next().unwrap_or(h))
    {
        return Err(kryphocron_twin_invalid(
            "--kryphocron-host names another host than the config's [kryphocron_labeler] public_url; the import takes the twin from the config",
        ));
    }
    let key_path = key_path_of("kryphocron_labeler", p.signing_key_path.as_deref())?;
    let doc_mode = doc_mode_of(p.did.as_str(), &p.public_url);
    let key = match load_key(&key_path, absent)? {
        Some(k) if k.same_key(public_key) => {
            return Err(kryphocron_twin_invalid(format!(
                "the twin's key file {} holds the public key: cairn serve refuses one key for both labelers; put the twin's own key there",
                key_path.display()
            )));
        }
        Some(k) => KryphocronTwinKey::Loaded(Arc::new(k)),
        None if doc_mode == DocMode::CairnWeb => {
            KryphocronTwinKey::Generated(Arc::new(SigningKey::generate()))
        }
        None => {
            return Err(kryphocron_twin_invalid(format!(
                "the twin's signing_key_path {} has no file, and its DID document is not one cairn serves: a key generated there would sign labels that document does not publish. Put the key its document publishes at that path",
                key_path.display()
            )));
        }
    };
    Ok(KryphocronTwin {
        did: p.did.as_str().to_owned(),
        origin: p.public_url.clone(),
        doc_mode,
        pds_url: p.pds_url.clone(),
        repo_key: p.repo_key.clone().map(|k| did_key_text(&k)),
        key_path,
        key,
    })
}

/// A team DID (from the env or a source `member` row) that is the twin's:
/// cairn never lets a twin be a member.
pub fn kryphocron_twin_member_refusal<'a>(
    kryphocron_twin_did: &str,
    members: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Option<Refusal> {
    members
        .into_iter()
        .find(|(_, d)| d.trim() == kryphocron_twin_did)
        .map(|(source, d)| {
            kryphocron_twin_invalid(format!(
                "{source} names {}, the kryphocron twin's DID, and cairn never lets a twin be a member: name another twin host with --kryphocron-host, or another twin in the config",
                d.trim()
            ))
        })
}

/// The twin's key is one of the source's older keys: `labeler_key`'s public
/// keys are unique, so the data transaction would fail on it.
pub fn kryphocron_twin_key_refusal(twin: &KryphocronTwin, older: &[String]) -> Option<Refusal> {
    let k = twin.signing_key().did_key();
    older.contains(&k).then(|| {
        kryphocron_twin_invalid(format!(
            "the twin's key file {} holds one of the source's older label keys; give the twin its own key",
            twin.key_path.display()
        ))
    })
}

/// A key as a canonical `did:key`: a bare multibase gets its prefix, and a
/// decodable key its compressed form.
pub fn did_key_text(k: &str) -> String {
    let mb = multibase_of(k).unwrap_or(k);
    method_did_key(&json!({"type": "Multikey", "publicKeyMultibase": mb}))
        .unwrap_or_else(|| format!("did:key:{mb}"))
}

/// Where a value given for the document came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GivenBy {
    /// `--pds-url`, `--repo-key`, `--handle`.
    Flag,
    /// An existing config's `[service]`.
    Config,
}

/// The values given for a served document.
#[derive(Debug, Clone, Default)]
pub struct Given {
    /// The PDS.
    pub pds_url: Option<(NormalizedUrl, GivenBy)>,
    /// The repo key, a `did:key`.
    pub repo_key: Option<(String, GivenBy)>,
    /// The handle, normalized.
    pub handle: Option<(String, GivenBy)>,
}

/// The public identity's document and the values cairn stores from it.
#[derive(Debug, Clone)]
pub struct Document {
    /// The document, stored as `labeler_identity.did_document_base`.
    pub base: Value,
    /// Whether it was fetched (else built).
    pub fetched: bool,
    /// `labeler_identity.pds_url`.
    pub pds_url: Option<NormalizedUrl>,
    /// `labeler_identity.repo_key`, a `did:key`.
    pub repo_key: Option<String>,
    /// `labeler_identity.handle`.
    pub handle: Option<String>,
    /// The parts the given values completed (`pds_url`, `repo_key`,
    /// `handle`).
    pub completed: Vec<&'static str>,
    /// Its items.
    pub items: Vec<Item>,
}

fn origin_text(u: &NormalizedUrl) -> String {
    format!("{}://{}", u.scheme(), u.authority())
}

/// The document Ozone's own route served for a `did:web` of its host.
pub fn built_document(did: &str, public: &NormalizedUrl, key: &SigningKey) -> Value {
    let did_key = key.did_key();
    json!({
        "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
        "id": did,
        "verificationMethod": [{
            "id": format!("{did}#atproto_label"),
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": multibase_of(&did_key).unwrap_or(&did_key),
        }],
        "service": [{
            "id": "#atproto_labeler",
            "type": "AtprotoLabeler",
            "serviceEndpoint": format!("https://{}", public.host()),
        }],
    })
}

/// The items for owned methods whose `type` is not decoded.
fn unknown_types(doc: &Value) -> Vec<Item> {
    let did = doc.get("id").and_then(Value::as_str).unwrap_or("");
    let known = [
        "Multikey",
        "EcdsaSecp256k1VerificationKey2019",
        "EcdsaSecp256r1VerificationKey2019",
    ];
    doc.get("verificationMethod")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|m| {
            let id = m.get("id")?.as_str()?;
            let frag = id
                .split_once('#')
                .filter(|(p, _)| p.is_empty() || *p == did)?
                .1;
            let kind = m.get("type").and_then(Value::as_str).unwrap_or("");
            (matches!(frag, "atproto" | "atproto_label") && !known.contains(&kind)).then(|| {
                Item::new(
                    "did_document_key_type_unknown",
                    json!({ "method": id, "type": kind }),
                )
            })
        })
        .collect()
}

fn given_name(by: GivenBy, flag: &'static str, key: &'static str) -> &'static str {
    match by {
        GivenBy::Flag => flag,
        GivenBy::Config => key,
    }
}

/// The public identity's document (module docs).
///
/// # Errors
///
/// `ImportKeyMismatch`, `ImportDocumentMismatch`, `ImportResolveFailed` (a
/// document cairn does not serve that does not resolve),
/// `ImportBadArgument` (the flags given for such a document),
/// `ImportConfigInvalid` (a config's `pds_url` completing a document with
/// no repo key anywhere).
pub async fn document(
    dids: &DidResolver,
    did: &str,
    public: &NormalizedUrl,
    key: &SigningKey,
    given: &Given,
) -> Result<Document, Refusal> {
    let mode = doc_mode_of(did, public);
    let mut items = Vec::new();
    let fetched = dids.fetch_whole(did).await;
    let (base, was_fetched) = match (fetched, mode) {
        (Ok(doc), _) => (doc, true),
        (Err(e), DocMode::CairnWeb) => {
            let given_list: Vec<&str> = [
                given.pds_url.as_ref().map(|_| "pds_url"),
                given.repo_key.as_ref().map(|_| "repo_key"),
                given.handle.as_ref().map(|_| "handle"),
            ]
            .into_iter()
            .flatten()
            .collect();
            items.push(Item::new(
                "did_document_built",
                json!({ "failure": e.to_string(), "given": given_list }),
            ));
            (built_document(did, public, key), false)
        }
        (Err(e), _) => {
            let port = if public.authority() == public.host() {
                String::new()
            } else {
                format!(
                    " (the public URL has a port, so {did} names its host without it, and cairn does not serve that document)"
                )
            };
            return Err(Refusal::ResolveFailed(format!(
                "the service DID's document did not resolve: {e}{port}"
            )));
        }
    };
    if was_fetched {
        items.push(Item::new("did_document_fetched", json!({ "did": did })));
    }
    items.extend(unknown_types(&base));
    let owned = owned_values(&base);
    if was_fetched && owned.label_key.as_deref() != Some(key.did_key().as_str()) {
        return Err(Refusal::KeyMismatch(
            "the DID document's #atproto_label is not OZONE_SIGNING_KEY_HEX's key (decoded by its method's type)"
                .into(),
        ));
    }
    if mode != DocMode::CairnWeb {
        if given.pds_url.iter().any(|(_, b)| *b == GivenBy::Flag)
            || given.repo_key.iter().any(|(_, b)| *b == GivenBy::Flag)
            || given.handle.is_some()
        {
            return Err(Refusal::BadArgument(
                "--pds-url, --repo-key and --handle complete a did:web document cairn serves; this identity's document is published elsewhere, and its values are read from it"
                    .into(),
            ));
        }
        return Ok(Document {
            base,
            fetched: was_fetched,
            pds_url: owned
                .pds_url
                .as_deref()
                .and_then(|u| NormalizedUrl::parse(u).ok()),
            repo_key: owned.repo_key,
            handle: owned.handle,
            completed: Vec::new(),
            items,
        });
    }
    if was_fetched && owned.labeler.as_deref() != Some(origin_text(public).as_str()) {
        return Err(Refusal::DocumentMismatch(format!(
            "the DID document's #atproto_labeler is {}, not the public URL's origin {}: cairn serves the labeler at the public URL. Make the document name the public URL",
            owned.labeler.as_deref().unwrap_or("absent"),
            origin_text(public)
        )));
    }
    let mut completed = Vec::new();
    let mut same = |what: &'static str, by: GivenBy| {
        items.push(Item::new(
            "did_document_value_given",
            json!({ "value": what, "given": given_name(by, "flag", "config") }),
        ));
    };
    let mismatch = |what: &str, doc: &str, ours: &str| {
        Refusal::DocumentMismatch(format!(
            "the DID document's {what} is {doc}, and {ours} was given: run with the values the document has, or change the document"
        ))
    };
    let pds_url = match (&owned.pds_url, &given.pds_url) {
        (Some(d), Some((g, by))) => {
            if *d != origin_text(g) {
                return Err(mismatch(
                    "#atproto_pds",
                    d,
                    &format!(
                        "{} {}",
                        given_name(*by, "--pds-url", "[service] pds_url"),
                        origin_text(g)
                    ),
                ));
            }
            same("pds_url", *by);
            NormalizedUrl::parse(d).ok()
        }
        (Some(d), None) => NormalizedUrl::parse(d).ok(),
        (None, Some((g, _))) => {
            completed.push("pds_url");
            Some(g.clone())
        }
        (None, None) => None,
    };
    let repo_key = match (&owned.repo_key, &given.repo_key) {
        (Some(d), Some((g, by))) => {
            if *d != did_key_text(g) {
                return Err(mismatch(
                    "#atproto key",
                    d,
                    &format!(
                        "{} {}",
                        given_name(*by, "--repo-key", "[service] repo_key"),
                        did_key_text(g)
                    ),
                ));
            }
            same("repo_key", *by);
            Some(d.clone())
        }
        (Some(d), None) => Some(d.clone()),
        (None, Some((g, _))) => {
            completed.push("repo_key");
            Some(did_key_text(g))
        }
        (None, None) => None,
    };
    let handle = match (&owned.handle, &given.handle) {
        (Some(d), Some((g, by))) => {
            if !d.eq_ignore_ascii_case(g) {
                return Err(mismatch("handle", d, &format!("--handle {g}")));
            }
            same("handle", *by);
            Some(d.clone())
        }
        (Some(d), None) => Some(d.clone()),
        (None, Some((g, _))) => {
            completed.push("handle");
            Some(g.clone())
        }
        (None, None) => None,
    };
    // A PDS the given values put in the document needs a repo key, as the
    // setup's account step does.
    if completed.contains(&"pds_url") && repo_key.is_none() {
        return Err(match given.pds_url.as_ref().map(|(_, b)| *b) {
            Some(GivenBy::Flag) => {
                Refusal::BadArgument("--pds-url needs --repo-key: a did:web cairn serves names its repo's #atproto key".into())
            }
            _ => Refusal::ConfigInvalid(
                "[service] repo_key: the config's [service] pds_url completes the DID document, which names no #atproto key either; a did:web cairn serves names its repo's key".into(),
            ),
        });
    }
    Ok(Document {
        base,
        fetched: was_fetched,
        pds_url,
        repo_key,
        handle,
        completed,
        items,
    })
}

fn definite_not_found(e: &ResolveError) -> bool {
    matches!(
        e,
        ResolveError::Status(404 | 410) | ResolveError::Unsupported
    )
}

/// `--owner` as an account: a DID that resolves, or a handle that names a
/// DID whose document claims it. Never the twin's DID.
///
/// # Errors
///
/// `ImportOwnerInvalid` (64): the twin's DID, or a definite not-found.
/// `ImportResolveFailed` (69): the resolution failed.
pub async fn owner(
    owner: &Owner,
    kryphocron_twin_did: &str,
    handles: &HandleResolver,
    dids: &DidResolver,
) -> Result<Account, Refusal> {
    let (did, handle) = match owner {
        Owner::Did(d) => (d.clone(), None),
        Owner::Handle(h) => match handles.did_of(h).await {
            Ok((h, d)) => (d, Some(h)),
            Err(HandleError::Syntax | HandleError::NotFound) => {
                return Err(Refusal::OwnerInvalid(format!(
                    "--owner {h} does not resolve: neither its DNS record nor its well-known names a DID"
                )));
            }
            Err(e) => return Err(Refusal::ResolveFailed(format!("--owner {h}: {e}"))),
        },
    };
    if did == kryphocron_twin_did {
        return Err(Refusal::OwnerInvalid(format!(
            "--owner {did} is the kryphocron twin's DID, and a twin is never a member"
        )));
    }
    let doc = match dids.resolve(&did, Freshness::Fresh).await {
        Ok(d) => d,
        Err(e) if definite_not_found(&e) => {
            return Err(Refusal::OwnerInvalid(format!(
                "--owner {did} does not exist: {e}"
            )));
        }
        Err(e) => return Err(Refusal::ResolveFailed(format!("--owner {did}: {e}"))),
    };
    if let Some(h) = &handle
        && !crate::clients::handle::claims(&doc, h)
    {
        return Err(Refusal::OwnerInvalid(format!(
            "--owner {h} names {did}, whose DID document does not claim the handle"
        )));
    }
    Ok(Account { did, handle })
}

#[cfg(test)]
mod tests;
