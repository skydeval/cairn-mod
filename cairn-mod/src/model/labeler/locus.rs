//! The Locus trust link: the contract in one
//! place, and how cairn signs every call of it.
//!
//! **The contract.** The NSIDs, error names, the claim and the collections
//! below are the whole of what cairn assumes about a Locus; nothing else in
//! cairn spells them. The calls:
//!
//! - `getLabelerAccess` (GET), `createLabelerAccount`, `deleteLabelerAccount`
//!   (wizard step 3, a deleted labeler's accounts);
//! - `putLabelerRecord` (`{did, collection, rkey: "self", record,
//!   swapRecord?}` → `{uri, cid}`; a swap that does not hold is `InvalidSwap`
//!   with putRecord's status, matched by name), `deleteLabelerRecord`
//!   (`{did, collection, rkey: "self", swapRecord?}` → `{}`) and
//!   `uploadLabelerBlob` (`?did=`, the raw body, its type read from its
//!   bytes: PNG or JPEG, else `400`; over 1,000,000 bytes `413
//!   BlobTooLarge` → `{blob}`): a managed account's records, written
//!   without a sign-in ([`super::managed`]). Only [`ALLOWED_COLLECTIONS`], at
//!   `rkey: "self"`, and [`VERIFIER_COLLECTIONS`], at a caller-chosen TID
//!   rkey, for any account cairn manages ([`crate::verification`]); the
//!   wrong kind of rkey is `400 InvalidRequest`. Any other collection is
//!   `400 CollectionNotAllowed` (from a Locus without the verifier
//!   collections, that answer sends cairn to the verifier's app password).
//!   A verification record is validated against its lexicon, a badge
//!   record loosely (`$type`, a `subject` DID, `createdAt`, at most 16 KB);
//!   a failure is `400 InvalidRecord`, a real error with no fallback. The
//!   write notice (`notifyRecordWritten`) names the collection, the rkey
//!   and, on a put, the CID. An
//!   account cairn does not manage
//!   `403 NotManagedByThisCairn`, a Locus that has not pinned cairn's key
//!   `403 KeyNotPinned`. `429 RateLimitExceeded` (30 blobs per account an
//!   hour) is retryable.
//!
//! **Signing** ([`TrustLink`]). Every call carries a service JWT: `aud` the
//! PDS's DID, `lxm` the NSID, a single-use `jti`, a minute's life; a POST's
//! also carries `bodyHash`, base64url (no padding) of SHA-256 over exactly
//! the body bytes sent (for a blob, the raw bytes). Two forms:
//!
//! - **pinned**: `iss` the bare cairn DID, signed with the Locus key
//!   ([`LOCUS_KEY_FILE`] in `key_dir`), which the Locus admin pins
//!   (`aurora-locus cairn set-key <cairn DID> <did:key>`). Pinning is the
//!   switch: once pinned, the Locus takes only this form, on every call
//!   (the old one is `401 BadJwtIss`, a missing or wrong `bodyHash` `401
//!   BadJwtBodyHash`);
//! - **label key** (before pinning): `iss` `<did>#atproto_labeler`, signed
//!   with the label key, as before.
//!
//! Which form a PDS takes is probed ([`TrustLink::form_for`]):
//! `getLabelerAccess` signed with the Locus key; `200` means pinned, and
//! anything else (`401 BadJwtIss` or `BadJwtSignature` before pinning)
//! means the label key. The answer stands for [`PROBE_TTL`], so a key
//! pinned later is picked up within minutes. A pinned call refused for its
//! form (the key was unpinned or replaced) is forgotten and, for the
//! account calls, sent again with the label key. The record writes have no
//! such fallback (a Locus answers them `403 KeyNotPinned` until the key is
//! pinned), so their caller signs in instead (the OAuth path), except for
//! an account cairn made through the trust link
//! ([`super::managed::trust_link_made`]): it has no password, so the caller
//! says to pin the key instead. [`TrustLink::forget`] drops a cached answer
//! (the Publish page's Check again), so a key pinned since is seen at once.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use axum::http::HeaderMap;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use url::Url;
use zeroize::Zeroizing;

use super::keys::KeyDir;
use crate::auth::key::SigningKey;
use crate::auth::outbound::ServiceSigner;
use crate::clients::http::{Answer, FetchError, HttpClient, Limits};
use crate::clock::Clock;

/// The NSIDs of the Locus side of the link.
pub mod nsid {
    /// The probe.
    pub const GET_LABELER_ACCESS: &str = "app.nearhorizon.locus.getLabelerAccess";
    /// Wizard step 3's create.
    pub const CREATE_LABELER_ACCOUNT: &str = "app.nearhorizon.locus.createLabelerAccount";
    /// A deleted labeler's account.
    pub const DELETE_LABELER_ACCOUNT: &str = "app.nearhorizon.locus.deleteLabelerAccount";
    /// A managed account's record write.
    pub const PUT_LABELER_RECORD: &str = "app.nearhorizon.locus.putLabelerRecord";
    /// A managed account's record delete.
    pub const DELETE_LABELER_RECORD: &str = "app.nearhorizon.locus.deleteLabelerRecord";
    /// A managed account's blob upload.
    pub const UPLOAD_LABELER_BLOB: &str = "app.nearhorizon.locus.uploadLabelerBlob";
}

/// The error names cairn acts on.
pub mod error {
    /// The Locus has not pinned cairn's key (the transition).
    pub const KEY_NOT_PINNED: &str = "KeyNotPinned";
    /// The account is not one this cairn manages there.
    pub const NOT_MANAGED: &str = "NotManagedByThisCairn";
    /// A sign-in or other way in, refused for a managed account.
    pub const ACCOUNT_MANAGED: &str = "AccountManaged";
    /// The DID is not a registered labeler there.
    pub const NOT_REGISTERED: &str = "NotRegisteredLabeler";
    /// A collection the write calls do not take.
    pub const COLLECTION_NOT_ALLOWED: &str = "CollectionNotAllowed";
    /// The record changed since cairn read it.
    pub const INVALID_SWAP: &str = "InvalidSwap";
    /// A verifier record that fails its checks (a real error: no fallback).
    pub const INVALID_RECORD: &str = "InvalidRecord";
    /// Too many calls (retryable).
    pub const RATE_LIMITED: &str = "RateLimitExceeded";
}

/// The claim binding a POST's token to its body.
pub const BODY_HASH_CLAIM: &str = "bodyHash";

/// The collections the record writes take (the reason set since Locus
/// d79cc0d, which checks only its `$type` and a 64 KB cap).
pub const ALLOWED_COLLECTIONS: [&str; 3] = [
    "app.bsky.labeler.service",
    "app.bsky.actor.profile",
    "tools.cairn.report.reasonSet",
];

/// The verifier's collections the record writes take, at a TID rkey: the
/// stock verification and the badge record.
pub const VERIFIER_COLLECTIONS: [&str; 2] = [
    "app.bsky.graph.verification",
    "app.nearhorizon.verification.badge",
];

/// The largest blob (Bluesky's image limit).
pub const MAX_BLOB_BYTES: usize = 1_000_000;

/// The probe's limits.
const PROBE_LIMITS: Limits = Limits {
    timeout: Duration::from_secs(10),
    max_bytes: 64 * 1024,
};

/// The Locus key's file in `key_dir`.
pub const LOCUS_KEY_FILE: &str = "locus.key";

/// What the Locus admin is told to run.
pub fn set_key_line(cairn_did: &str, did_key: &str) -> String {
    format!("aurora-locus cairn set-key {cairn_did} {did_key}")
}

/// `bodyHash` of `body`: base64url without padding of its SHA-256.
pub fn body_hash(body: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(body))
}

/// The Locus key's path, when `key_dir` is set.
pub fn key_path(dir: &KeyDir) -> Option<PathBuf> {
    dir.path().map(|p| p.join(LOCUS_KEY_FILE))
}

/// The Locus key from `key_dir`, generated there (mode `0600`, as every
/// key file) when it is missing and the directory is writable. `Ok(None)`:
/// no `key_dir`, or none yet and the directory is read-only.
///
/// # Errors
///
/// The file exists and breaks the key-file rules, or it cannot be written.
pub fn load_or_create(dir: &KeyDir) -> Result<Option<SigningKey>, String> {
    let Some(path) = key_path(dir) else {
        return Ok(None);
    };
    if path.exists() {
        return SigningKey::load(&path).map(Some).map_err(|e| e.to_string());
    }
    if !dir.writable() {
        return Ok(None);
    }
    let key = SigningKey::generate();
    key.write_new(&path)
        .map_err(|e| format!("{}: {}", path.display(), e.kind()))?;
    if let Some(d) = dir.path() {
        std::fs::File::open(d)
            .and_then(|f| f.sync_all())
            .map_err(|e| format!("{}: {}", d.display(), e.kind()))?;
    }
    tracing::info!(event = "locus_key_generated", did_key = %key.did_key());
    Ok(Some(key))
}

/// Which form a call was signed in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// The Locus key, bare `iss`.
    Pinned,
    /// The label key, `#atproto_labeler`.
    LabelKey,
}

/// Whether a call refused for its form may be sent again in the other one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fallback {
    /// The account calls: a pinned call answered `401 BadJwtIss` or
    /// `BadJwtSignature` (the key was unpinned or replaced since the probe)
    /// is sent again with the label key, and the PDS probed afresh next time.
    LabelKey,
    /// The record writes: no (their caller signs in instead).
    None,
}

/// How long a probe's answer stands.
pub const PROBE_TTL: Duration = Duration::from_secs(300);

/// The trust link's signer (module docs). Cheap to clone; clones share the
/// probe cache.
#[derive(Debug, Clone)]
pub struct TrustLink {
    label_key: ServiceSigner,
    pinned: Option<ServiceSigner>,
    /// Per PDS origin: the form its last probe chose, and when.
    probed: Arc<Mutex<HashMap<String, (Form, Instant)>>>,
}

impl From<ServiceSigner> for TrustLink {
    fn from(label_key: ServiceSigner) -> Self {
        Self {
            label_key,
            pinned: None,
            probed: Arc::default(),
        }
    }
}

/// An answer's XRPC error name.
pub fn error_name(a: &Answer) -> String {
    serde_json::from_slice::<serde_json::Value>(&a.body)
        .ok()
        .and_then(|v| v.get("error")?.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn bearer(token: &str) -> HeaderMap {
    super::account::bearer(token)
}

/// A PDS's key in the probe cache: its origin.
fn origin_of(url: &Url) -> String {
    url.origin().ascii_serialization()
}

/// Whether `a` refuses the token's form (not its content).
fn form_refused(a: &Answer) -> bool {
    let name = error_name(a);
    (a.status == 401 && matches!(name.as_str(), "BadJwtIss" | "BadJwtSignature"))
        || (a.status == 403 && name == error::KEY_NOT_PINNED)
}

impl TrustLink {
    /// This link with the pinned form: `key` (the Locus key) signing for the
    /// bare `did`.
    #[must_use]
    pub fn with_pinned(mut self, did: &str, key: Arc<SigningKey>, clock: Arc<dyn Clock>) -> Self {
        self.pinned = Some(ServiceSigner::bare(did, key, clock));
        self
    }

    /// The Locus key's `did:key`, when loaded.
    pub fn pinned_did_key(&self) -> Option<String> {
        self.pinned.as_ref().map(ServiceSigner::did_key)
    }

    /// The label-key signer.
    pub fn label_key(&self) -> &ServiceSigner {
        &self.label_key
    }

    fn signer(&self, form: Form) -> &ServiceSigner {
        match (form, &self.pinned) {
            (Form::Pinned, Some(p)) => p,
            _ => &self.label_key,
        }
    }

    fn cached(&self, origin: &str) -> Option<Form> {
        let m = self.probed.lock().unwrap_or_else(PoisonError::into_inner);
        m.get(origin)
            .filter(|(_, at)| at.elapsed() < PROBE_TTL)
            .map(|(f, _)| *f)
    }

    fn set(&self, origin: String, form: Form) {
        self.probed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(origin, (form, Instant::now()));
    }

    /// Forget what the PDS at `url` answered (its next call probes again).
    pub fn forget(&self, url: &Url) {
        self.probed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&origin_of(url));
    }

    /// The form to sign calls to the PDS at `url` (DID `aud`) in (the
    /// switch): the label key when no Locus key is loaded; else, from a
    /// probe of the last [`PROBE_TTL`], or a fresh one: `getLabelerAccess`
    /// signed with the Locus key answered `200` (the key is pinned there:
    /// every call is pinned), or anything else (`401 BadJwtIss` or
    /// `BadJwtSignature` before pinning, another PDS, unreachable): the
    /// label key.
    pub async fn form_for(&self, http: &HttpClient, url: &Url, aud: &str) -> Form {
        let Some(p) = &self.pinned else {
            return Form::LabelKey;
        };
        let origin = origin_of(url);
        if let Some(f) = self.cached(&origin) {
            return f;
        }
        let probe = Url::parse(&format!("{origin}/xrpc/{}", nsid::GET_LABELER_ACCESS));
        let form = match probe {
            Ok(probe) => {
                let token = Zeroizing::new(p.token(aud, nsid::GET_LABELER_ACCESS));
                match http.get(&probe, bearer(&token), PROBE_LIMITS).await {
                    Ok(a) if a.status == 200 => Form::Pinned,
                    Ok(a) => {
                        tracing::info!(event = "locus_key_not_pinned", origin = %origin,
                                       status = a.status, error = %error_name(&a),
                                       "signing with the label key");
                        Form::LabelKey
                    }
                    // Unreachable: not cached, so the next call probes again.
                    Err(_) => return Form::LabelKey,
                }
            }
            Err(_) => Form::LabelKey,
        };
        self.set(origin, form);
        form
    }

    /// `GET url` (`lxm`, for `aud`), in the form [`Self::form_for`] chooses.
    ///
    /// # Errors
    ///
    /// The fetch failed.
    pub async fn get(
        &self,
        http: &HttpClient,
        url: &Url,
        aud: &str,
        lxm: &str,
        limits: Limits,
    ) -> Result<(Answer, Form), FetchError> {
        let form = self.form_for(http, url, aud).await;
        let token = Zeroizing::new(self.signer(form).token(aud, lxm));
        let a = http.get(url, bearer(&token), limits).await?;
        if form == Form::Pinned && form_refused(&a) {
            self.forget(url);
            let token = Zeroizing::new(self.label_key.token(aud, lxm));
            let a = http.get(url, bearer(&token), limits).await?;
            return Ok((a, Form::LabelKey));
        }
        Ok((a, form))
    }

    /// `POST url` with exactly `body` (`content_type`), bound to it by
    /// `bodyHash` (always sent: a Locus checks it whenever it is present),
    /// in the form [`Self::form_for`] chooses, with `fallback`.
    ///
    /// # Errors
    ///
    /// The fetch failed.
    #[allow(clippy::too_many_arguments)]
    pub async fn post(
        &self,
        http: &HttpClient,
        url: &Url,
        aud: &str,
        lxm: &str,
        content_type: &str,
        body: &[u8],
        limits: Limits,
        fallback: Fallback,
    ) -> Result<(Answer, Form), FetchError> {
        let hash = body_hash(body);
        let form = self.form_for(http, url, aud).await;
        let token = Zeroizing::new(self.signer(form).token_bound(aud, lxm, Some(&hash)));
        let a = http
            .post_bytes(url, bearer(&token), content_type, body.to_vec(), limits)
            .await?;
        if form == Form::Pinned && form_refused(&a) {
            self.forget(url);
            if fallback == Fallback::LabelKey {
                tracing::info!(
                    event = "locus_key_refused",
                    lxm,
                    "sent again with the label key"
                );
                let token = Zeroizing::new(self.label_key.token_bound(aud, lxm, Some(&hash)));
                let a = http
                    .post_bytes(url, bearer(&token), content_type, body.to_vec(), limits)
                    .await?;
                return Ok((a, Form::LabelKey));
            }
        }
        Ok((a, form))
    }

    /// `POST url` with the JSON `body`, serialized once: the bytes hashed are
    /// the bytes sent.
    ///
    /// # Errors
    ///
    /// The fetch failed.
    #[allow(clippy::too_many_arguments)]
    pub async fn post_json(
        &self,
        http: &HttpClient,
        url: &Url,
        aud: &str,
        lxm: &str,
        body: &serde_json::Value,
        limits: Limits,
        fallback: Fallback,
    ) -> Result<(Answer, Form), FetchError> {
        let bytes = Zeroizing::new(serde_json::to_vec(body).expect("json"));
        self.post(
            http,
            url,
            aud,
            lxm,
            "application/json",
            &bytes,
            limits,
            fallback,
        )
        .await
    }
}

#[cfg(test)]
#[path = "locus_tests.rs"]
mod tests;
