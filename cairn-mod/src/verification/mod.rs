//! Verification: the instance's one verifier account, and the index of
//! everyone's `app.bsky.graph.verification` and
//! `app.nearhorizon.verification.badge` records.
//!
//! A verification is a public record in its **issuer's** repo saying the
//! issuer vouches that `subject` is the person known as `handle` and
//! `displayName` ([`record`]). Readers decide which issuers they trust;
//! cairn only writes its verifier's records and keeps the index.
//!
//! **Badges** ([`badges`]): prism defines them; the default one, `verified`,
//! is the stock verification record, and any other is a badge record naming
//! the badge's id. The verifier awards any badge prism lists, and removes
//! any it gave.
//!
//! - **One verifier per instance**, set up in Configure → Verification
//!   ([`settings`]) or pinned in the file (`[verification]`, which wins);
//!   a change takes effect at once ([`live`]): every labeler's team
//!   grants and revokes through it. A member needs `verification.manage` on
//!   the labeler they act on (the origin's on the Ozone wire, the switcher's
//!   in the UI); that labeler is recorded on the row (`acted_via`) and on its
//!   audit row ([`store`]). The record, the issuer and the index stay the
//!   instance's.
//! - **Writing to the verifier's repo** ([`mod@write`]): the Locus trust link
//!   first, when the account lives on a Locus that manages it for this cairn
//!   (no secret held; `putLabelerRecord` at a TID rkey cairn picks before
//!   writing and keeps for the write's retry), then an OAuth session signed
//!   in as the verifier from Configure → Verification ([`OAuthWrites`]),
//!   then an app password from the file's `password_file` ([`session`]):
//!   the password login and its refresh go to
//!   `login_url`, the writes to the `#atproto_pds` the verifier's DID
//!   document names, resolved again at each login. The two URLs are never
//!   compared. With no path open, a grant or revoke answers `503
//!   VerifierUnavailable` and writes nothing.
//! - **Keeping the index** ([`listener`], [`reconcile`]): a jetstream
//!   listener (when `jetstream_url` is set) and a daily reconcile of the
//!   repos cairn knows of, in Ozone's two modes: every issuer (no
//!   `issuers_to_index`, the default) or the listed issuers and the
//!   verifier.
//! - **Naming it to prism** ([`trusted`]): prism reads the verifier's DID
//!   from cairn (`publish_to_prism`, on by default) and trusts its records;
//!   Configure → Verification shows whether prism has read the current
//!   value.

pub mod badges;
pub mod listener;
pub mod live;
pub mod reconcile;
pub mod record;
pub mod session;
pub mod settings;
pub mod store;
pub mod trusted;
pub mod write;

use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use chrono::{DateTime, Utc};
use futures_util::future::BoxFuture;
use sqlx::PgPool;
use url::Url;
use zeroize::Zeroizing;

use crate::clients::appview::{AppviewClient, ViewAnswer};
use crate::clients::did::{DidResolver, Freshness};
use crate::clients::http::HttpClient;
use crate::config::{HydrationConfig, VerificationConfig};
use crate::model::labeler::locus::TrustLink;

/// The XRPC error name when neither write path works.
pub const UNAVAILABLE: &str = "VerifierUnavailable";

/// An account's current handle and display name, as readers see them: what
/// a verification must still name to count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    /// The current handle, when known.
    pub handle: Option<String>,
    /// The current display name (empty when the profile has none).
    pub display_name: String,
}

/// Where an account's current profile is read.
pub trait Profiles: Send + Sync + 'static {
    /// `did`'s current profile, or `None` when no source answered.
    fn current<'a>(&'a self, did: &'a str) -> BoxFuture<'a, Option<Profile>>;

    /// `did`'s whole profile view (`listVerifications`' profiles), when a
    /// source answers with one.
    fn view<'a>(&'a self, _did: &'a str) -> BoxFuture<'a, Option<serde_json::Value>> {
        Box::pin(async { None })
    }
}

/// The profiles from `[hydration]`'s appviews, in order (the primary, then
/// the fallback).
#[derive(Debug, Clone)]
pub struct AppviewProfiles {
    appview: AppviewClient,
    hosts: Vec<Url>,
}

impl AppviewProfiles {
    /// The profile source over `[hydration]`.
    pub fn new(http: HttpClient, h: &HydrationConfig) -> Self {
        let hosts = h
            .appview_url
            .iter()
            .chain(std::iter::once(&h.fallback_appview_url))
            .filter_map(|u| Url::parse(u.as_str()).ok())
            .collect();
        Self {
            appview: AppviewClient::new(http),
            hosts,
        }
    }

    /// The full view of `did`'s profile, from the first appview that
    /// answers.
    pub async fn profile_view(&self, did: &str) -> Option<serde_json::Value> {
        for host in &self.hosts {
            if let ViewAnswer::View(v) = self.appview.view(host, did).await {
                return Some(v.0);
            }
        }
        None
    }
}

impl Profiles for AppviewProfiles {
    fn current<'a>(&'a self, did: &'a str) -> BoxFuture<'a, Option<Profile>> {
        Box::pin(async move {
            let v = self.profile_view(did).await?;
            Some(Profile {
                handle: v["handle"].as_str().map(str::to_owned),
                display_name: v["displayName"].as_str().unwrap_or_default().to_owned(),
            })
        })
    }

    fn view<'a>(&'a self, did: &'a str) -> BoxFuture<'a, Option<serde_json::Value>> {
        Box::pin(self.profile_view(did))
    }
}

/// Why the verifier's OAuth session wrote nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OAuthFail {
    /// No session is held for the account, or it has expired: the path is
    /// not open (sign in again).
    Closed(String),
    /// The PDS did not answer (the write may be sent again).
    Unanswered(String),
}

/// The verifier's kept OAuth session: "Sign in as the verifier" on
/// Configure → Verification. The tokens and the DPoP key never leave it.
pub trait OAuthWrites: Send + Sync + 'static {
    /// Whether a usable session for `did` is held now.
    fn holds(&self, did: &str) -> bool;

    /// `POST` JSON `body` to `nsid` at the session's PDS as `did`, the
    /// tokens refreshed when the access token is no longer good: the answer
    /// and that PDS.
    fn post<'a>(
        &'a self,
        did: &'a str,
        nsid: &'a str,
        body: &'a serde_json::Value,
    ) -> BoxFuture<'a, Result<(crate::clients::http::Answer, Url), OAuthFail>>;
}

/// What Configure → Verification shows of the verifier's live state (in
/// memory; the remembered path and the reconcile are in `service_state`).
#[derive(Debug, Clone, Default)]
pub struct Health {
    /// The verifier DID's last resolution: its `#atproto_pds`, or why there
    /// is none.
    pub pds: Option<Result<String, String>>,
    /// The last password login, and whether it worked.
    pub last_login: Option<(DateTime<Utc>, Result<(), String>)>,
    /// The last write through the Locus trust link.
    pub last_managed_write: Option<DateTime<Utc>>,
    /// The jetstream: connected now.
    pub jetstream_connected: bool,
    /// The last frame read from it.
    pub jetstream_last_frame: Option<DateTime<Utc>>,
    /// Why the last connection ended or failed.
    pub jetstream_error: Option<String>,
}

/// The instance's verifier: its configuration, the clients its writes go
/// through and its live state. Cheap to share (`Arc`).
pub struct Verifier {
    pool: PgPool,
    config: VerificationConfig,
    http: HttpClient,
    resolver: DidResolver,
    trust: Option<TrustLink>,
    password: Option<Zeroizing<String>>,
    session: tokio::sync::Mutex<Option<session::Session>>,
    oauth: Option<Arc<dyn OAuthWrites>>,
    profiles: Arc<dyn Profiles>,
    badges: badges::Badges,
    health: Mutex<Health>,
}

impl std::fmt::Debug for Verifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Verifier")
            .field("did", &self.config.did.as_str())
            .finish_non_exhaustive()
    }
}

/// Why the password file was refused (`cairn serve` exits 78).
#[derive(Debug, thiserror::Error)]
pub enum PasswordFileError {
    /// The file or its metadata could not be read.
    #[error("[verification] password_file {path} cannot be read: {kind}")]
    Io {
        /// The path.
        path: String,
        /// The I/O error kind.
        kind: std::io::ErrorKind,
    },
    /// The mode or the owner breaks the key-file rules.
    #[error(
        "[verification] password_file {path} must have mode 600 and be owned by this process's user"
    )]
    Mode {
        /// The path.
        path: String,
    },
    /// Nothing in it.
    #[error("[verification] password_file {path} is empty")]
    Empty {
        /// The path.
        path: String,
    },
}

/// Read the verifier's app password from `path` under the key-file rules:
/// mode exactly 0600, owned by the effective user; the first line, with
/// surrounding whitespace removed. Never logged or shown.
///
/// # Errors
///
/// [`PasswordFileError`].
pub fn read_password_file(path: &Path) -> Result<Zeroizing<String>, PasswordFileError> {
    use std::os::unix::fs::MetadataExt;
    let shown = path.display().to_string();
    let io = |e: std::io::Error| PasswordFileError::Io {
        path: shown.clone(),
        kind: e.kind(),
    };
    let meta = std::fs::metadata(path).map_err(io)?;
    if crate::auth::key::check_mode_and_owner(
        path,
        meta.mode(),
        meta.uid(),
        crate::auth::key::euid(),
    )
    .is_err()
    {
        return Err(PasswordFileError::Mode { path: shown });
    }
    let raw = Zeroizing::new(std::fs::read_to_string(path).map_err(io)?);
    let line = raw.lines().next().unwrap_or_default().trim();
    if line.is_empty() {
        return Err(PasswordFileError::Empty { path: shown });
    }
    Ok(Zeroizing::new(line.to_owned()))
}

impl Verifier {
    /// The verifier of `config`, writing through `http` and `trust` (the
    /// Locus trust link, when cairn has one), resolving with `resolver`,
    /// with `password` read from `password_file` (when set), and reading
    /// current profiles from `profiles`.
    pub fn new(
        pool: PgPool,
        config: VerificationConfig,
        http: HttpClient,
        resolver: DidResolver,
        trust: Option<TrustLink>,
        password: Option<Zeroizing<String>>,
        profiles: Arc<dyn Profiles>,
    ) -> Self {
        Self {
            pool,
            config,
            http,
            resolver,
            trust,
            password,
            session: tokio::sync::Mutex::new(None),
            oauth: None,
            profiles,
            badges: badges::Badges::fallback_only(),
            health: Mutex::default(),
        }
    }

    /// The verifier writing through `oauth` too (after the Locus trust link,
    /// before the app password) while it holds a session for the verifier.
    #[must_use]
    pub fn with_oauth(mut self, oauth: Arc<dyn OAuthWrites>) -> Self {
        self.oauth = Some(oauth);
        self
    }

    /// Whether an OAuth session for the verifier is held now.
    pub fn has_oauth(&self) -> bool {
        self.oauth.as_ref().is_some_and(|o| o.holds(self.did()))
    }

    pub(crate) fn oauth(&self) -> Option<&Arc<dyn OAuthWrites>> {
        self.oauth.as_ref()
    }

    /// The verifier with prism's badge list (without one, the default badge
    /// alone).
    #[must_use]
    pub fn with_badges(mut self, badges: badges::Badges) -> Self {
        self.badges = badges;
        self
    }

    /// The badges it can award.
    pub fn badges(&self) -> &badges::Badges {
        &self.badges
    }

    /// The configuration.
    pub fn config(&self) -> &VerificationConfig {
        &self.config
    }

    /// The verifier's DID.
    pub fn did(&self) -> &str {
        self.config.did.as_str()
    }

    /// The database.
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// The resolver its writes and the reconcile use.
    pub fn resolver(&self) -> &DidResolver {
        &self.resolver
    }

    /// The HTTP client.
    pub fn http(&self) -> &HttpClient {
        &self.http
    }

    /// Whether an app password is configured.
    pub fn has_password(&self) -> bool {
        self.password.is_some()
    }

    /// The current-profile source.
    pub fn profiles(&self) -> &dyn Profiles {
        &*self.profiles
    }

    /// A copy of the live state.
    pub fn health(&self) -> Health {
        self.health
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn note(&self, f: impl FnOnce(&mut Health)) {
        f(&mut self.health.lock().unwrap_or_else(PoisonError::into_inner));
    }

    /// Resolve the verifier's DID now and note its `#atproto_pds` (the
    /// banner on Configure → Verification when it has none). Never fatal.
    pub async fn check_document(&self) -> Result<Url, String> {
        let r = match self.resolver.resolve(self.did(), Freshness::Fresh).await {
            Ok(doc) => doc.pds_endpoint().ok_or_else(|| {
                format!(
                    "the verifier's DID document ({}) names no #atproto_pds",
                    self.did()
                )
            }),
            Err(e) => Err(format!(
                "the verifier's DID {} does not resolve: {e}",
                self.did()
            )),
        };
        self.note(|h| {
            h.pds = Some(
                r.as_ref()
                    .map(|u| u.as_str().to_owned())
                    .map_err(Clone::clone),
            );
        });
        if let Err(why) = &r {
            tracing::warn!(event = "verifier_document_unusable", did = %self.did(), why = %why);
        }
        r
    }
}

#[cfg(test)]
pub(crate) mod tests;
