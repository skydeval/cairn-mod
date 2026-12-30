//! Setting the verifier up from Configure → Verification, and the OAuth
//! session cairn keeps to write its records.
//!
//! - **Who.** Every change here (save, remove, sign in, sign out) needs
//!   `labeler.setup` on the primary labeler, the gate of the instance's other
//!   settings (an owner or an admin), and its CSRF token. Each is audited on
//!   the instance's chain ([`crate::verification::settings`]).
//! - **The setup form** takes a handle or a DID; the page shows the DID, its
//!   handle and its `#atproto_pds` before anything is saved. The login
//!   service defaults to that PDS; an override is for an account an entryway
//!   signs in (`https://bsky.social`). The index options are fields. While
//!   `[verification]` is in the configuration file, the form is shown
//!   disabled and a POST is refused: the file wins. Saving or removing takes
//!   effect at once ([`crate::verification::live`]). Removing keeps every
//!   record already written and the index.
//! - **Sign in as the verifier** runs an OAuth flow of its own kind
//!   ([`FlowKind::Verifier`], [`VERIFIER_SCOPE`]) for the verifier's DID.
//!   As with a publish, the callback (reached from the authorization server's
//!   site, so without the `SameSite=Strict` cookie) only parks the code and
//!   shows a Continue page; its same-site POST carries the cookie of the UI
//!   session that started it, and only then is the code exchanged. The token
//!   answer's `sub` must be the verifier in force: any other account is
//!   refused, its tokens revoked, and nothing kept. The session is kept, so
//!   later grants and revocations can write.
//! - **Kept at rest** in the key directory as `verifier-oauth.json` (mode
//!   `0600`, written whole and renamed into place): the refresh token, the
//!   DPoP key and the authorization server. The access token is held in
//!   memory only. Never in the database, a page, a log or an audit row: the
//!   database holds only who is signed in, since when, the last write, and
//!   whether the session expired (`service_state` `verifier_oauth`).
//! - **Use** ([`OAuthWrites`]): a write refreshes first when no access token
//!   is held, and once more on an expired token; a refresh the server
//!   refuses ends the session (the file is deleted; the screen says to sign
//!   in again) and writes nothing through it. **Sign out** revokes the
//!   tokens and deletes the file.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use askama::Template;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use futures_util::future::BoxFuture;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::time::Instant;
use url::Url;
use zeroize::Zeroizing;

use super::actions::Fields;
use super::oauth::{FlowKind, Flows, Grant, OAuthError, RefreshError, Tokens, VERIFIER_SCOPE};
use super::session::Session;
use super::verification::{CONFIGURE_PATH, Ext, VerificationUi};
use super::{UiState, csrf_field, csrf_refusal, nav, no_store, page, render, see_other, signed_in};
use crate::auth::roles::{self, Permission};
use crate::clients::did::Freshness;
use crate::clients::http::Answer;
use crate::config::NormalizedUrl;
use crate::error::Error;
use crate::verification::settings::{self, Settings};
use crate::verification::{OAuthFail, OAuthWrites, store};

/// The setup form's save.
pub const SETUP_PATH: &str = "/ui/configure/verification/setup";
/// "Remove verifier".
pub const REMOVE_PATH: &str = "/ui/configure/verification/remove";
/// "Sign in as the verifier".
pub const SIGN_IN_PATH: &str = "/ui/configure/verification/sign-in";
/// The Continue page's POST.
pub const CONTINUE_PATH: &str = "/ui/configure/verification/sign-in/continue";
/// "Sign out verifier".
pub const SIGN_OUT_PATH: &str = "/ui/configure/verification/sign-out";
/// The kept session's file in the key directory.
pub const SESSION_FILE: &str = "verifier-oauth.json";
/// `service_state` key: who is signed in, since when, the last write, and
/// whether it expired (no secret).
pub const STATE_KEY: &str = "verifier_oauth";
/// How long the Continue page waits.
pub const PARK_TTL: Duration = Duration::from_secs(120);

const NOT_SIGNED_IN: &str = "nobody is signed in as the verifier";
const EXPIRED: &str =
    "the verifier's sign-in has expired; sign in again on Configure → Verification";

pub(crate) fn random(n: usize) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(proto_blue::crypto::random_bytes(n))
}

pub(crate) fn same(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

/// The session held in memory.
pub(crate) struct Held {
    pub(crate) did: String,
    pub(crate) pds: Url,
    pub(crate) since: DateTime<Utc>,
    pub(crate) tokens: Tokens,
}

/// A sign-in started from the screen.
struct Pending {
    token: String,
    ui_key: Vec<u8>,
    actor: String,
    did: String,
    state: String,
    started: Instant,
    parked: Option<(Grant, Zeroizing<String>, Instant)>,
}

/// The kept session's state as the screen shows it.
#[derive(Debug, Clone, Default)]
pub struct Status {
    /// Signed in as.
    pub did: String,
    /// Since.
    pub since: Option<DateTime<Utc>>,
    /// The last write through it.
    pub last_write: Option<DateTime<Utc>>,
    /// When it expired, and why (sign in again).
    pub expired: Option<(DateTime<Utc>, String)>,
    /// A session is held now.
    pub held: bool,
}

/// The verifier's kept OAuth session and the sign-ins in flight.
pub struct VerifierSignIn {
    pool: PgPool,
    flows: Flows,
    key_dir: Option<PathBuf>,
    held: tokio::sync::Mutex<Option<Held>>,
    holding: Mutex<Option<String>>,
    pending: Mutex<HashMap<String, Pending>>,
}

impl std::fmt::Debug for VerifierSignIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifierSignIn")
            .field("holding", &self.holding_did())
            .finish_non_exhaustive()
    }
}

pub(crate) fn time_of(v: &Value, k: &str) -> Option<DateTime<Utc>> {
    v.get(k)
        .and_then(Value::as_str)
        .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
        .map(|t| t.with_timezone(&Utc))
}

pub(crate) fn io_why(path: &Path, e: &std::io::Error) -> String {
    format!("{}: {}", path.display(), e.kind())
}

/// Write `body` to `path` whole: a new temporary file (mode `0600`),
/// `fsync`ed, renamed over the old one, then the directory `fsync`ed.
pub(crate) fn write_whole(path: &Path, body: &[u8]) -> Result<(), String> {
    fn write(dir: &Path, tmp: &Path, body: &[u8], to: &Path) -> std::io::Result<()> {
        use std::io::Write as _;
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(tmp)?;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        f.write_all(body)?;
        f.sync_all()?;
        std::fs::rename(tmp, to)?;
        std::fs::File::open(dir)?.sync_all()
    }
    let dir = path.parent().ok_or("the session file has no directory")?;
    let name = path
        .file_name()
        .map_or_else(|| SESSION_FILE.into(), |n| n.to_string_lossy());
    let tmp = dir.join(format!(".{name}.{}.tmp", std::process::id()));
    let written = write(dir, &tmp, body, path);
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written.map_err(|e| io_why(path, &e))
}

/// The kept session read back under the key-file rules.
pub(crate) fn read_kept(path: &Path) -> Result<Held, String> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(path).map_err(|e| io_why(path, &e))?;
    if crate::auth::key::check_mode_and_owner(
        path,
        meta.mode(),
        meta.uid(),
        crate::auth::key::euid(),
    )
    .is_err()
    {
        return Err(format!(
            "{} must have mode 600 and be owned by cairn's user",
            path.display()
        ));
    }
    let text = Zeroizing::new(std::fs::read_to_string(path).map_err(|e| io_why(path, &e))?);
    let mut v: Value = serde_json::from_str(&text).map_err(|_| "not a kept session".to_owned())?;
    let held = held_of(&v);
    if let Some(Value::String(s)) = v.get_mut("tokens") {
        use zeroize::Zeroize as _;
        s.zeroize();
    }
    held.ok_or_else(|| "not a kept session".to_owned())
}

pub(crate) fn held_of(v: &Value) -> Option<Held> {
    Some(Held {
        did: v.get("did")?.as_str()?.to_owned(),
        pds: Url::parse(v.get("pds")?.as_str()?).ok()?,
        since: time_of(v, "since")?,
        tokens: Tokens::from_kept(v.get("tokens")?.as_str()?)?,
    })
}

/// The file's text for `h` (zeroized when dropped).
pub(crate) fn kept_text(h: &Held) -> Option<Zeroizing<String>> {
    let tokens = h.tokens.kept()?;
    let mut v = json!({"did": h.did, "pds": h.pds.as_str(),
                       "since": h.since.to_rfc3339(), "tokens": tokens.as_str()});
    let text = Zeroizing::new(v.to_string());
    if let Some(Value::String(s)) = v.get_mut("tokens") {
        use zeroize::Zeroize as _;
        s.zeroize();
    }
    Some(text)
}

impl VerifierSignIn {
    /// The store over `flows`, keeping the session in `key_dir`.
    pub fn new(pool: PgPool, flows: Flows, key_dir: Option<PathBuf>) -> Self {
        Self {
            pool,
            flows,
            key_dir,
            held: tokio::sync::Mutex::new(None),
            holding: Mutex::new(None),
            pending: Mutex::default(),
        }
    }

    fn holding_did(&self) -> Option<String> {
        self.holding
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn set_holding(&self, did: Option<String>) {
        *self.holding.lock().unwrap_or_else(PoisonError::into_inner) = did;
    }

    /// Where the session is kept: the key directory, when cairn can write
    /// it.
    fn file(&self) -> Result<PathBuf, String> {
        let dir = crate::model::labeler::keys::KeyDir::open(self.key_dir.as_deref());
        match (dir.path(), dir.writable()) {
            (Some(p), true) => Ok(p.join(SESSION_FILE)),
            (None, _) => Err(
                "[labelers] key_dir is not set, so cairn has nowhere to keep the verifier's session"
                    .to_owned(),
            ),
            (Some(p), false) => Err(format!(
                "the key directory {} cannot be written (it must be mode 700 and owned by cairn's user)",
                p.display()
            )),
        }
    }

    /// Whether a session can be kept (the key directory is writable), or
    /// why not.
    ///
    /// # Errors
    ///
    /// Why not, in words.
    pub fn can_keep(&self) -> Result<(), String> {
        self.file().map(|_| ())
    }

    /// Read the kept session back (at start). A file that breaks the rules
    /// is left alone, and logged.
    pub async fn load(&self) {
        let Ok(path) = self.file() else {
            return;
        };
        if !path.exists() {
            return;
        }
        match read_kept(&path) {
            Ok(h) => {
                tracing::info!(event = "verifier_oauth_loaded", did = %h.did);
                self.set_holding(Some(h.did.clone()));
                *self.held.lock().await = Some(h);
            }
            Err(why) => tracing::warn!(event = "verifier_oauth_unreadable", why = %why),
        }
    }

    /// The session's state for the screen.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn status(&self) -> Result<Option<Status>, sqlx::Error> {
        let Some(v) = store::state(&self.pool, STATE_KEY).await? else {
            return Ok(None);
        };
        let did = v["did"].as_str().unwrap_or_default().to_owned();
        Ok(Some(Status {
            held: self.holding_did().as_deref() == Some(did.as_str()),
            since: time_of(&v, "since"),
            last_write: time_of(&v, "lastWrite"),
            expired: time_of(&v, "expiredAt")
                .map(|t| (t, v["why"].as_str().unwrap_or_default().to_owned())),
            did,
        }))
    }

    async fn note_write(&self) {
        if let Ok(Some(mut v)) = store::state(&self.pool, STATE_KEY).await {
            v["lastWrite"] = json!(Utc::now().to_rfc3339());
            if let Err(e) = store::set_state(&self.pool, STATE_KEY, &v).await {
                tracing::warn!(event = "verifier_oauth_state_failed", error = %Error::from(e));
            }
        }
    }

    async fn clear_state(&self) {
        if let Err(e) = sqlx::query("DELETE FROM service_state WHERE key = $1")
            .bind(STATE_KEY)
            .execute(&self.pool)
            .await
        {
            tracing::warn!(event = "verifier_oauth_state_failed", error = %Error::from(e));
        }
    }

    fn delete_file(&self) {
        if let Ok(p) = self.file() {
            match std::fs::remove_file(&p) {
                Ok(()) => {
                    if let Some(d) = p.parent()
                        && let Ok(f) = std::fs::File::open(d)
                    {
                        let _ = f.sync_all();
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    tracing::warn!(event = "verifier_oauth_delete_failed", why = %io_why(&p, &e))
                }
            }
        }
    }

    /// Keep `tokens` as the verifier `did`'s session at `pds`: written to
    /// the key directory first, then held. A session held before is revoked.
    /// On a failure the tokens are revoked and nothing is kept.
    async fn keep(&self, did: &str, pds: Url, tokens: Tokens) -> Result<(), String> {
        let held = Held {
            did: did.to_owned(),
            pds,
            since: Utc::now(),
            tokens,
        };
        let written = match (self.file(), kept_text(&held)) {
            (Ok(path), Some(text)) => write_whole(&path, text.as_bytes()),
            (Err(why), _) => Err(why),
            (_, None) => Err("the authorization server issued no refresh token".to_owned()),
        };
        if let Err(why) = written {
            self.flows.revoke(&held.tokens).await;
            return Err(why);
        }
        let since = held.since;
        let old = self.held.lock().await.replace(held);
        self.set_holding(Some(did.to_owned()));
        if let Some(o) = old {
            self.flows.revoke(&o.tokens).await;
        }
        if let Err(e) = store::set_state(
            &self.pool,
            STATE_KEY,
            &json!({"did": did, "since": since.to_rfc3339()}),
        )
        .await
        {
            tracing::warn!(event = "verifier_oauth_state_failed", error = %Error::from(e));
        }
        Ok(())
    }

    /// End the session: its tokens revoked, the file deleted, the state
    /// cleared. The DID that was signed in and whether both revocations
    /// worked, when one was held.
    pub async fn sign_out(&self) -> Option<(String, bool)> {
        let old = self.held.lock().await.take();
        self.set_holding(None);
        self.delete_file();
        self.clear_state().await;
        match old {
            Some(o) => {
                let revoked = self.flows.revoke(&o.tokens).await.ok();
                Some((o.did, revoked))
            }
            None => None,
        }
    }

    /// The session is over (a refused refresh): dropped, its file deleted,
    /// and the screen told.
    async fn expire(&self, slot: &mut Option<Held>, why: &str) {
        let gone = slot.take();
        self.set_holding(None);
        self.delete_file();
        if let Some(h) = gone {
            tracing::warn!(event = "verifier_oauth_expired", did = %h.did, why = %why);
            let mut v = store::state(&self.pool, STATE_KEY)
                .await
                .ok()
                .flatten()
                .unwrap_or_else(|| json!({"did": h.did}));
            v["expiredAt"] = json!(Utc::now().to_rfc3339());
            v["why"] = json!(why);
            if let Err(e) = store::set_state(&self.pool, STATE_KEY, &v).await {
                tracing::warn!(event = "verifier_oauth_state_failed", error = %Error::from(e));
            }
        }
    }

    /// Refresh the held session, keeping the rotated refresh token.
    async fn refresh_in(&self, slot: &mut Option<Held>) -> Result<(), OAuthFail> {
        let Some(h) = slot.as_mut() else {
            return Err(OAuthFail::Closed(NOT_SIGNED_IN.into()));
        };
        match self.flows.refresh(&mut h.tokens).await {
            Ok(()) => {
                let kept = match (self.file(), kept_text(h)) {
                    (Ok(path), Some(text)) => write_whole(&path, text.as_bytes()),
                    (Err(why), _) => Err(why),
                    (_, None) => Err("no refresh token to keep".to_owned()),
                };
                if let Err(why) = kept {
                    tracing::warn!(event = "verifier_oauth_keep_failed", why = %why);
                }
                Ok(())
            }
            Err(RefreshError::Over) => {
                self.expire(slot, "the authorization server refused the refresh")
                    .await;
                Err(OAuthFail::Closed(EXPIRED.into()))
            }
            Err(RefreshError::Unanswered) => Err(OAuthFail::Unanswered(
                "the authorization server did not answer the refresh".into(),
            )),
        }
    }

    async fn post_as(
        &self,
        did: &str,
        nsid: &str,
        body: &Value,
    ) -> Result<(Answer, Url), OAuthFail> {
        let mut slot = self.held.lock().await;
        match slot.as_ref() {
            Some(h) if h.did == did => {}
            _ => return Err(OAuthFail::Closed(NOT_SIGNED_IN.into())),
        }
        let mut refreshed = false;
        if slot.as_ref().is_some_and(|h| !h.tokens.has_access()) {
            refreshed = true;
            self.refresh_in(&mut slot).await?;
        }
        loop {
            let Some(h) = slot.as_mut() else {
                return Err(OAuthFail::Closed(NOT_SIGNED_IN.into()));
            };
            let pds = h.pds.clone();
            let url = crate::verification::session::xrpc(pds.as_str(), nsid)
                .ok_or_else(|| OAuthFail::Unanswered("the PDS URL is not usable".into()))?;
            let a = self
                .flows
                .rs_post(&mut h.tokens, &url, body)
                .await
                .map_err(|e| OAuthFail::Unanswered(e.to_string()))?;
            if crate::verification::session::expired(&a) && !refreshed {
                refreshed = true;
                self.refresh_in(&mut slot).await?;
                continue;
            }
            drop(slot);
            if (200..300).contains(&a.status) {
                self.note_write().await;
            }
            return Ok((a, pds));
        }
    }

    fn add_pending(&self, pid: String, p: Pending) {
        let mut m = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        m.retain(|_, x| x.started.elapsed() < super::oauth::FLOW_TTL + PARK_TTL);
        m.insert(pid, p);
    }

    fn drop_state(&self, state: &str) {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|_, p| p.state != state);
    }

    /// Park the callback's grant and code on the sign-in it belongs to: its
    /// pid, token and the verifier's DID.
    fn park(
        &self,
        state: &str,
        grant: Grant,
        code: Zeroizing<String>,
    ) -> Option<(String, String, String)> {
        let mut m = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        let (pid, p) = m.iter_mut().find(|(_, p)| p.state == state)?;
        p.parked = Some((grant, code, Instant::now()));
        Some((pid.clone(), p.token.clone(), p.did.clone()))
    }

    fn take_pending(&self, pid: &str) -> Option<Pending> {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(pid)
    }
}

impl OAuthWrites for VerifierSignIn {
    fn holds(&self, did: &str) -> bool {
        self.holding_did().as_deref() == Some(did)
    }

    fn post<'a>(
        &'a self,
        did: &'a str,
        nsid: &'a str,
        body: &'a Value,
    ) -> BoxFuture<'a, Result<(Answer, Url), OAuthFail>> {
        Box::pin(self.post_as(did, nsid, body))
    }
}

// ---------------------------------------------------------------------------
// The handlers
// ---------------------------------------------------------------------------

/// Whether `did` may change the verifier: `labeler.setup` on the primary.
///
/// # Errors
///
/// A database error.
pub async fn may_set_up(pool: &PgPool, did: &str) -> Result<bool, sqlx::Error> {
    let mut conn = pool.acquire().await?;
    Ok(roles::grants_on(&mut conn, did, roles::PRIMARY)
        .await?
        .is_some_and(|g| g.has(Permission::LabelerSetup)))
}

fn forbidden() -> Response {
    no_store(page(
        StatusCode::FORBIDDEN,
        "refused",
        "Setting up the verifier is for members who set up the primary labeler (an owner or an \
         admin).",
    ))
}

fn refused(status: StatusCode, message: &str) -> Response {
    no_store(page(status, "verifier", message))
}

/// A change's checks: signed in, its CSRF token, and `labeler.setup` on the
/// primary.
async fn gate(st: &UiState, headers: &HeaderMap, body: &[u8]) -> Result<Session, Response> {
    let s = signed_in(&st.pool, headers).await?;
    if let Some(r) = csrf_refusal(&s, headers, csrf_field(body).as_deref()) {
        return Err(r);
    }
    match may_set_up(&st.pool, &s.did).await {
        Ok(true) => Ok(s),
        Ok(false) => {
            tracing::warn!(event = "ui_verifier_setup_refused", did = %s.did);
            Err(forbidden())
        }
        Err(e) => Err(Error::from(e).into_response()),
    }
}

fn ui_of(ext: &Ext) -> Option<std::sync::Arc<VerificationUi>> {
    ext.as_ref().map(|e| e.0.clone())
}

const IN_FILE: &str = "The verifier is set in the configuration file ([verification]), which takes \
                       precedence: change it there.";

/// An account as the setup form shows it before saving.
#[derive(Debug, Clone, Default)]
pub struct Resolved {
    /// Its DID.
    pub did: String,
    /// Its handle, or empty.
    pub handle: String,
    /// Its `#atproto_pds`.
    pub pds: String,
}

/// A handle or DID typed into the form, resolved fresh: the DID, its handle
/// and its PDS.
///
/// # Errors
///
/// Why not, in words.
pub async fn resolve(flows: &Flows, typed: &str) -> Result<Resolved, String> {
    let t = typed.trim();
    let acct = flows
        .account(t)
        .await
        .map_err(|_| format!("{t} is not a DID or a handle that resolves to one."))?;
    let doc = flows
        .resolver()
        .resolve(&acct.did, Freshness::Fresh)
        .await
        .map_err(|e| format!("{}'s DID document could not be read: {e}.", acct.did))?;
    let pds = doc
        .pds_endpoint()
        .ok_or_else(|| format!("{}'s DID document names no PDS.", acct.did))?;
    Ok(Resolved {
        handle: acct
            .handle
            .or_else(|| doc.handle().map(str::to_owned))
            .unwrap_or_default(),
        did: acct.did,
        pds: pds.as_str().trim_end_matches('/').to_owned(),
    })
}

/// `POST /ui/configure/verification/setup` (CSRF, `labeler.setup` on the
/// primary): save the verifier (`did`, `login_url`, `issuers`,
/// `jetstream_url`, `publish_to_prism`), in force at once.
pub async fn setup(
    State(st): State<UiState>,
    ext: Ext,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let s = match gate(&st, &headers, &body).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Some(ui) = ui_of(&ext) else {
        return refused(
            StatusCode::SERVICE_UNAVAILABLE,
            "Verification is not available here.",
        );
    };
    if ui.verifier.in_file() {
        return refused(StatusCode::CONFLICT, IN_FILE);
    }
    if !ui.verifier.can_set_up() {
        return refused(
            StatusCode::SERVICE_UNAVAILABLE,
            "The verifier cannot be set up here.",
        );
    }
    let f = Fields::parse(&body);
    let typed = f.get("did").trim().to_owned();
    if !typed.starts_with("did:") {
        return refused(
            StatusCode::BAD_REQUEST,
            "Look the account up first: the form saves the DID it showed.",
        );
    }
    let r = match resolve(&st.flows, &typed).await {
        Ok(r) => r,
        Err(why) => return refused(StatusCode::BAD_REQUEST, &why),
    };
    let login_url = match f.get("login_url").trim() {
        "" => r.pds.clone(),
        u => match NormalizedUrl::with_scheme(u, "https") {
            Ok(n) => n.as_str().trim_end_matches('/').to_owned(),
            Err(_) => {
                return refused(
                    StatusCode::BAD_REQUEST,
                    "The login service is an https URL, such as https://bsky.social.",
                );
            }
        },
    };
    let mut issuers = Vec::new();
    for line in f
        .get("issuers")
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
    {
        match super::handles::account_input(&st.flows, line).await {
            Some(d) if d.starts_with("did:") && crate::config::Did::parse(&d).is_some() => {
                if !issuers.contains(&d) {
                    issuers.push(d);
                }
            }
            _ => {
                return refused(
                    StatusCode::BAD_REQUEST,
                    &format!("{line} is not a DID or a handle that resolves to one."),
                );
            }
        }
    }
    let jetstream_url = match f.get("jetstream_url").trim() {
        "" => None,
        j => match NormalizedUrl::with_scheme(j, "wss") {
            Ok(n) => Some(n.as_str().to_owned()),
            Err(_) => {
                return refused(
                    StatusCode::BAD_REQUEST,
                    "The jetstream is a wss URL, such as wss://jetstream2.us-east.bsky.network/subscribe.",
                );
            }
        },
    };
    let saved = Settings {
        did: r.did.clone(),
        login_url,
        pds_seen: Some(r.pds.clone()),
        issuers_to_index: issuers,
        jetstream_url,
        publish_to_prism: f.on("publish_to_prism"),
        set_by: s.did.clone(),
        set_at: Utc::now(),
    };
    if saved.config().is_none() {
        return refused(StatusCode::BAD_REQUEST, "These settings do not parse.");
    }
    let before = settings::load(&st.pool).await.ok().flatten();
    if let Err(e) = settings::save(&st.pool, &saved).await {
        return e.into_response();
    }
    // A session signed in for another account is of no use now.
    if before.is_some_and(|b| b.did != saved.did)
        && let Some(signin) = &ui.signin
        && let Some((did, revoked)) = signin.sign_out().await
    {
        audit_logged(
            &st.pool,
            &s.did,
            settings::SIGNED_OUT,
            json!({"did": did, "revoked": revoked, "reason": "the verifier changed"}),
        )
        .await;
    }
    if let Err(e) = ui.verifier.reload().await {
        return Error::from(e).into_response();
    }
    tracing::info!(event = "ui_verifier_saved", did = %s.did, verifier = %saved.did);
    no_store(see_other(&nav::with_outcome(CONFIGURE_PATH, "saved")))
}

/// `POST /ui/configure/verification/remove` (CSRF, `labeler.setup` on the
/// primary): clear the saved verifier, and sign it out. Records already
/// written are not deleted; the index stays listed.
pub async fn remove(
    State(st): State<UiState>,
    ext: Ext,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let s = match gate(&st, &headers, &body).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Some(ui) = ui_of(&ext) else {
        return refused(
            StatusCode::SERVICE_UNAVAILABLE,
            "Verification is not available here.",
        );
    };
    if ui.verifier.in_file() {
        return refused(StatusCode::CONFLICT, IN_FILE);
    }
    match settings::remove(&st.pool, &s.did).await {
        Ok(_) => {}
        Err(e) => return e.into_response(),
    }
    if let Some(signin) = &ui.signin
        && let Some((did, revoked)) = signin.sign_out().await
    {
        audit_logged(
            &st.pool,
            &s.did,
            settings::SIGNED_OUT,
            json!({"did": did, "revoked": revoked, "reason": "the verifier was removed"}),
        )
        .await;
    }
    if let Err(e) = ui.verifier.reload().await {
        return Error::from(e).into_response();
    }
    tracing::info!(event = "ui_verifier_removed", did = %s.did);
    no_store(see_other(&nav::with_outcome(CONFIGURE_PATH, "removed")))
}

async fn audit_logged(pool: &PgPool, by: &str, kind: &str, body: Value) {
    if let Err(e) = settings::audit(pool, by, kind, body).await {
        tracing::warn!(event = "verifier_audit_failed", kind, error = %e);
    }
}

/// `POST /ui/configure/verification/sign-in` (CSRF, `labeler.setup` on the
/// primary): start a sign-in as the verifier in force.
pub async fn sign_in(
    State(st): State<UiState>,
    ext: Ext,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let s = match gate(&st, &headers, &body).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Some(ui) = ui_of(&ext) else {
        return refused(
            StatusCode::SERVICE_UNAVAILABLE,
            "Verification is not available here.",
        );
    };
    let Some(signin) = ui.signin.clone() else {
        return refused(
            StatusCode::SERVICE_UNAVAILABLE,
            "Signing in as the verifier is not available here.",
        );
    };
    let Some(v) = ui.verifier.current() else {
        return refused(StatusCode::BAD_REQUEST, "Set up the verifier first.");
    };
    if let Err(why) = signin.can_keep() {
        return refused(
            StatusCode::CONFLICT,
            &format!("The session could not be kept: {why}."),
        );
    }
    let did = v.did().to_owned();
    match st
        .flows
        .begin(FlowKind::Verifier, &did, VERIFIER_SCOPE, Freshness::Fresh)
        .await
    {
        Ok((state, to)) => {
            signin.add_pending(
                random(24),
                Pending {
                    token: random(24),
                    ui_key: s.key(),
                    actor: s.did.clone(),
                    did,
                    state,
                    started: Instant::now(),
                    parked: None,
                },
            );
            no_store(super::leave_for(&to))
        }
        Err(OAuthError::ScopeRefused) => refused(
            StatusCode::BAD_GATEWAY,
            "The verifier's authorization server does not grant the scopes cairn needs to write \
             verification records. Nothing was kept.",
        ),
        Err(e) => refused(
            StatusCode::BAD_GATEWAY,
            &format!("The sign-in could not start: {e}."),
        ),
    }
}

/// The callback's query.
#[derive(Deserialize)]
pub struct Callback {
    state: Option<String>,
    code: Option<String>,
    iss: Option<String>,
    error: Option<String>,
}

#[derive(Template)]
#[template(path = "verifier_continue.html")]
struct ContinueTemplate<'a> {
    did: &'a str,
    pid: &'a str,
    token: &'a str,
    action: &'a str,
}

/// `GET /ui/oauth/verifier-callback`: park the code and show the Continue
/// page. No cookie is read or needed; nothing is exchanged here.
pub async fn callback(State(st): State<UiState>, ext: Ext, Query(q): Query<Callback>) -> Response {
    let Some(signin) = ui_of(&ext).and_then(|u| u.signin.clone()) else {
        return refused(
            StatusCode::SERVICE_UNAVAILABLE,
            "Signing in as the verifier is not available here.",
        );
    };
    let Some(state) = q.state else {
        return refused(StatusCode::BAD_REQUEST, "The sign-in was not completed.");
    };
    let (Some(code), Some(iss)) = (q.code, q.iss) else {
        let who = st.flows.pending_did(&state).unwrap_or_default();
        super::oauth::log_incomplete(FlowKind::Verifier, &who, q.error.as_deref());
        st.flows.forget(&state);
        signin.drop_state(&state);
        return refused(
            StatusCode::BAD_REQUEST,
            "The sign-in was not completed; nothing was kept.",
        );
    };
    let code = Zeroizing::new(code);
    let grant = match st.flows.take(&state, FlowKind::Verifier, &iss) {
        Ok(g) => g,
        Err(e) => {
            signin.drop_state(&state);
            tracing::warn!(event = "verifier_callback_refused", error = %e);
            return refused(StatusCode::BAD_REQUEST, &format!("{e}; nothing was kept."));
        }
    };
    let Some((pid, token, did)) = signin.park(&state, grant, code) else {
        return refused(
            StatusCode::BAD_REQUEST,
            "This sign-in expired or was not started here.",
        );
    };
    no_store(render(
        StatusCode::OK,
        &ContinueTemplate {
            did: &did,
            pid: &pid,
            token: &token,
            action: CONTINUE_PATH,
        },
    ))
}

/// `POST /ui/configure/verification/sign-in/continue` (`pid`, `token`, and
/// the cookie of the UI session that started it): exchange the parked code,
/// check that the verifier signed in, and keep the session.
pub async fn continue_post(
    State(st): State<UiState>,
    ext: Ext,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    super::publish::to_its_end(run_continue(st, ext, headers, body)).await
}

async fn run_continue(st: UiState, ext: Ext, headers: HeaderMap, body: Bytes) -> Response {
    let Some(ui) = ui_of(&ext) else {
        return refused(
            StatusCode::SERVICE_UNAVAILABLE,
            "Verification is not available here.",
        );
    };
    let Some(signin) = ui.signin.clone() else {
        return refused(
            StatusCode::SERVICE_UNAVAILABLE,
            "Signing in as the verifier is not available here.",
        );
    };
    let f = Fields::parse(&body);
    let Some(p) = signin.take_pending(f.get("pid")) else {
        return refused(
            StatusCode::BAD_REQUEST,
            "This sign-in has ended or was not started here.",
        );
    };
    if !same(f.get("token"), &p.token) {
        return refused(
            StatusCode::FORBIDDEN,
            "Refused: the request's token is not the sign-in's. Nothing was kept.",
        );
    }
    match super::session::current(&st.pool, &headers).await {
        Ok(Some(u)) if u.key() == p.ui_key => {}
        Ok(_) => {
            return refused(
                StatusCode::FORBIDDEN,
                "Refused: the request did not carry the UI session that started the sign-in. \
                 Nothing was kept.",
            );
        }
        Err(e) => return Error::from(e).into_response(),
    }
    match may_set_up(&st.pool, &p.actor).await {
        Ok(true) => {}
        Ok(false) => return forbidden(),
        Err(e) => return Error::from(e).into_response(),
    }
    let Some((grant, code, at)) = p.parked else {
        return refused(
            StatusCode::CONFLICT,
            "This sign-in is not waiting to continue.",
        );
    };
    if at.elapsed() >= PARK_TTL {
        return refused(
            StatusCode::GONE,
            "The sign-in expired before Continue; nothing was kept. Sign in again.",
        );
    }
    let asked = grant.scope().to_owned();
    let issuer = grant.server().issuer.clone();
    let grant_pds = grant.pds().clone();
    let grant_did = grant.did().to_owned();
    let tokens = match st.flows.exchange(grant, &code).await {
        Ok(t) => t,
        Err(_) => {
            return refused(
                StatusCode::BAD_GATEWAY,
                "The authorization server did not issue tokens; nothing was kept.",
            );
        }
    };
    drop(code);
    // Only the verifier in force now.
    let expected = ui.verifier.current().map(|v| v.did().to_owned());
    if tokens.sub != grant_did || expected.as_deref() != Some(tokens.sub.as_str()) {
        let revoked = st.flows.revoke(&tokens).await.ok();
        tracing::warn!(event = "verifier_sign_in_refused", expected = ?expected, signed_in = %tokens.sub);
        audit_logged(
            &st.pool,
            &p.actor,
            settings::SIGN_IN_REFUSED,
            json!({"expected": expected, "signedIn": tokens.sub, "revoked": revoked}),
        )
        .await;
        return refused(
            StatusCode::FORBIDDEN,
            &format!(
                "Signed in as {}, which is not the verifier ({}). The sign-in was revoked and \
                 nothing was kept.",
                tokens.sub,
                expected.as_deref().unwrap_or("none is set up")
            ),
        );
    }
    let problem = if tokens.covers(&asked) {
        match st.flows.discover(&grant_did, Freshness::Fresh).await {
            Ok((server, pds)) if server.issuer == issuer && pds == grant_pds => None,
            _ => Some(
                "The authorization server is not the verifier's. The sign-in was revoked and \
                 nothing was kept.",
            ),
        }
    } else {
        Some(
            "The authorization server did not grant the scopes cairn needs to write verification \
             records. The sign-in was revoked and nothing was kept.",
        )
    };
    if let Some(m) = problem {
        st.flows.revoke(&tokens).await;
        return refused(StatusCode::BAD_GATEWAY, m);
    }
    if let Err(why) = signin.keep(&grant_did, grant_pds, tokens).await {
        tracing::warn!(event = "verifier_oauth_keep_failed", why = %why);
        return refused(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("The session could not be kept ({why}). It was revoked."),
        );
    }
    audit_logged(
        &st.pool,
        &p.actor,
        settings::SIGNED_IN,
        json!({"did": grant_did, "issuer": issuer}),
    )
    .await;
    tracing::info!(event = "verifier_signed_in", did = %grant_did, by = %p.actor);
    no_store(see_other(&nav::with_outcome(CONFIGURE_PATH, "signed-in")))
}

/// `POST /ui/configure/verification/sign-out` (CSRF, `labeler.setup` on the
/// primary): revoke the kept session and delete it.
pub async fn sign_out(
    State(st): State<UiState>,
    ext: Ext,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let s = match gate(&st, &headers, &body).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Some(signin) = ui_of(&ext).and_then(|u| u.signin.clone()) else {
        return refused(
            StatusCode::SERVICE_UNAVAILABLE,
            "Signing in as the verifier is not available here.",
        );
    };
    if let Some((did, revoked)) = signin.sign_out().await {
        audit_logged(
            &st.pool,
            &s.did,
            settings::SIGNED_OUT,
            json!({"did": did, "revoked": revoked}),
        )
        .await;
        tracing::info!(event = "verifier_signed_out", did = %did, by = %s.did);
    }
    no_store(see_other(&nav::with_outcome(CONFIGURE_PATH, "signed-out")))
}

#[cfg(test)]
mod tests;
