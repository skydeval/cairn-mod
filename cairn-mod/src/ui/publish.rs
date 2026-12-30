//! Publishing from the UI: an admin
//! on a labeler publishes its records and its DID-document changes by
//! **signing in as the labeler account** with atproto OAuth for this one
//! publish. cairn writes, then revokes the tokens at once;
//! no labeler secret is ever stored.
//!
//! **The screen** (`GET /ui/labelers/{id}/publish`): per identity, the plan
//! ([`crate::model::labeler::publish`]): each record cairn would write, its
//! last read-back and their diff as field lists, the document change and
//! how it is made; Refresh (re-reads the published records); Publish, for a
//! member who holds `labeler.publish` on it; the labeler's publish history
//! (`config_change` rows, no secrets). Readable by every member.
//!
//! **A publish session**, one per labeler at a time, in memory only
//! ([`Publisher`]):
//!
//! 1. **Start** (`POST /ui/labelers/{id}/publish`, CSRF): the plan is
//!    re-computed and must hash to the one the member confirmed; cairn
//!    starts an OAuth flow of kind `publish` ([`FlowKind::Publish`]) for the
//!    identity's DID with the scopes the plan needs. A server that refuses
//!    them (`invalid_scope`, or a token answer without them) stops the
//!    publish, with no broader fallback: the admin uses `cairn
//!    publish-service-record` for the records and the PDS's own tools for a
//!    PLC change.
//! 2. **Callback** (`GET /ui/oauth/publish-callback`): reached from the
//!    authorization server's site, so the `SameSite=Strict` session cookie
//!    is not sent. It only **parks the code**: checks `state`, the flow kind
//!    and the issuer, keeps the code with the session, exchanges nothing,
//!    and renders a same-site "Continue publishing" page. A parked code not
//!    continued within 2 minutes is dropped (it lapses unused, so no token
//!    was ever issued). The 15 minutes of the session start here.
//! 3. **Continue** (`POST /ui/publish/continue`): the page's form, a
//!    same-site POST that carries the session cookie and the publish
//!    session's own CSRF token (the callback cannot know the UI session's).
//!    It runs only if the cookie's UI session is the one that started the
//!    publish and the member still holds `labeler.publish`. Then: the code
//!    exchange; the token's `sub` must be the identity's DID and the issuer
//!    its authority, from a fresh resolution, and the token's resource
//!    server its `#atproto_pds`; every scope asked must be granted. Then the
//!    writes: the plan re-computed and its hash compared; per
//!    record, a fresh `getRecord` whose CID must be the plan's read-back
//!    (else "the record changed at the PDS"), then `putRecord` with
//!    `swapRecord`, or `createRecord` at `self` when there was none.
//! 4. **The DID document**: for a `did:plc` with a change planned,
//!    `requestPlcOperationSignature`; the code form (`POST /ui/publish/plc`,
//!    the same checks) takes the emailed code; `signPlcOperation` with
//!    `verificationMethods` and `services` as Ozone sets them (the PLC data
//!    with `atproto_label` and `atproto_labeler` replaced); the signed
//!    operation is compared with the DID's current PLC data and submitted
//!    only if it changes nothing else (rotation keys, `alsoKnownAs`, other
//!    methods and services). A cairn-hosted `did:web` needs no sign-in for
//!    its document (cairn serves it from the registry); an external
//!    `did:web` shows the entries to set.
//! 5. **Revoke** at the authorization server's `revocation_endpoint` as soon
//!    as the last write ends, on any error, on Cancel (`POST
//!    /ui/publish/cancel`) and when the 15 minutes run out (the sweeper). A
//!    failed revocation is logged (`oauth_revoke_failed`) and shown.
//! 6. **Read back** every record written, and record the publish.
//!
//! A browser that goes away part way through a step cuts none short: the
//! step still runs to its end.
//!
//! Every step is a `config_change` row (`publish_started`,
//! `publish_record_written` with the CID before and after,
//! `plc_operation_submitted` with the operation's CID, `publish_revoked`,
//! `publish_finished` or `publish_stopped` and why), holding no secret.
//!
//! **Nothing is stored.** The PKCE verifier, the DPoP key, the code and the
//! tokens live only in the session, in process memory, and are zeroized
//! when it ends. A process exit during a publish loses them unrevoked; they
//! lapse at the server.
//!
//! **Permission.** `labeler.publish` on the labeler ([`may_publish`]).

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use askama::Template;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::time::Instant;
use url::Url;
use zeroize::Zeroizing;

use super::oauth::{FLOW_TTL, FlowKind, Flows, Grant, OAuthError, Tokens};
use super::status::StatusView;
use super::{UiState, csrf_refusal, no_store, page, page_back, render, see_other, signed_in};
use crate::auth::roles;
#[cfg(test)]
use crate::auth::roles::Role;
use crate::clients::did::Freshness;
use crate::error::Error;
use crate::model::labeler::Registry;
use crate::model::labeler::locus::TrustLink;
use crate::model::labeler::managed;
use crate::model::labeler::publish::{
    self as model, DocHow, IdentityPlan, RecordKind, RecordStatus, audit_logged, identity_plan,
    pds_of, read_back,
};
use crate::model::labeler::registry::Identity;
use crate::model::scope::ScopeHandle;

/// The Continue page's POST.
pub const CONTINUE_PATH: &str = "/ui/publish/continue";
/// The PLC code form's POST.
pub const PLC_PATH: &str = "/ui/publish/plc";
/// Cancel.
pub const CANCEL_PATH: &str = "/ui/publish/cancel";
/// How long a parked code waits for Continue.
pub const PARK_TTL: Duration = Duration::from_secs(120);
/// How long a session lasts from its callback.
pub const SESSION_TTL: Duration = Duration::from_secs(900);

/// What the admin is told when the server refuses the scopes.
pub const SCOPES_REFUSED: &str = "The labeler account's authorization server does not grant the \
     scopes publishing needs. Publish the records with cairn publish-service-record, and make a \
     PLC change with the PDS's own tools.";
/// What the admin is told when a revocation failed.
pub const REVOKE_FAILED: &str = "cairn could not revoke its session; revoke it in the labeler \
     account's app settings at its PDS.";
/// A write refused because the record changed meanwhile.
pub const CHANGED_AT_PDS: &str = "The record changed at the PDS since you reviewed it; nothing more was written. Review the \
     new diff and publish again.";

/// Why a disabled labeler is not published.
pub const DISABLED_NO_PUBLISH: &str =
    "This labeler is disabled. Re-enable it first (its Disable or delete tab), then publish.";

/// Whether `did` holds `labeler.publish` effective on labeler `labeler_id`.
///
/// # Errors
///
/// A database error.
pub async fn may_publish(pool: &PgPool, did: &str, labeler_id: i64) -> Result<bool, sqlx::Error> {
    let mut conn = pool.acquire().await?;
    Ok(roles::grants_on(&mut conn, did, labeler_id)
        .await?
        .is_some_and(|g| g.has(roles::Permission::LabelerPublish)))
}

/// Whether `did` may unpublish labeler `labeler_id`'s records:
/// `labeler.publish` on it, or `instance.labelers` (who disables it; a
/// disabled labeler grants nothing, so its own permission no longer holds).
///
/// # Errors
///
/// A database error.
pub async fn may_unpublish(pool: &PgPool, did: &str, labeler_id: i64) -> Result<bool, sqlx::Error> {
    if may_publish(pool, did, labeler_id).await? {
        return Ok(true);
    }
    let mut conn = pool.acquire().await?;
    Ok(roles::instance_grants(&mut conn, did)
        .await?
        .is_some_and(|g| g.has(roles::Permission::InstanceLabelers)))
}

/// What a session does: publish the plan, or delete the published
/// records (an unpublish, the first step of disabling a labeler).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Publish,
    Unpublish,
}

impl Op {
    /// The audit kinds' prefix.
    fn prefix(self) -> &'static str {
        match self {
            Self::Publish => "publish",
            Self::Unpublish => "unpublish",
        }
    }
}

/// Where a session is.
enum Stage {
    /// Sent to the authorization server; the grant waits in [`Flows`].
    Authorizing,
    /// The callback parked the code.
    Parked {
        grant: Grant,
        code: Zeroizing<String>,
        callback_at: Instant,
    },
    /// The records are written; the PLC code is awaited.
    AwaitingCode {
        tokens: Tokens,
        callback_at: Instant,
        pds: Url,
    },
}

/// One publish session. Its `Debug` shows nothing secret.
struct PublishSession {
    op: Op,
    pid: String,
    token: String,
    ui_key: Vec<u8>,
    actor: String,
    labeler_id: i64,
    labeler_name: String,
    plan: IdentityPlan,
    hash: String,
    state: String,
    started: Instant,
    stage: Stage,
}

impl PublishSession {
    fn did(&self) -> &str {
        &self.plan.identity.did
    }

    /// Whether its time is up: before the callback, the flow's 10 minutes;
    /// parked, 2 minutes; afterwards, 15 minutes from the callback.
    fn expired(&self) -> bool {
        match &self.stage {
            Stage::Authorizing => self.started.elapsed() >= FLOW_TTL,
            Stage::Parked { callback_at, .. } => callback_at.elapsed() >= PARK_TTL,
            Stage::AwaitingCode { callback_at, .. } => callback_at.elapsed() >= SESSION_TTL,
        }
    }
}

#[derive(Default)]
struct Inner {
    sessions: HashMap<String, PublishSession>,
    /// Labeler id → the pid of its open session (one at a time).
    open: HashMap<i64, String>,
}

/// The publish sessions (memory only).
pub struct Publisher {
    pool: PgPool,
    registry: Registry,
    scope: ScopeHandle,
    /// `[labelers] key_dir` (the setup screens' key generation), when
    /// set.
    key_dir: Option<std::path::PathBuf>,
    /// The routing labelers (the action panel's labeler), when
    /// attached.
    labelers: Option<crate::model::labels::Labelers>,
    /// The Locus trust link's signer (the account step's trusted-PDS probe,
    /// a managed account's writes), when attached.
    signer: Option<TrustLink>,
    /// The host Umbrae ids name, when Umbrae labelers are on.
    umbrae_host: Option<String>,
    inner: Mutex<Inner>,
    /// Test builds only: every secret a session held (the verifier, the
    /// code, the tokens, the PLC code), for the no-stored-secret greps.
    #[cfg(test)]
    seen: Mutex<Vec<String>>,
}

impl std::fmt::Debug for Publisher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let n = self
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .sessions
            .len();
        f.debug_struct("Publisher")
            .field("sessions", &n)
            .finish_non_exhaustive()
    }
}

fn random(n: usize) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(proto_blue::crypto::random_bytes(n))
}

fn same(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

/// How a session ended, for its last audit row and the page.
struct Ending<'a> {
    finished: bool,
    reason: &'a str,
}

impl Publisher {
    /// Sessions over `registry`, for the mode `scope` publishes.
    pub fn new(pool: PgPool, registry: Registry, scope: ScopeHandle) -> Self {
        Self {
            pool,
            registry,
            scope,
            key_dir: None,
            labelers: None,
            signer: None,
            umbrae_host: None,
            inner: Mutex::default(),
            #[cfg(test)]
            seen: Mutex::default(),
        }
    }

    /// This store with Umbrae labelers on (`[umbrae] enabled` in a build
    /// with Umbrae support): the wizard offers an Umbrae labeler,
    /// whose id names `host` (`[service] public_url`'s, port included).
    #[must_use]
    pub fn with_umbrae(mut self, host: impl Into<String>) -> Self {
        if crate::model::labeler::umbrae_gate::SUPPORTED {
            self.umbrae_host = Some(host.into());
        }
        self
    }

    /// The host Umbrae ids name, when Umbrae labelers are on.
    pub fn umbrae_host(&self) -> Option<&str> {
        self.umbrae_host.as_deref()
    }

    /// This store with `[labelers] key_dir` (the setup screens generate
    /// keys there).
    #[must_use]
    pub fn with_key_dir(mut self, key_dir: Option<std::path::PathBuf>) -> Self {
        self.key_dir = key_dir;
        self
    }

    /// This store with the routing labelers (the action panel).
    #[must_use]
    pub fn with_labelers(mut self, labelers: crate::model::labels::Labelers) -> Self {
        self.labelers = Some(labelers);
        self
    }

    /// This store with the trust link's signer: the label key's form alone
    /// (a [`crate::auth::outbound::ServiceSigner`]), or with the pinned
    /// Locus key too (a [`TrustLink`]).
    #[must_use]
    pub fn with_signer(mut self, signer: impl Into<TrustLink>) -> Self {
        self.signer = Some(signer.into());
        self
    }

    /// The trust link's signer, when attached.
    pub fn signer(&self) -> Option<&TrustLink> {
        self.signer.as_ref()
    }

    /// The labeler registry.
    pub fn registry(&self) -> &Registry {
        &self.registry
    }

    /// The key directory as it is now.
    pub fn key_dir(&self) -> crate::model::labeler::keys::KeyDir {
        crate::model::labeler::keys::KeyDir::open(self.key_dir.as_deref())
    }

    /// The routing labelers, when attached.
    pub fn labelers(&self) -> Option<&crate::model::labels::Labelers> {
        self.labelers.as_ref()
    }

    /// The effective mode (`None` while unscoped).
    pub fn mode_now(&self) -> Option<crate::config::Mode> {
        self.mode()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(test)]
    fn saw(&self, secret: &str) {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(secret.to_owned());
    }

    /// Test builds only: every secret a session held.
    #[cfg(test)]
    pub fn seen_for_tests(&self) -> Vec<String> {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Whether labeler `id` has an open session.
    pub fn is_open(&self, id: i64) -> bool {
        self.lock().open.contains_key(&id)
    }

    /// The number of sessions held (not counting one being processed).
    pub fn held(&self) -> usize {
        self.lock().sessions.len()
    }

    fn put(&self, s: PublishSession) {
        self.lock().sessions.insert(s.pid.clone(), s);
    }

    fn take_pid(&self, pid: &str) -> Option<PublishSession> {
        self.lock().sessions.remove(pid)
    }

    fn take_state(&self, state: &str) -> Option<PublishSession> {
        let mut inner = self.lock();
        let pid = inner
            .sessions
            .values()
            .find(|s| s.state == state && matches!(s.stage, Stage::Authorizing))?
            .pid
            .clone();
        inner.sessions.remove(&pid)
    }

    /// End `s`: revoke `tokens` when there are some, write the last audit
    /// rows, and free its labeler. Returns whether a revocation failed.
    async fn end(
        &self,
        flows: &Flows,
        s: PublishSession,
        tokens: Option<&Tokens>,
        how: Ending<'_>,
    ) -> bool {
        let mut revoke_failed = false;
        if let Some(t) = tokens {
            let r = flows.revoke(t).await;
            revoke_failed = !r.ok();
            audit_logged(
                &self.pool,
                s.labeler_id,
                &s.actor,
                &format!("{}_revoked", s.op.prefix()),
                json!({"did": s.did(), "access": r.access, "refresh": r.refresh}),
            )
            .await;
        }
        let kind = if how.finished {
            format!("{}_finished", s.op.prefix())
        } else {
            format!("{}_stopped", s.op.prefix())
        };
        audit_logged(
            &self.pool,
            s.labeler_id,
            &s.actor,
            &kind,
            json!({"did": s.did(), "planHash": s.hash, "reason": how.reason}),
        )
        .await;
        if how.finished {
            tracing::info!(event = "publish_finished", did = %s.did(), plan = %s.hash);
        } else {
            tracing::warn!(event = "publish_stopped", did = %s.did(), reason = how.reason);
        }
        flows.forget(&s.state);
        let mut inner = self.lock();
        if inner.open.get(&s.labeler_id) == Some(&s.pid) {
            inner.open.remove(&s.labeler_id);
        }
        revoke_failed
    }

    /// End every session whose time is up (revoking what it holds).
    pub async fn sweep(&self, flows: &Flows) {
        let expired: Vec<PublishSession> = {
            let mut inner = self.lock();
            let pids: Vec<String> = inner
                .sessions
                .values()
                .filter(|s| s.expired())
                .map(|s| s.pid.clone())
                .collect();
            pids.iter()
                .filter_map(|p| inner.sessions.remove(p))
                .collect()
        };
        for mut s in expired {
            let stage = std::mem::replace(&mut s.stage, Stage::Authorizing);
            let (tokens, reason) = match stage {
                Stage::Authorizing => (None, "the sign-in was not completed in time"),
                Stage::Parked { .. } => (None, "Continue was not pressed within 2 minutes"),
                Stage::AwaitingCode { tokens, .. } => {
                    (Some(tokens), "the session's 15 minutes ran out")
                }
            };
            self.end(
                flows,
                s,
                tokens.as_ref(),
                Ending {
                    finished: false,
                    reason,
                },
            )
            .await;
        }
    }

    /// Sweep every 10 s, forever (`cairn serve`).
    pub async fn run_sweeper(self: Arc<Self>, flows: Flows) {
        loop {
            tokio::time::sleep(Duration::from_secs(10)).await;
            self.sweep(&flows).await;
        }
    }

    /// A publish `state` was presented to the sign-in route (whose flow
    /// [`Flows::take`] has already dropped): end its session.
    pub async fn abandon_state(&self, flows: &Flows, state: &str) {
        if let Some(s) = self.take_state(state) {
            self.end(
                flows,
                s,
                None,
                Ending {
                    finished: false,
                    reason: "its sign-in answer was presented to the member sign-in route",
                },
            )
            .await;
        }
    }

    fn mode(&self) -> Option<crate::config::Mode> {
        self.scope.current().mode.effective()
    }

    /// The registry's current row of the session's identity.
    fn identity_now(&self, s: &PublishSession) -> Option<Identity> {
        self.identity_of(s.labeler_id, s.plan.identity.id)
    }

    /// The registry's current row of identity `identity` of labeler
    /// `labeler`.
    fn identity_of(&self, labeler: i64, identity: i64) -> Option<Identity> {
        let l = self.registry.entry(labeler)?.labeler.get();
        l.identities.iter().find(|i| i.id == identity).cloned()
    }
}

/// The screen's record row.
#[derive(Debug, Clone)]
pub struct RecordView {
    /// What it is, in plain words.
    pub title: &'static str,
    /// Its collection (shown small).
    pub collection: &'static str,
    /// Its state, in plain words.
    pub status: String,
    /// Up to date.
    pub ok: bool,
    /// The read-back's CID, or empty.
    pub read_cid: String,
    /// The differing fields.
    pub diffs: Vec<DiffView>,
    /// What cairn would write, as indented JSON (shown when nothing is
    /// published yet), or empty.
    pub preview: String,
}

/// A record's title in plain words.
fn record_title(k: RecordKind) -> &'static str {
    match k {
        RecordKind::Service => "Labeler profile (what Bluesky apps show)",
        RecordKind::ReasonSet => "Report reasons",
        RecordKind::Profile => "Account profile (name, bio, avatar and banner)",
    }
}

/// A record's state in plain words, and whether it is up to date.
fn status_words(s: &RecordStatus) -> (String, bool) {
    match s {
        RecordStatus::InSync => ("up to date".into(), true),
        RecordStatus::Drift(d) => (
            format!(
                "out of date: {} change{}",
                d.len(),
                if d.len() == 1 { "" } else { "s" }
            ),
            false,
        ),
        RecordStatus::Missing => ("not published yet".into(), false),
        RecordStatus::Unreadable => ("could not be read; press Check again".into(), false),
        RecordStatus::NotRead => ("not checked yet; press Check again".into(), false),
        RecordStatus::NotComputed => (
            "waiting for prism to tell cairn this instance's mode".into(),
            false,
        ),
        // Shown as the identity's account line instead (rows are hidden).
        RecordStatus::AccountGone => ("the account is gone".into(), false),
        RecordStatus::AccountDown(s) => (format!("the account is {s}"), false),
    }
}

/// One differing field, side by side (`absent` for a missing side).
#[derive(Debug, Clone)]
pub struct DiffView {
    /// The field's path.
    pub field: String,
    /// What cairn would write.
    pub local: String,
    /// What is published.
    pub published: String,
}

impl From<&model::FieldDiff> for DiffView {
    fn from(d: &model::FieldDiff) -> Self {
        let shown = |v: &Option<String>| v.clone().unwrap_or_else(|| "absent".into());
        Self {
            field: d.field.clone(),
            local: shown(&d.local),
            published: shown(&d.published),
        }
    }
}

/// The screen's identity section.
#[derive(Debug, Clone)]
pub struct IdentityView {
    /// `public` or `kryphocron`.
    pub side: &'static str,
    /// Its heading.
    pub heading: &'static str,
    /// The DID.
    pub did: String,
    /// The account's handle, or empty.
    pub handle: String,
    /// Its records.
    pub records: Vec<RecordView>,
    /// Its identity document's state, in one line.
    pub doc_line: String,
    /// The identity document is up to date.
    pub doc_ok: bool,
    /// The document entries to change, as lines.
    pub doc_lines: Vec<String>,
    /// What Publish asks permission for, in plain words.
    pub asks: String,
    /// Why the document could not be read, or empty.
    pub doc_unreadable: String,
    /// Why Publish is not offered, or empty.
    pub blocked: String,
    /// The plan's hash (the Publish form confirms it).
    pub hash: String,
    /// The scopes a publish asks for.
    pub scopes: String,
    /// How a publish writes: `managed` (the trust link, no
    /// sign-in), `oauth` (a sign-in as the account) or `unknown` (the trust
    /// link is tried first).
    pub route: &'static str,
    /// The publish writes the account profile with a sign-in: the account
    /// grants cairn the profile and image scopes once more.
    pub profile_sign_in: bool,
    /// Its account: `present`, `none` (a public identity with no PDS
    /// account), `twin` (a twin with none, by design), `gone` (its PDS has
    /// no such account any more) or `down` (taken down, suspended or
    /// deactivated there).
    pub account: &'static str,
    /// The account's state in plain words, unless `present`.
    pub account_line: String,
    /// An account cairn made through the trust link that the link cannot
    /// write now: what to fix, in plain words (Publish is not offered, as
    /// the account has no password to sign in with), or empty.
    pub trust_block: String,
}

/// The account state of plan `p`, as [`IdentityView::account`], and its
/// line.
fn account_words(p: &IdentityPlan) -> (&'static str, String) {
    use crate::model::labeler::publish::Account;
    let pds = p.identity.pds_url.clone().unwrap_or_default();
    match &p.account {
        Account::Present => ("present", String::new()),
        Account::None if p.identity.side == crate::model::labeler::registry::Side::Kryphocron => {
            ("twin", KRYPHOCRON_TWIN_NO_ACCOUNT.to_owned())
        }
        Account::None => ("none", NO_ACCOUNT.to_owned()),
        Account::Gone => (
            "gone",
            format!(
                "Account missing: the account at {pds} is gone (its PDS has no repo for this DID), \
                 so nothing is published and apps can't show it."
            ),
        ),
        Account::Down(s) => {
            let s = if s == "takendown" {
                "taken down"
            } else {
                s.as_str()
            };
            (
                "down",
                format!(
                    "Account {s}: the account is {s} on the PDS at {pds}; the PDS admin must \
                     restore it. cairn does not recreate it."
                ),
            )
        }
    }
}

/// What a public identity with no account is said to be.
pub const NO_ACCOUNT: &str = "No account: this identity has no PDS account, so nothing is \
     published and apps can't show it. To publish, it needs an account.";
/// What a twin with no account is said to be.
pub const KRYPHOCRON_TWIN_NO_ACCOUNT: &str = "Kryphocron twin: not published to any account by design; its \
     profile and label definitions are served to prism alone.";

/// One history line.
#[derive(Debug, Clone)]
pub struct HistoryLine {
    /// When.
    pub at: String,
    /// Who.
    pub actor: String,
    /// The step.
    pub kind: String,
    /// Its body (no secrets).
    pub body: String,
}

/// The Publish screen's facts.
#[derive(Debug, Clone)]
pub struct ScreenView {
    /// The labeler id.
    pub id: i64,
    /// Its name.
    pub name: String,
    /// Each identity.
    pub identities: Vec<IdentityView>,
    /// The last publish steps.
    pub history: Vec<HistoryLine>,
    /// What apps can report to it (a moderation labeler).
    pub reportable: Option<super::reportable::Reportable>,
    /// Some identity has an account to read: Check again is offered.
    pub checkable: bool,
    /// Add or Recreate account, for a public identity that has none or
    /// whose account is gone.
    pub add: AddOffer,
}

/// The Publish page's Add / Recreate account offer
/// ([`crate::model::labeler::account::add`]).
#[derive(Debug, Clone, Default)]
pub struct AddOffer {
    /// A public identity needs it: `add`, `recreate`, or empty.
    pub kind: &'static str,
    /// A linked Locus answers `getLabelerAccess` for this cairn.
    pub ready: bool,
    /// The linked Locus's URL, or empty.
    pub locus: String,
    /// The handle the account would take, or empty.
    pub handle: String,
    /// `N of M account slots used`, when the Locus names its cap, or empty.
    pub slots: String,
    /// Every slot is used.
    pub full: bool,
    /// Why it is not offered (no linked Locus), or empty.
    pub why: String,
    /// The member holds `labeler.setup`.
    pub may: bool,
}

fn doc_lines(p: &IdentityPlan) -> Vec<String> {
    let c = &p.doc.change;
    let shown = |v: &Option<String>| v.clone().unwrap_or_else(|| "absent".into());
    let mut out = Vec::new();
    if let Some((was, want)) = &c.labeler_endpoint {
        out.push(format!("#atproto_labeler: {} → {want}", shown(was)));
    }
    if let Some((was, want)) = &c.label_key {
        out.push(format!("#atproto_label: {} → {want}", shown(was)));
    }
    if p.doc.how == DocHow::HostPublishes && !out.is_empty() {
        out.push(
            "Set these at the document's host; cairn's document check shows when they are seen."
                .into(),
        );
    }
    out
}

/// The identity document's state in one line, and whether it is up to
/// date.
fn doc_line(p: &IdentityPlan) -> (String, bool) {
    if let Some(why) = &p.doc.unreadable {
        return (format!("could not be read ({why})"), false);
    }
    match (p.doc.how, p.doc.change.is_empty()) {
        (DocHow::CairnServes, _) => ("✓ served by cairn, up to date".into(), true),
        (_, true) => ("✓ up to date".into(), true),
        (DocHow::PlcOperation, false) => (
            "needs a change, made when you publish (the account's PDS emails a code to confirm it)"
                .into(),
            false,
        ),
        (DocHow::HostPublishes, false) => ("needs a change at the document's host".into(), false),
    }
}

/// What a publish of `p` asks permission for, in plain words.
fn asks(p: &IdentityPlan) -> String {
    let records: Vec<&str> = p
        .records
        .iter()
        .filter(|r| r.writes())
        .map(|r| match r.kind {
            RecordKind::Service => "the labeler profile",
            RecordKind::ReasonSet => "the report reasons",
            RecordKind::Profile => "the account profile (and upload its images)",
        })
        .collect();
    let mut parts = Vec::new();
    if !records.is_empty() {
        parts.push(format!("write {}", records.join(" and ")));
    }
    if p.plc_planned() {
        parts.push("change the identity document".to_owned());
    }
    parts.join(", and ")
}

fn identity_view(p: &IdentityPlan, handle: Option<String>, route: &'static str) -> IdentityView {
    let (doc_line, doc_ok) = doc_line(p);
    // A record the trust link does not write, or a PLC change, needs the
    // sign-in.
    let route = if p.plc_planned()
        || p.records.iter().any(|r| {
            r.writes()
                && !crate::model::labeler::locus::ALLOWED_COLLECTIONS.contains(&r.kind.collection())
        }) {
        "oauth"
    } else {
        route
    };
    let profile_sign_in = route != "managed"
        && p.records
            .iter()
            .any(|r| r.kind == RecordKind::Profile && r.writes());
    let (account, account_line) = account_words(p);
    IdentityView {
        account,
        account_line,
        side: p.identity.side.slug(),
        heading: match p.identity.side {
            crate::model::labeler::registry::Side::Public => "Public identity",
            crate::model::labeler::registry::Side::Kryphocron => "Kryphocron twin",
        },
        did: p.identity.did.clone(),
        handle: handle.unwrap_or_default(),
        records: p
            .records
            .iter()
            .map(|r| {
                let (status, ok) = status_words(&r.status);
                RecordView {
                    title: record_title(r.kind),
                    collection: r.kind.collection(),
                    status,
                    ok,
                    read_cid: r.base_cid().unwrap_or_default().to_owned(),
                    diffs: match &r.status {
                        RecordStatus::Drift(d) => d.iter().map(DiffView::from).collect(),
                        _ => Vec::new(),
                    },
                    preview: match (&r.status, &r.local) {
                        (RecordStatus::Missing, Some(v)) => {
                            serde_json::to_string_pretty(v).unwrap_or_default()
                        }
                        _ => String::new(),
                    },
                }
            })
            .collect(),
        doc_line,
        doc_ok,
        doc_lines: doc_lines(p),
        asks: asks(p),
        doc_unreadable: p.doc.unreadable.clone().unwrap_or_default(),
        blocked: p.blocked().unwrap_or_default(),
        hash: p.hash(),
        scopes: p.scopes().join(" "),
        route,
        profile_sign_in,
        trust_block: String::new(),
    }
}

/// How the trust link stands for a publish of an account cairn made
/// through it ([`managed::trust_link_made`]).
enum Link {
    /// It writes the account now.
    Open,
    /// The PDS released the account: it signs in again.
    Released,
    /// It cannot write it now: what to fix.
    Blocked(String),
}

/// What the admin is told when a trust-link-made account cannot be written
/// through the link because of `why` ([`managed::locked_words`]); `None`
/// when the account was released.
fn locked(st: &UiState, p: &Publisher, why: &str) -> Option<String> {
    let key = p.signer().and_then(TrustLink::pinned_did_key);
    managed::locked_words(why, &st.service_did, key.as_deref())
}

/// The trust link for `plan` of a trust-link-made identity, as the Publish
/// page shows it; `remembered` is what its PDS last answered when that was
/// not the link (within [`managed::OAUTH_ROUTE_HOURS`]). Probes whether the
/// PDS has pinned cairn's Locus key ([`managed::link_open`]).
async fn link_of(
    st: &UiState,
    p: &Publisher,
    plan: &IdentityPlan,
    remembered: Option<&str>,
) -> Link {
    let blocked = |why: &str| locked(st, p, why).map_or(Link::Released, Link::Blocked);
    let Some(trust) = p.signer() else {
        return blocked("this cairn has no trust-link signer");
    };
    if plan.plc_planned() {
        return blocked("a PLC change needs the account's own sign-in");
    }
    if let Some(c) = plan
        .records
        .iter()
        .filter(|r| r.writes())
        .map(|r| r.kind.collection())
        .find(|c| !crate::model::labeler::locus::ALLOWED_COLLECTIONS.contains(c))
    {
        return blocked(&format!("the trust link does not write {c}"));
    }
    if let Some(why) = remembered {
        return blocked(why);
    }
    let pds = match pds_of(st.flows.resolver(), &plan.identity).await {
        Ok(u) => u,
        Err(why) => return blocked(&why),
    };
    match managed::link_open(st.flows.http(), trust, pds.as_str().trim_end_matches('/')).await {
        Ok(_) => Link::Open,
        Err(e) => blocked(&e.to_string()),
    }
}

/// After the trust link was not open for `did` (`why`): what the admin is
/// told instead of a sign-in, when the account is one cairn made through
/// the link and the PDS still locks it to cairn; `None` for any other
/// account (it signs in).
///
/// # Errors
///
/// A database error.
async fn locked_now(
    st: &UiState,
    p: &Publisher,
    did: &str,
    why: &str,
) -> Result<Option<String>, sqlx::Error> {
    if !managed::trust_link_made(&st.pool, did).await? {
        return Ok(None);
    }
    let m = locked(st, p, why);
    if m.is_some() {
        tracing::warn!(
            event = "publish_trust_link_locked",
            did,
            why,
            "no sign-in offered"
        );
    }
    Ok(m)
}

/// The Add / Recreate account offer for labeler `id`'s public identity:
/// none when it has an account (or is not a cairn-hosted `did:web`, the only
/// kind cairn creates accounts for); else whether the linked Locus answers
/// `getLabelerAccess` for this cairn, its slots, and the handle.
async fn add_offer(
    st: &UiState,
    s: &super::session::Session,
    p: &Publisher,
    id: i64,
    plans: &[IdentityPlan],
) -> Result<AddOffer, sqlx::Error> {
    use crate::model::labeler::account;
    use crate::model::labeler::publish::Account;
    use crate::model::labeler::registry::{DocMode, Side};
    let Some(plan) = plans.iter().find(|pl| {
        pl.identity.side == Side::Public
            && pl.identity.doc_mode == DocMode::CairnWeb
            && matches!(pl.account, Account::None | Account::Gone)
    }) else {
        return Ok(AddOffer::default());
    };
    let mut offer = AddOffer {
        kind: if plan.account == Account::Gone {
            "recreate"
        } else {
            "add"
        },
        may: super::labelers::may(&st.pool, &s.did, super::labelers::Perm::Setup, id).await?,
        ..AddOffer::default()
    };
    let Some((locus, _)) = crate::model::labeler::linked_locus::url(&st.pool).await? else {
        offer.why = account::NEEDS_LOCUS.to_owned();
        return Ok(offer);
    };
    offer.locus.clone_from(&locus);
    match account::access_for(st.flows.http(), p.signer(), &locus).await {
        Some(a) if a.route == account::Route::Trusted => {
            offer.ready = true;
            if let Some((cap, used)) = a.cap {
                offer.slots = format!(
                    "{used} of {cap} account slots on this Locus used (every account it ever \
                     created for this cairn counts, deleted ones too)."
                );
                if used >= cap {
                    offer.full = true;
                    offer.slots = format!(
                        "This cairn has used all {cap} account slots on this Locus; ask the Locus \
                         admin to raise the cap."
                    );
                }
            }
            offer.handle =
                account::handle_for(&plan.identity, &a.handle_domains).unwrap_or_default();
        }
        Some(a) => offer.why = format!("{} ({locus}: {}.)", account::NEEDS_LOCUS, a.why),
        None => {
            offer.why = format!(
                "{} ({locus} could not be reached or described.)",
                account::NEEDS_LOCUS
            );
        }
    }
    Ok(offer)
}

async fn history(pool: &PgPool, id: i64) -> Result<Vec<HistoryLine>, sqlx::Error> {
    let rows: Vec<(chrono::DateTime<chrono::Utc>, String, String, Value)> = sqlx::query_as(
        "SELECT created_at, actor, kind, body FROM config_change
         WHERE labeler_id = $1
           AND (kind LIKE 'publish%' OR kind LIKE 'unpublish%' OR kind = 'plc_operation_submitted')
         ORDER BY id DESC LIMIT 50",
    )
    .bind(id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(at, actor, kind, body)| HistoryLine {
            at: at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            actor,
            kind,
            body: body.to_string(),
        })
        .collect())
}

#[derive(Template)]
#[template(path = "publish.html")]
struct PublishTemplate<'a> {
    status: &'a StatusView,
    did: &'a str,
    role: &'a str,
    csrf: &'a str,
    view: &'a ScreenView,
    can_publish: bool,
    notice: &'a str,
    /// The notice is a success (a green banner).
    notice_ok: bool,
}

#[derive(Template)]
#[template(path = "publish_continue.html")]
struct ContinueTemplate<'a> {
    unpublish: bool,
    did: &'a str,
    labeler: &'a str,
    pid: &'a str,
    token: &'a str,
    action: &'a str,
    cancel: &'a str,
}

#[derive(Template)]
#[template(path = "publish_code.html")]
struct CodeTemplate<'a> {
    did: &'a str,
    change: &'a str,
    pid: &'a str,
    token: &'a str,
    action: &'a str,
    cancel: &'a str,
    minutes_left: u64,
    notice: &'a str,
}

fn unavailable() -> Response {
    no_store(page(
        StatusCode::SERVICE_UNAVAILABLE,
        "publish",
        "Publishing is not available on this instance.",
    ))
}

async fn screen_response(
    st: &UiState,
    s: &super::session::Session,
    id: i64,
    status: StatusCode,
    notice: &str,
) -> Response {
    screen_with(st, s, id, status, notice, false).await
}

async fn screen_with(
    st: &UiState,
    s: &super::session::Session,
    id: i64,
    status: StatusCode,
    notice: &str,
    notice_ok: bool,
) -> Response {
    let Some(p) = st.flows.publisher() else {
        return unavailable();
    };
    let gathered = async {
        let plans = model::plan(&st.pool, st.flows.resolver(), &p.registry, id, p.mode()).await?;
        let history = history(&st.pool, id).await?;
        let can = may_publish(&st.pool, &s.did, id).await?;
        let status = StatusView::gather(&st.pool, &st.status).await?;
        let handles: HashMap<i64, String> = sqlx::query_as::<_, (i64, String)>(
            "SELECT id, handle FROM labeler_identity WHERE labeler_id = $1 AND handle IS NOT NULL",
        )
        .bind(id)
        .fetch_all(&st.pool)
        .await?
        .into_iter()
        .collect();
        let routes: HashMap<i64, (bool, String)> = sqlx::query_as::<_, (i64, bool, String)>(
            "SELECT r.identity_id, r.route = 'managed', r.why FROM labeler_write_route r
             JOIN labeler_identity i ON i.id = r.identity_id
             WHERE i.labeler_id = $1 AND (r.route = 'managed'
                   OR r.at > clock_timestamp() - ($2::bigint || ' hours')::interval)",
        )
        .bind(id)
        .bind(managed::OAUTH_ROUTE_HOURS)
        .fetch_all(&st.pool)
        .await?
        .into_iter()
        .map(|(i, m, why)| (i, (m, why)))
        .collect();
        Ok::<_, sqlx::Error>((plans, history, can, status, handles, routes))
    };
    let (plans, history, can_publish, header, handles, routes) = match gathered.await {
        Ok(v) => v,
        Err(e) => return Error::from(e).into_response(),
    };
    let Some(plans) = plans else {
        return no_store(page(StatusCode::NOT_FOUND, "publish", "No such labeler."));
    };
    let entry = p.registry.entry(id);
    let name = entry
        .as_ref()
        .map(|e| e.labeler.get().display_name.clone())
        .unwrap_or_default();
    let mut identities: Vec<IdentityView> = Vec::with_capacity(plans.len());
    for plan in &plans {
        let remembered = routes.get(&plan.identity.id);
        let mut route = match remembered {
            _ if p.signer().is_none() => "oauth",
            Some((true, _)) => "managed",
            Some((false, _)) => "oauth",
            None => "unknown",
        };
        // An account cairn made through the trust link has no password: it
        // is written through the link, or the page says what to fix.
        let mut trust_block = String::new();
        if plan.account == crate::model::labeler::publish::Account::Present {
            match managed::trust_link_made(&st.pool, &plan.identity.did).await {
                Ok(true) => {
                    let why = remembered.filter(|(m, _)| !m).map(|(_, w)| w.as_str());
                    match link_of(st, p, plan, why).await {
                        Link::Open => route = "managed",
                        Link::Released => route = "oauth",
                        Link::Blocked(m) => trust_block = m,
                    }
                }
                Ok(false) => {}
                Err(e) => return Error::from(e).into_response(),
            }
        }
        let mut v = identity_view(plan, handles.get(&plan.identity.id).cloned(), route);
        v.trust_block = trust_block;
        identities.push(v);
    }
    // Published: the public identity's account holds its service record.
    let published = plans.iter().any(|plan| {
        plan.identity.side == crate::model::labeler::registry::Side::Public
            && plan.account == crate::model::labeler::publish::Account::Present
            && plan.records.iter().any(|r| {
                r.kind == RecordKind::Service
                    && matches!(r.read, Some(model::ReadBack::Found { .. }))
            })
    });
    let add = match add_offer(st, s, p, id, &plans).await {
        Ok(a) => a,
        Err(e) => return Error::from(e).into_response(),
    };
    let view = ScreenView {
        id,
        name,
        checkable: identities
            .iter()
            .any(|i| !matches!(i.account, "none" | "twin")),
        identities,
        history,
        reportable: entry
            .as_ref()
            .and_then(|e| super::reportable::of_labeler(e).map(|r| r.unless_published(published))),
        add,
    };
    no_store(render(
        status,
        &PublishTemplate {
            status: &header,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            view: &view,
            can_publish,
            notice,
            notice_ok,
        },
    ))
}

/// The screen's query: `published` after a publish finished (`1`, or
/// `signout-failed` when the revocation failed).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct ScreenQuery {
    /// Set by a finished publish.
    pub published: String,
    /// Set by Add (`added`) or Recreate account (`recreated`).
    pub account: String,
}

/// `GET /ui/labelers/{id}/publish`.
pub async fn screen(
    State(st): State<UiState>,
    Path(id): Path<i64>,
    Query(q): Query<ScreenQuery>,
    headers: HeaderMap,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    match (q.published.as_str(), q.account.as_str()) {
        ("", "added" | "recreated") => {
            let notice = if q.account == "added" {
                "Account added on the linked Locus and activated; nobody can sign in to it. \
                 Publish its records below."
            } else {
                "Account recreated on the linked Locus with a new key; the old account's records \
                 are gone. Publish its records below."
            };
            screen_with(&st, &s, id, StatusCode::OK, notice, true).await
        }
        _ => published_screen(&st, &s, id, &q).await,
    }
}

async fn published_screen(
    st: &UiState,
    s: &super::session::Session,
    id: i64,
    q: &ScreenQuery,
) -> Response {
    match q.published.as_str() {
        "" => screen_response(st, s, id, StatusCode::OK, "").await,
        "signout-failed" => {
            let notice = format!("Published. {REVOKE_FAILED}");
            screen_response(st, s, id, StatusCode::OK, &notice).await
        }
        how => {
            let name = st
                .flows
                .publisher()
                .and_then(|p| p.registry.entry(id))
                .map(|e| e.labeler.get().display_name.clone())
                .unwrap_or_default();
            let notice = if how == "managed" {
                format!("Published {name} through the Locus trust link; no sign-in was needed.")
            } else {
                format!("Published {name}. cairn has already signed out of the labeler account.")
            };
            screen_with(st, s, id, StatusCode::OK, &notice, true).await
        }
    }
}

fn form(body: &[u8]) -> HashMap<String, String> {
    url::form_urlencoded::parse(body).into_owned().collect()
}

/// `POST /ui/labelers/{id}/publish/refresh`: read every identity's
/// published records again.
pub async fn refresh(
    State(st): State<UiState>,
    Path(id): Path<i64>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let f = form(&body);
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(r) = csrf_refusal(&s, &headers, f.get("csrf").map(String::as_str)) {
        return r;
    }
    let Some(p) = st.flows.publisher() else {
        return unavailable();
    };
    let Some(entry) = p.registry.entry(id) else {
        return no_store(page(StatusCode::NOT_FOUND, "publish", "No such labeler."));
    };
    let l = entry.labeler.get();
    for i in &l.identities {
        if let Err(e) = forget_link(&st, p, i).await {
            return Error::from(e).into_response();
        }
        if let Err(e) = read_back(&st.pool, st.flows.http(), st.flows.resolver(), &l, i).await {
            return Error::from(e).into_response();
        }
    }
    no_store(see_other(&format!("/ui/labelers/{id}/publish")))
}

/// Check again, for the trust link: forget whether identity `i`'s PDS has
/// pinned cairn's Locus key (the page probes it afresh, so a key pinned
/// since is seen at once) and, for an account cairn made through the link,
/// the PDS's remembered refusal of it.
async fn forget_link(st: &UiState, p: &Publisher, i: &Identity) -> Result<(), sqlx::Error> {
    let Some(trust) = p.signer() else {
        return Ok(());
    };
    if !managed::trust_link_made(&st.pool, &i.did).await? {
        if let Some(u) = i.pds_url.as_deref().and_then(|u| Url::parse(u).ok()) {
            trust.forget(&u);
        }
        return Ok(());
    }
    if let Ok(u) = pds_of(st.flows.resolver(), i).await {
        trust.forget(&u);
    }
    sqlx::query("DELETE FROM labeler_write_route WHERE identity_id = $1 AND route = 'oauth'")
        .bind(i.id)
        .execute(&st.pool)
        .await?;
    Ok(())
}

/// `POST /ui/labelers/{id}/publish/account` (CSRF, `labeler.setup`): Add
/// account for the public identity that has none, or Recreate account for
/// one whose account is gone (`op` `add` or `recreate`, the latter with
/// `confirm`), on the linked Locus through the trust link only
/// ([`crate::model::labeler::account::add`]); then its records are read
/// back. Form: `email`.
pub async fn account_post(
    State(st): State<UiState>,
    Path(id): Path<i64>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    use crate::model::labeler::account::{self, AccountError, AddKind};
    use crate::model::labeler::registry::Side;
    let f = form(&body);
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(r) = csrf_refusal(&s, &headers, f.get("csrf").map(String::as_str)) {
        return r;
    }
    let Some(p) = st.flows.publisher() else {
        return unavailable();
    };
    match super::labelers::may(&st.pool, &s.did, super::labelers::Perm::Setup, id).await {
        Ok(true) => {}
        Ok(false) => {
            tracing::warn!(event = "ui_labeler_refused", did = %s.did, labeler = id, op = "account");
            return no_store(page(
                StatusCode::FORBIDDEN,
                "refused",
                "Adding a labeler's account needs the labeler.setup permission.",
            ));
        }
        Err(e) => return Error::from(e).into_response(),
    }
    let Some(entry) = p.registry.entry(id) else {
        return no_store(page(StatusCode::NOT_FOUND, "publish", "No such labeler."));
    };
    if entry.labeler.get().state == "retired" {
        return screen_response(&st, &s, id, StatusCode::CONFLICT, DISABLED_NO_PUBLISH).await;
    }
    let op = f.get("op").map_or("", String::as_str);
    if op == "recreate" && f.get("confirm").map(String::as_str) != Some("on") {
        return screen_response(
            &st,
            &s,
            id,
            StatusCode::BAD_REQUEST,
            "Tick the box first: the old account's records are gone, and the new account has a new key.",
        )
        .await;
    }
    let locus = match crate::model::labeler::linked_locus::url(&st.pool).await {
        Ok(Some((u, _))) => u,
        Ok(None) => {
            return screen_response(&st, &s, id, StatusCode::CONFLICT, account::NEEDS_LOCUS).await;
        }
        Err(e) => return Error::from(e).into_response(),
    };
    let ctx = account::Ctx {
        pool: &st.pool,
        http: st.flows.http(),
        registry: &p.registry,
        signer: p.signer(),
        actor: &s.did,
        labeler_id: id,
        side: Side::Public,
    };
    let email = f.get("email").map_or("", String::as_str);
    let r = account::add(&ctx, &locus, email).await;
    if let Err(e) = p.registry.reload(id).await {
        return Error::from(e).into_response();
    }
    match r {
        Ok(kind) => {
            // Read the new account's records (none yet), so the screen
            // offers Publish at once.
            if let Some(entry) = p.registry.entry(id) {
                let l = entry.labeler.get();
                if let Some(i) = l.identity(Side::Public)
                    && let Err(e) =
                        read_back(&st.pool, st.flows.http(), st.flows.resolver(), &l, i).await
                {
                    return Error::from(e).into_response();
                }
            }
            tracing::info!(event = "ui_labeler_account_added", did = %s.did, labeler = id,
                           recreated = kind == AddKind::Recreate);
            let done = if kind == AddKind::Recreate {
                "recreated"
            } else {
                "added"
            };
            no_store(see_other(&format!(
                "/ui/labelers/{id}/publish?account={done}"
            )))
        }
        Err(AccountError::Refused(m) | AccountError::Partial(m)) => {
            screen_response(&st, &s, id, StatusCode::BAD_REQUEST, &m).await
        }
        Err(AccountError::Setup(e)) => {
            tracing::error!(event = "labeler_account_add_failed", error = %e);
            no_store(page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "publish",
                "The account could not be saved.",
            ))
        }
    }
}

/// A publish or sign-in request's work, which runs to its end even when the request is
/// dropped (the browser went away): the rest then runs as a task of its own.
/// Dropped part way it would leave its labeler's session open for good, or a
/// write unread and its tokens never revoked.
pub(super) struct ToItsEnd(Option<Pin<Box<dyn Future<Output = Response> + Send>>>);

pub(super) fn to_its_end(work: impl Future<Output = Response> + Send + 'static) -> ToItsEnd {
    ToItsEnd(Some(Box::pin(work)))
}

impl Future for ToItsEnd {
    type Output = Response;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Response> {
        let Some(work) = self.0.as_mut() else {
            return Poll::Pending;
        };
        let r = work.as_mut().poll(cx);
        if r.is_ready() {
            self.0 = None;
        }
        r
    }
}

impl Drop for ToItsEnd {
    fn drop(&mut self) {
        if let Some(work) = self.0.take()
            && let Ok(rt) = tokio::runtime::Handle::try_current()
        {
            rt.spawn(async move {
                drop(work.await);
            });
        }
    }
}

/// `POST /ui/labelers/{id}/publish`: start a publish session for one
/// identity (form: `csrf`, `identity` its DID, `plan` the confirmed hash).
pub async fn start(
    State(st): State<UiState>,
    Path(id): Path<i64>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    to_its_end(run_start(st, id, headers, body)).await
}

async fn run_start(st: UiState, id: i64, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    let f = form(&body);
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(r) = csrf_refusal(&s, &headers, f.get("csrf").map(String::as_str)) {
        return r;
    }
    let Some(p) = st.flows.publisher() else {
        return unavailable();
    };
    if p.registry
        .entry(id)
        .is_some_and(|e| e.labeler.get().state == "retired")
    {
        return screen_response(&st, &s, id, StatusCode::CONFLICT, DISABLED_NO_PUBLISH).await;
    }
    match may_publish(&st.pool, &s.did, id).await {
        Ok(true) => {}
        Ok(false) => {
            return no_store(page(
                StatusCode::FORBIDDEN,
                "publish",
                "Publishing this labeler needs the labeler.publish permission.",
            ));
        }
        Err(e) => return Error::from(e).into_response(),
    }
    p.sweep(&st.flows).await;
    let Some(entry) = p.registry.entry(id) else {
        return no_store(page(StatusCode::NOT_FOUND, "publish", "No such labeler."));
    };
    let l = entry.labeler.get();
    let did = f.get("identity").cloned().unwrap_or_default();
    let Some(identity) = l.identities.iter().find(|i| i.did == did).cloned() else {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "publish",
            "That identity is not this labeler's.",
        ));
    };
    let plan = match identity_plan(
        &st.pool,
        st.flows.resolver(),
        &entry,
        &identity,
        p.mode(),
        Freshness::Fresh,
    )
    .await
    {
        Ok(plan) => plan,
        Err(e) => return Error::from(e).into_response(),
    };
    let hash = plan.hash();
    if f.get("plan").map(String::as_str) != Some(hash.as_str()) {
        return screen_response(
            &st,
            &s,
            id,
            StatusCode::CONFLICT,
            "The plan changed since you reviewed it. Review the new plan and publish again.",
        )
        .await;
    }
    if let Some(why) = plan.blocked() {
        return screen_response(&st, &s, id, StatusCode::BAD_REQUEST, &why).await;
    }
    let pid = random(24);
    let busy = {
        let mut inner = p.lock();
        let busy = inner.open.contains_key(&id);
        if !busy {
            inner.open.insert(id, pid.clone());
        }
        busy
    };
    if busy {
        return screen_response(
            &st,
            &s,
            id,
            StatusCode::CONFLICT,
            "A publish of this labeler is already open.",
        )
        .await;
    }
    // A managed account first: written at once through the trust link.
    match try_managed(&st, p, Op::Publish, &s.did, id, &plan, &hash).await {
        ManagedRun::Done => {
            p.lock().open.remove(&id);
            return no_store(see_other(&format!(
                "/ui/labelers/{id}/publish?published=managed"
            )));
        }
        ManagedRun::Stopped(m) => {
            p.lock().open.remove(&id);
            return screen_response(&st, &s, id, StatusCode::CONFLICT, &m).await;
        }
        ManagedRun::NotOpen(why) => {
            tracing::info!(event = "publish_trust_link_not_open", did = %did, why = %why);
            match locked_now(&st, p, &did, &why).await {
                Ok(None) => {}
                Ok(Some(m)) => {
                    p.lock().open.remove(&id);
                    return screen_response(&st, &s, id, StatusCode::CONFLICT, &m).await;
                }
                Err(e) => {
                    p.lock().open.remove(&id);
                    return Error::from(e).into_response();
                }
            }
        }
    }
    let scope = plan.scopes().join(" ");
    let mut session = PublishSession {
        op: Op::Publish,
        pid: pid.clone(),
        token: random(24),
        ui_key: s.key(),
        actor: s.did.clone(),
        labeler_id: id,
        labeler_name: l.display_name.clone(),
        plan,
        hash: hash.clone(),
        state: String::new(),
        started: Instant::now(),
        stage: Stage::Authorizing,
    };
    audit_logged(
        &st.pool,
        id,
        &s.did,
        "publish_started",
        json!({"did": did, "planHash": hash, "scope": scope,
               "records": session.plan.records.iter().filter(|r| r.writes())
                   .map(|r| r.kind.collection()).collect::<Vec<_>>(),
               "plc": session.plan.plc_planned()}),
    )
    .await;
    match st
        .flows
        .begin(FlowKind::Publish, &did, &scope, Freshness::Fresh)
        .await
    {
        Ok((state, to)) => {
            session.state = state;
            p.put(session);
            no_store(super::leave_for(&to))
        }
        Err(e) => {
            let refused = e == OAuthError::ScopeRefused;
            let reason = if refused {
                "the authorization server refused the scopes"
            } else {
                "the sign-in could not start"
            };
            p.end(
                &st.flows,
                session,
                None,
                Ending {
                    finished: false,
                    reason,
                },
            )
            .await;
            let message = if refused {
                SCOPES_REFUSED.to_owned()
            } else {
                format!("The publish could not start: {e}.")
            };
            screen_response(&st, &s, id, StatusCode::BAD_GATEWAY, &message).await
        }
    }
}

/// `POST /ui/labelers/{id}/publish/unpublish`: start an unpublish of one
/// identity's records (form: `csrf`, `identity` its DID, `plan` the
/// confirmed [`IdentityPlan::unpublish_hash`]). The same session as a
/// publish (sign in as the labeler account, Continue, revoke), which
/// deletes each published record with `deleteRecord` and `swapRecord`.
pub async fn unpublish_start(
    State(st): State<UiState>,
    Path(id): Path<i64>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    to_its_end(run_unpublish_start(st, id, headers, body)).await
}

async fn run_unpublish_start(
    st: UiState,
    id: i64,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let f = form(&body);
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(r) = csrf_refusal(&s, &headers, f.get("csrf").map(String::as_str)) {
        return r;
    }
    let Some(p) = st.flows.publisher() else {
        return unavailable();
    };
    let back = |code: StatusCode, notice: String| {
        let (st, s) = (st.clone(), s.clone());
        async move { super::lifecycle::page_response(&st, &s, id, code, &notice).await }
    };
    match may_unpublish(&st.pool, &s.did, id).await {
        Ok(true) => {}
        Ok(false) => {
            return back(
                StatusCode::FORBIDDEN,
                "Unpublishing needs the labeler.publish or instance.labelers permission.".into(),
            )
            .await;
        }
        Err(e) => return Error::from(e).into_response(),
    }
    p.sweep(&st.flows).await;
    let Some(entry) = p.registry.entry(id) else {
        return no_store(page(StatusCode::NOT_FOUND, "publish", "No such labeler."));
    };
    let l = entry.labeler.get();
    let did = f.get("identity").cloned().unwrap_or_default();
    let Some(identity) = l.identities.iter().find(|i| i.did == did).cloned() else {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "publish",
            "That identity is not this labeler's.",
        ));
    };
    let plan = match identity_plan(
        &st.pool,
        st.flows.resolver(),
        &entry,
        &identity,
        p.mode(),
        Freshness::Fresh,
    )
    .await
    {
        Ok(plan) => plan,
        Err(e) => return Error::from(e).into_response(),
    };
    let hash = plan.unpublish_hash();
    if f.get("plan").map(String::as_str) != Some(hash.as_str()) {
        return back(
            StatusCode::CONFLICT,
            "The published records changed since you looked. Check again, then unpublish.".into(),
        )
        .await;
    }
    if let Some(why) = plan.unpublish_blocked() {
        return back(StatusCode::BAD_REQUEST, format!("Not unpublished: {why}.")).await;
    }
    let pid = random(24);
    let busy = {
        let mut inner = p.lock();
        let busy = inner.open.contains_key(&id);
        if !busy {
            inner.open.insert(id, pid.clone());
        }
        busy
    };
    if busy {
        return back(
            StatusCode::CONFLICT,
            "A publish or unpublish of this labeler is already open.".into(),
        )
        .await;
    }
    match try_managed(&st, p, Op::Unpublish, &s.did, id, &plan, &hash).await {
        ManagedRun::Done => {
            p.lock().open.remove(&id);
            return no_store(see_other(&format!(
                "{}?done=unpublished",
                super::lifecycle::page_path(id)
            )));
        }
        ManagedRun::Stopped(m) => {
            p.lock().open.remove(&id);
            return back(StatusCode::CONFLICT, m).await;
        }
        ManagedRun::NotOpen(why) => {
            tracing::info!(event = "unpublish_trust_link_not_open", did = %did, why = %why);
            match locked_now(&st, p, &did, &why).await {
                Ok(None) => {}
                Ok(Some(m)) => {
                    p.lock().open.remove(&id);
                    return back(StatusCode::CONFLICT, m).await;
                }
                Err(e) => {
                    p.lock().open.remove(&id);
                    return Error::from(e).into_response();
                }
            }
        }
    }
    let scope = plan.unpublish_scopes().join(" ");
    let records: Vec<&str> = plan.deletes().map(|r| r.kind.collection()).collect();
    audit_logged(
        &st.pool,
        id,
        &s.did,
        "unpublish_started",
        json!({"did": did, "planHash": hash, "scope": scope, "records": records}),
    )
    .await;
    let mut session = PublishSession {
        op: Op::Unpublish,
        pid: pid.clone(),
        token: random(24),
        ui_key: s.key(),
        actor: s.did.clone(),
        labeler_id: id,
        labeler_name: l.display_name.clone(),
        plan,
        hash,
        state: String::new(),
        started: Instant::now(),
        stage: Stage::Authorizing,
    };
    match st
        .flows
        .begin(FlowKind::Publish, &did, &scope, Freshness::Fresh)
        .await
    {
        Ok((state, to)) => {
            session.state = state;
            p.put(session);
            no_store(super::leave_for(&to))
        }
        Err(e) => {
            let refused = e == OAuthError::ScopeRefused;
            let reason = if refused {
                "the authorization server refused the scopes"
            } else {
                "the sign-in could not start"
            };
            p.end(
                &st.flows,
                session,
                None,
                Ending {
                    finished: false,
                    reason,
                },
            )
            .await;
            back(
                StatusCode::BAD_GATEWAY,
                format!("The unpublish could not start: {reason}."),
            )
            .await
        }
    }
}

/// What a try through the trust link came to.
enum ManagedRun {
    /// Written (or unpublished); nothing more to do.
    Done,
    /// The trust link is not open for this account, and nothing was
    /// written: sign in instead.
    NotOpen(String),
    /// Stopped: what the admin is told.
    Stopped(String),
}

/// A publish or unpublish of `plan` through the Locus trust link, for an
/// account the PDS manages for this cairn: no
/// sign-in. Skipped (not open) when cairn has no trust-link signer, a PLC
/// change is planned (it needs the account's own session), or the
/// account's PDS answered within the last day that the link is not open
/// for it; what the PDS answers is remembered either way.
async fn try_managed(
    st: &UiState,
    p: &Publisher,
    op: Op,
    actor: &str,
    labeler_id: i64,
    plan: &IdentityPlan,
    hash: &str,
) -> ManagedRun {
    let Some(trust) = p.signer() else {
        return ManagedRun::NotOpen("this cairn has no trust-link signer".into());
    };
    if op == Op::Publish && plan.plc_planned() {
        return ManagedRun::NotOpen("a PLC change needs the account's own sign-in".into());
    }
    // The trust link writes only its collections; a plan touching another
    // is written in one sign-in.
    let touched: Vec<&str> = match op {
        Op::Publish => plan
            .records
            .iter()
            .filter(|r| r.writes())
            .map(|r| r.kind.collection())
            .collect(),
        Op::Unpublish => plan.deletes().map(|r| r.kind.collection()).collect(),
    };
    if let Some(c) = touched
        .iter()
        .find(|c| !crate::model::labeler::locus::ALLOWED_COLLECTIONS.contains(c))
    {
        return ManagedRun::NotOpen(format!("the trust link does not write {c}"));
    }
    let i = &plan.identity;
    let pds = match pds_of(st.flows.resolver(), i).await {
        Ok(u) => u,
        Err(why) => return ManagedRun::NotOpen(why),
    };
    let pds_key = pds.as_str().trim_end_matches('/').to_owned();
    match managed::remembered(&st.pool, i.id, &pds_key).await {
        Ok(Some((false, why))) => return ManagedRun::NotOpen(why),
        Ok(_) => {}
        Err(e) => return ManagedRun::NotOpen(Error::from(e).to_string()),
    }
    let m =
        match managed::Managed::connect(&st.pool, st.flows.http(), trust, &pds_key, &i.did).await {
            Ok(m) => m,
            Err(e) => return ManagedRun::NotOpen(e.to_string()),
        };
    let job = repo::Job {
        labeler_id,
        actor,
        plan,
        hash,
    };
    let mut r = repo::Repo::Managed { m, pds };
    let written = match op {
        Op::Publish => repo::write_records(st, p, &job, &mut r).await,
        Op::Unpublish => repo::delete_records(st, p, &job, &mut r).await,
    };
    let prefix = op.prefix();
    match written {
        Ok(()) => {
            managed::remember(&st.pool, i.id, &pds_key, true, "").await;
            audit_logged(
                &st.pool,
                labeler_id,
                actor,
                &format!("{prefix}_finished"),
                json!({"did": i.did, "planHash": hash, "via": "trust link",
                       "reason": format!("{prefix}ed through the Locus trust link")}),
            )
            .await;
            tracing::info!(event = "publish_finished", did = %i.did, plan = %hash, via = "trust link");
            if let (Some(l), Some(now)) = (
                p.registry.entry(labeler_id).map(|e| e.labeler.get()),
                p.identity_of(labeler_id, i.id),
            ) && let Err(e) =
                read_back(&st.pool, st.flows.http(), st.flows.resolver(), &l, &now).await
            {
                tracing::warn!(event = "service_record_read_failed", error = %Error::from(e));
            }
            ManagedRun::Done
        }
        Err(repo::Stop::Fallback(why)) => {
            // A key not pinned yet is probed again within minutes, not
            // remembered for a day.
            if !why.contains(crate::model::labeler::locus::error::KEY_NOT_PINNED) {
                managed::remember(&st.pool, i.id, &pds_key, false, &why).await;
            }
            ManagedRun::NotOpen(why)
        }
        Err(repo::Stop::Message(m)) => {
            audit_logged(
                &st.pool,
                labeler_id,
                actor,
                &format!("{prefix}_stopped"),
                json!({"did": i.did, "planHash": hash, "via": "trust link", "reason": m}),
            )
            .await;
            tracing::warn!(event = "publish_stopped", did = %i.did, reason = %m, via = "trust link");
            ManagedRun::Stopped(m)
        }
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

/// `GET /ui/oauth/publish-callback`: park the code and show the Continue
/// page. No cookie is read or needed; nothing is exchanged here.
pub async fn callback(State(st): State<UiState>, Query(q): Query<Callback>) -> Response {
    to_its_end(run_callback(st, q)).await
}

async fn run_callback(st: UiState, q: Callback) -> Response {
    let Some(p) = st.flows.publisher() else {
        return unavailable();
    };
    let refused = |m: &str| no_store(page(StatusCode::BAD_REQUEST, "publish", m));
    let Some(state) = q.state else {
        return refused("The publish sign-in was not completed.");
    };
    let (Some(code), Some(iss)) = (q.code, q.iss) else {
        // Denied, or no code: end it; nothing was issued.
        let who = st.flows.pending_did(&state).unwrap_or_default();
        super::oauth::log_incomplete(FlowKind::Publish, &who, q.error.as_deref());
        st.flows.forget(&state);
        if let Some(s) = p.take_state(&state) {
            let reason = if q.error.as_deref() == Some("access_denied") {
                "the labeler account did not approve"
            } else {
                "the authorization server answered no code"
            };
            p.end(
                &st.flows,
                s,
                None,
                Ending {
                    finished: false,
                    reason,
                },
            )
            .await;
        }
        return refused("The publish sign-in was not completed; nothing was written.");
    };
    let code = Zeroizing::new(code);
    let grant = match st.flows.take(&state, FlowKind::Publish, &iss) {
        Ok(g) => g,
        Err(e) => {
            if let Some(s) = p.take_state(&state) {
                p.end(
                    &st.flows,
                    s,
                    None,
                    Ending {
                        finished: false,
                        reason: "the sign-in answer did not match the flow",
                    },
                )
                .await;
            }
            tracing::warn!(event = "publish_callback_refused", error = %e);
            return refused(&format!("{e}; nothing was written."));
        }
    };
    let Some(mut s) = p.take_state(&state) else {
        return refused("The publish expired or was not started here.");
    };
    s.stage = Stage::Parked {
        grant,
        code,
        callback_at: Instant::now(),
    };
    let t = ContinueTemplate {
        unpublish: s.op == Op::Unpublish,
        did: s.did(),
        labeler: &s.labeler_name,
        pid: &s.pid,
        token: &s.token,
        action: CONTINUE_PATH,
        cancel: CANCEL_PATH,
    };
    let r = no_store(render(StatusCode::OK, &t));
    p.put(s);
    r
}

/// The checks every publish POST makes: the session's
/// own CSRF token, the cookie of the UI session that started it, and the
/// permission still held. `Err` is the reason to stop.
async fn bound(
    st: &UiState,
    headers: &HeaderMap,
    s: &PublishSession,
    token: &str,
) -> Result<(), &'static str> {
    if !same(token, &s.token) {
        return Err("the request's CSRF token is not the session's");
    }
    let current = super::session::current(&st.pool, headers)
        .await
        .map_err(|_| "the session could not be checked")?;
    match current {
        Some(u) if u.key() == s.ui_key => {}
        _ => return Err("the request did not carry the UI session that started the publish"),
    }
    let may = match s.op {
        Op::Publish => may_publish(&st.pool, &s.actor, s.labeler_id).await,
        Op::Unpublish => may_unpublish(&st.pool, &s.actor, s.labeler_id).await,
    };
    match may {
        Ok(true) => Ok(()),
        Ok(false) => Err("the member no longer holds labeler.publish"),
        Err(_) => Err("the permission could not be checked"),
    }
}

/// A publish's one-off result page, with a link back to labeler
/// `labeler_id`'s Publish screen.
fn outcome_page(
    status: StatusCode,
    message: &str,
    revoke_failed: bool,
    labeler_id: i64,
) -> Response {
    let text = if revoke_failed {
        format!("{message} {REVOKE_FAILED}")
    } else {
        message.to_owned()
    };
    no_store(page_back(
        status,
        "publish",
        &text,
        &format!("/ui/labelers/{labeler_id}/publish"),
        "Back to the Publish page",
    ))
}

/// Take the session a POST names and run [`bound`]; on a failed check the
/// session is ended (revoking whatever it holds). `Err` is the answer.
async fn admit(
    st: &UiState,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(Arc<Publisher>, PublishSession, HashMap<String, String>), Response> {
    let Some(p) = st.flows.publisher().cloned() else {
        return Err(unavailable());
    };
    p.sweep(&st.flows).await;
    let f = form(body);
    let Some(mut s) = f.get("pid").and_then(|pid| p.take_pid(pid)) else {
        return Err(no_store(page(
            StatusCode::BAD_REQUEST,
            "publish",
            "This publish has ended or was not started here.",
        )));
    };
    let token = f.get("token").map(String::as_str).unwrap_or_default();
    if let Err(why) = bound(st, headers, &s, token).await {
        let lid = s.labeler_id;
        let tokens = match std::mem::replace(&mut s.stage, Stage::Authorizing) {
            Stage::AwaitingCode { tokens, .. } => Some(tokens),
            _ => None,
        };
        let failed = p
            .end(
                &st.flows,
                s,
                tokens.as_ref(),
                Ending {
                    finished: false,
                    reason: why,
                },
            )
            .await;
        return Err(outcome_page(
            StatusCode::FORBIDDEN,
            &format!("Refused: {why}. The publish was stopped; nothing more was written."),
            failed,
            lid,
        ));
    }
    Ok((p, s, f))
}

/// `POST /ui/publish/continue`: exchange the parked code, check the
/// answer, and write.
pub async fn continue_post(
    State(st): State<UiState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    to_its_end(run_continue(st, headers, body)).await
}

async fn run_continue(st: UiState, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    let (p, mut s, _) = match admit(&st, &headers, &body).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let lid = s.labeler_id;
    let (grant, code, callback_at) = match std::mem::replace(&mut s.stage, Stage::Authorizing) {
        Stage::Parked {
            grant,
            code,
            callback_at,
        } => (grant, code, callback_at),
        other => {
            s.stage = other;
            p.put(s);
            return no_store(page(
                StatusCode::CONFLICT,
                "publish",
                "This publish is not waiting to continue.",
            ));
        }
    };
    let stop = |reason: &'static str| Ending {
        finished: false,
        reason,
    };
    if callback_at.elapsed() >= PARK_TTL {
        p.end(
            &st.flows,
            s,
            None,
            stop("Continue was not pressed within 2 minutes"),
        )
        .await;
        return outcome_page(
            StatusCode::GONE,
            "The sign-in expired before Continue; nothing was written. Publish again.",
            false,
            lid,
        );
    }
    let asked = grant.scope().to_owned();
    let issuer = grant.server().issuer.clone();
    let grant_pds = grant.pds().clone();
    #[cfg(test)]
    {
        p.saw(&grant.verifier_for_tests());
        p.saw(&code);
    }
    let tokens = match st.flows.exchange(grant, &code).await {
        Ok(t) => t,
        Err(_) => {
            p.end(&st.flows, s, None, stop("the code exchange failed"))
                .await;
            return outcome_page(
                StatusCode::BAD_GATEWAY,
                "The authorization server did not issue tokens; nothing was written.",
                false,
                lid,
            );
        }
    };
    drop(code);
    #[cfg(test)]
    for v in tokens.values_for_tests() {
        p.saw(&v);
    }
    let did = s.did().to_owned();
    let fail = |reason: &'static str| (reason, StatusCode::BAD_GATEWAY);
    let checked: Result<Url, (&'static str, StatusCode)> = async {
        if tokens.sub != did {
            return Err(fail("the token is for another account"));
        }
        if !tokens.covers(&asked) {
            return Err((
                "the authorization server refused the scopes",
                StatusCode::BAD_GATEWAY,
            ));
        }
        let (server, pds) = st
            .flows
            .discover(&did, Freshness::Fresh)
            .await
            .map_err(|_| fail("the account could not be resolved again"))?;
        if server.issuer != issuer || pds != grant_pds {
            return Err(fail("the authorization server is not the account's"));
        }
        let identity = p
            .identity_now(&s)
            .ok_or_else(|| fail("the identity is gone"))?;
        let repo = pds_of(st.flows.resolver(), &identity)
            .await
            .map_err(|_| fail("the identity's PDS could not be found"))?;
        if repo != pds {
            return Err(fail(
                "the token's resource server is not the identity's PDS",
            ));
        }
        Ok(pds)
    }
    .await;
    let pds = match checked {
        Ok(pds) => pds,
        Err((reason, status)) => {
            let failed = p.end(&st.flows, s, Some(&tokens), stop(reason)).await;
            let message = if reason == "the authorization server refused the scopes" {
                SCOPES_REFUSED.to_owned()
            } else {
                format!("Refused: {reason}. Nothing was written.")
            };
            return outcome_page(status, &message, failed, lid);
        }
    };
    let mut tokens = tokens;
    let written = {
        let job = repo::Job {
            labeler_id: s.labeler_id,
            actor: &s.actor,
            plan: &s.plan,
            hash: &s.hash,
        };
        let mut r = repo::Repo::OAuth {
            flows: &st.flows,
            tokens: &mut tokens,
            pds: pds.clone(),
        };
        let w = match s.op {
            Op::Publish => repo::write_records(&st, &p, &job, &mut r).await,
            Op::Unpublish => repo::delete_records(&st, &p, &job, &mut r).await,
        };
        w.map_err(|e| match e {
            repo::Stop::Message(m) | repo::Stop::Fallback(m) => m,
        })
    };
    if let Err(why) = written {
        let failed = p
            .end(
                &st.flows,
                s,
                Some(&tokens),
                Ending {
                    finished: false,
                    reason: &why,
                },
            )
            .await;
        return outcome_page(StatusCode::CONFLICT, &why, failed, lid);
    }
    if s.op == Op::Publish && s.plan.plc_planned() {
        let url = xrpc(&pds, "com.atproto.identity.requestPlcOperationSignature");
        let asked_code = match &url {
            Some(u) => {
                matches!(st.flows.rs_post(&mut tokens, u, &json!({})).await, Ok(a) if a.status == 200)
            }
            None => false,
        };
        if !asked_code {
            let failed = p
                .end(
                    &st.flows,
                    s,
                    Some(&tokens),
                    stop("the PDS did not send the PLC code"),
                )
                .await;
            return outcome_page(
                StatusCode::BAD_GATEWAY,
                "The records were written, but the PDS did not send the PLC code; the DID \
                 document was not changed.",
                failed,
                lid,
            );
        }
        s.stage = Stage::AwaitingCode {
            tokens,
            callback_at,
            pds,
        };
        let r = code_page(&s, "");
        p.put(s);
        return r;
    }
    finish(&st, &p, s, tokens).await
}

fn code_page(s: &PublishSession, notice: &str) -> Response {
    let left = match &s.stage {
        Stage::AwaitingCode { callback_at, .. } => {
            SESSION_TTL.saturating_sub(callback_at.elapsed()).as_secs() / 60
        }
        _ => 0,
    };
    let change = doc_lines(&s.plan).join("; ");
    no_store(render(
        StatusCode::OK,
        &CodeTemplate {
            did: s.did(),
            change: &change,
            pid: &s.pid,
            token: &s.token,
            action: PLC_PATH,
            cancel: CANCEL_PATH,
            minutes_left: left,
            notice,
        },
    ))
}

fn xrpc(pds: &Url, nsid: &str) -> Option<Url> {
    Url::parse(&format!(
        "{}/xrpc/{nsid}",
        pds.as_str().trim_end_matches('/')
    ))
    .ok()
}

fn error_of(body: &[u8]) -> (String, String) {
    let v: Option<Value> = serde_json::from_slice(body).ok();
    let f = |k: &str| {
        v.as_ref()
            .and_then(|v| v.get(k)?.as_str().map(str::to_owned))
            .unwrap_or_default()
    };
    (f("error"), f("message"))
}

/// Revoke, read back what was written, and record the end.
async fn finish(st: &UiState, p: &Publisher, s: PublishSession, tokens: Tokens) -> Response {
    let op = s.op;
    let written: Vec<RecordKind> = match op {
        Op::Publish => s
            .plan
            .records
            .iter()
            .filter(|r| r.writes())
            .map(|r| r.kind)
            .collect(),
        Op::Unpublish => s.plan.deletes().map(|r| r.kind).collect(),
    };
    let labeler_id = s.labeler_id;
    let identity = p.identity_now(&s);
    let failed = p
        .end(
            &st.flows,
            s,
            Some(&tokens),
            Ending {
                finished: true,
                reason: match op {
                    Op::Publish => "published",
                    Op::Unpublish => "unpublished",
                },
            },
        )
        .await;
    drop(tokens);
    if let (Some(l), Some(i)) = (
        p.registry.entry(labeler_id).map(|e| e.labeler.get()),
        identity,
    ) && !written.is_empty()
        && let Err(e) = read_back(&st.pool, st.flows.http(), st.flows.resolver(), &l, &i).await
    {
        tracing::warn!(event = "service_record_read_failed", error = %Error::from(e));
    }
    if op == Op::Unpublish {
        // Back to the Disable page, which says what happened.
        let done = if failed {
            "unpublished-revoke-failed"
        } else {
            "unpublished"
        };
        return no_store(see_other(&format!(
            "{}?done={done}",
            super::lifecycle::page_path(labeler_id)
        )));
    }
    // Back to the Publish screen, which now shows the records up to date,
    // with the notice.
    let how = if failed { "signout-failed" } else { "1" };
    no_store(see_other(&format!(
        "/ui/labelers/{labeler_id}/publish?published={how}"
    )))
}

/// What the signed operation must equal: the PLC data with
/// `atproto_label` set to the active key and `atproto_labeler` to the
/// origin.
fn wanted(data: &Value, i: &Identity) -> (Value, Value) {
    let mut methods = data
        .get("verificationMethods")
        .cloned()
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}));
    if let Some(key) = &i.active_key {
        methods["atproto_label"] = json!(key);
    }
    let mut services = data
        .get("services")
        .cloned()
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}));
    services["atproto_labeler"] = json!({"type": "AtprotoLabeler", "endpoint": i.origin});
    (methods, services)
}

/// Why a signed operation may not be submitted, if it may not: anything it
/// changes beyond `atproto_label` and `atproto_labeler`.
pub fn operation_refusal(op: &Value, data: &Value, i: &Identity) -> Option<String> {
    let (methods, services) = wanted(data, i);
    let mut changed = Vec::new();
    if op.get("type").and_then(Value::as_str) != Some("plc_operation") {
        changed.push("type");
    }
    for (field, want) in [
        ("rotationKeys", data.get("rotationKeys").cloned()),
        ("alsoKnownAs", data.get("alsoKnownAs").cloned()),
        ("verificationMethods", Some(methods)),
        ("services", Some(services)),
    ] {
        if op.get(field) != want.as_ref() {
            changed.push(field);
        }
    }
    (!changed.is_empty()).then(|| changed.join(", "))
}

/// `POST /ui/publish/plc`: the emailed code; sign, compare, submit.
pub async fn plc_post(
    State(st): State<UiState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    to_its_end(run_plc(st, headers, body)).await
}

async fn run_plc(st: UiState, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    let (p, mut s, f) = match admit(&st, &headers, &body).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let (mut tokens, callback_at, pds) = match std::mem::replace(&mut s.stage, Stage::Authorizing) {
        Stage::AwaitingCode {
            tokens,
            callback_at,
            pds,
        } => (tokens, callback_at, pds),
        other => {
            s.stage = other;
            p.put(s);
            return no_store(page(
                StatusCode::CONFLICT,
                "publish",
                "This publish is not waiting for a PLC code.",
            ));
        }
    };
    let code = Zeroizing::new(
        f.get("code")
            .map(|c| c.trim().to_owned())
            .unwrap_or_default(),
    );
    #[cfg(test)]
    p.saw(&code);
    let did = s.did().to_owned();
    let stopped =
        |p: Arc<Publisher>, s: PublishSession, tokens: Tokens, reason: String, message: String| {
            let flows = st.flows.clone();
            async move {
                let lid = s.labeler_id;
                let failed = p
                    .end(
                        &flows,
                        s,
                        Some(&tokens),
                        Ending {
                            finished: false,
                            reason: &reason,
                        },
                    )
                    .await;
                outcome_page(StatusCode::BAD_GATEWAY, &message, failed, lid)
            }
        };
    let Some(identity) = p.identity_now(&s) else {
        return stopped(
            p,
            s,
            tokens,
            "the identity is gone".into(),
            "The identity is gone.".into(),
        )
        .await;
    };
    let resolver = st.flows.resolver();
    let data = match resolver.plc_data(&did).await {
        Ok(d) => d,
        Err(_) => {
            return stopped(
                p,
                s,
                tokens,
                "the PLC directory could not be read".into(),
                "The PLC directory could not be read; the DID document was not changed.".into(),
            )
            .await;
        }
    };
    let (methods, services) = wanted(&data, &identity);
    let Some(sign_url) = xrpc(&pds, "com.atproto.identity.signPlcOperation") else {
        return stopped(
            p,
            s,
            tokens,
            "the PDS URL is not usable".into(),
            "The PDS URL is not usable.".into(),
        )
        .await;
    };
    let signed = st
        .flows
        .rs_post(
            &mut tokens,
            &sign_url,
            &json!({"token": code.as_str(), "verificationMethods": methods, "services": services}),
        )
        .await;
    drop(code);
    let op = match signed {
        Ok(a) if a.status == 200 => serde_json::from_slice::<Value>(&a.body)
            .ok()
            .and_then(|v| v.get("operation").cloned())
            .filter(Value::is_object),
        Ok(a) if a.status == 400 && error_of(&a.body).0 == "InvalidToken" => {
            // A wrong code: the form again, within the session's time.
            s.stage = Stage::AwaitingCode {
                tokens,
                callback_at,
                pds,
            };
            let r = code_page(
                &s,
                "That code was not accepted. Check the email and try again.",
            );
            p.put(s);
            return r;
        }
        _ => None,
    };
    let Some(op) = op else {
        return stopped(
            p,
            s,
            tokens,
            "the PDS did not sign the PLC operation".into(),
            "The PDS did not sign the PLC operation; the DID document was not changed.".into(),
        )
        .await;
    };
    // Compared with the DID's PLC data as the directory holds it now.
    let current = match resolver.plc_data(&did).await {
        Ok(d) => d,
        Err(_) => {
            return stopped(
                p,
                s,
                tokens,
                "the PLC directory could not be read".into(),
                "The PLC directory could not be read; the operation was not submitted.".into(),
            )
            .await;
        }
    };
    if let Some(fields) = operation_refusal(&op, &current, &identity) {
        tracing::warn!(event = "plc_operation_refused", did = %did, fields = %fields);
        return stopped(
            p,
            s,
            tokens,
            format!("the signed operation also changes {fields}"),
            format!(
                "The PDS signed an operation that changes more than #atproto_label and \
                 #atproto_labeler ({fields}); cairn did not submit it."
            ),
        )
        .await;
    }
    let cid = crate::model::record::check_version(&op, None)
        .map(|v| v.cid.canonical())
        .unwrap_or_default();
    let Some(submit_url) = xrpc(&pds, "com.atproto.identity.submitPlcOperation") else {
        return stopped(
            p,
            s,
            tokens,
            "the PDS URL is not usable".into(),
            "The PDS URL is not usable.".into(),
        )
        .await;
    };
    let submitted = st
        .flows
        .rs_post(&mut tokens, &submit_url, &json!({"operation": op}))
        .await;
    let status = submitted.as_ref().map_or(0, |a| a.status);
    audit_logged(
        &st.pool,
        s.labeler_id,
        &s.actor,
        "plc_operation_submitted",
        json!({"did": did, "cid": cid, "status": status}),
    )
    .await;
    if status != 200 {
        return stopped(
            p,
            s,
            tokens,
            format!("submitPlcOperation answered {status}"),
            format!(
                "The PDS did not confirm the PLC operation (status {status}); check the DID \
                 document before publishing again."
            ),
        )
        .await;
    }
    finish(&st, &p, s, tokens).await
}

/// `POST /ui/publish/cancel`: revoke and stop.
pub async fn cancel_post(
    State(st): State<UiState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    to_its_end(run_cancel(st, headers, body)).await
}

async fn run_cancel(st: UiState, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    let (p, mut s, _) = match admit(&st, &headers, &body).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let tokens = match std::mem::replace(&mut s.stage, Stage::Authorizing) {
        Stage::AwaitingCode { tokens, .. } => Some(tokens),
        _ => None,
    };
    let lid = s.labeler_id;
    let failed = p
        .end(
            &st.flows,
            s,
            tokens.as_ref(),
            Ending {
                finished: false,
                reason: "cancelled",
            },
        )
        .await;
    outcome_page(
        StatusCode::OK,
        "Cancelled. Nothing more was written.",
        failed,
        lid,
    )
}

mod repo;

#[cfg(test)]
mod tests;
