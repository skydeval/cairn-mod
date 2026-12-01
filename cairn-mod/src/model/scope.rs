//! Deployment modes and scope.
//!
//! - [`MembershipSource`]: E1, `getMemberships`, and a community labeler's
//!   `checkCommunityMembership`.
//! - [`ScopeWatcher`]: reads prism's `publicScope` at startup (10 s), every
//!   60 s, and every 10 s after a failed read; persists the observed scope in
//!   `service_state`; publishes the effective mode (the observed scope, or
//!   the `[service] mode` ceiling if narrower) atomically through a
//!   [`ScopeHandle`]. Only the watcher changes the mode: membership answers'
//!   `publicScope` is ignored. Clamping logs
//!   `mode_ceiling_above_prism` once per change into the clamped state and
//!   sets `cairn_mode_clamped{ceiling, observed}`. Each tick also
//!   re-computes every labeler's records and compares them with their last
//!   read-back, logging `service_record_drift` once per
//!   change into drift. The records do not depend on the mode, so a
//!   mode change is not drift.
//! - [`enforce`]: a **public subject** (any account, any
//!   public record) is admitted on every path in every mode, member or not,
//!   with no E1 call: policy is mode-independent, and the mode only says what
//!   prism can serve. A **kryphocron post** (`tools.kryphocron.feed.postPrivate`,
//!   routed to the twin) keeps the path table: `400 SubjectOutOfScope`
//!   for a non-member, `503 MembershipUnavailable` (a 5 s E1 budget) and
//!   `503 ScopeUnavailable` (unscoped: first boot with E1 unreachable). A
//!   request reads the mode once ([`ScopeHandle::current`]) and passes that
//!   value here.
//! - [`prism_may_hold`]: whether prism may hold a subject's records, for the
//!   prism-side steps (the E5 re-read) that are skipped, never refused, for
//!   a subject prism does not hold.

#![deny(clippy::wildcard_enum_match_arm)]

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use tokio::sync::watch;

use crate::config::Mode;
use crate::error::XrpcError;
use crate::model::events::{Event, EventType};
use crate::model::labeler::Registry;
use crate::model::labeler::publish::DriftLine;
use crate::model::subject::{CollectionTier, Subject, SubjectKind};

/// The `service_state` key of the observed scope: `{"scope", "at"}`.
pub const OBSERVED_KEY: &str = "observed_scope";
/// The `service_state` key `publish-service-record` writes: `{"mode"}`.
pub const PUBLISHED_KEY: &str = "published_mode";

/// The watcher's startup read budget.
pub const STARTUP_TIMEOUT: Duration = Duration::from_secs(10);
/// The watcher's interval.
pub const INTERVAL: Duration = Duration::from_secs(60);
/// The interval after a failed read.
pub const RETRY_INTERVAL: Duration = Duration::from_secs(10);
/// A request's E1 budget.
pub const MEMBERSHIP_BUDGET: Duration = Duration::from_secs(5);

/// An E1 membership status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberStatus {
    /// A ready member.
    Member,
    /// First indexing still running: not a member.
    Indexing,
    /// A member being re-indexed: counts as a member.
    Reindexing,
    /// Not a member.
    NotMember,
}

impl MemberStatus {
    /// Whether scope counts this as a member: `member` or `reindexing`.
    pub fn is_member(self) -> bool {
        matches!(self, Self::Member | Self::Reindexing)
    }
}

/// An E1 answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Memberships {
    /// prism's `publicScope` (a missing or unknown value is a failed read).
    pub scope: Mode,
    /// Status per DID asked.
    pub statuses: HashMap<String, MemberStatus>,
}

/// Who is calling E1 (for the prism bucket's classes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum E1Caller {
    /// The scope watcher (exempt from the background reserve).
    Watcher,
    /// A request's membership check (interactive).
    Request,
    /// A worker's read (the background reserve): the re-index check's E1
    /// step.
    Background,
}

/// A failed E1 read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("membership read failed")]
pub struct E1Failed;

/// E1, `tools.cairn.appview.getMemberships`. An empty `dids` reads only the
/// scope.
pub trait MembershipSource: Send + Sync {
    /// Read the memberships of `dids` and prism's scope.
    fn memberships(
        &self,
        dids: &[String],
        caller: E1Caller,
    ) -> impl Future<Output = Result<Memberships, E1Failed>> + Send;

    /// `tools.cairn.appview.checkCommunityMembership`: whether `did` is a
    /// member of the community that the community labeler `labeler` (its
    /// Umbrae id) serves, by prism's answer. A source without the method
    /// fails every read, so its callers fail closed.
    fn community_member(
        &self,
        _labeler: &str,
        _did: &str,
    ) -> impl Future<Output = Result<bool, E1Failed>> + Send {
        std::future::ready(Err(E1Failed))
    }
}

/// The mode a request reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModeView {
    /// No observed scope yet (first boot with E1 unreachable).
    Unscoped,
    /// A known scope.
    Scoped {
        /// The effective mode.
        effective: Mode,
        /// prism's observed scope.
        observed: Mode,
        /// The configured ceiling.
        ceiling: Option<Mode>,
        /// When the observed scope was last read (database clock).
        confirmed_at: DateTime<Utc>,
    },
}

impl ModeView {
    /// The effective mode, if scoped.
    pub fn effective(&self) -> Option<Mode> {
        match self {
            Self::Unscoped => None,
            Self::Scoped { effective, .. } => Some(*effective),
        }
    }

    /// Whether the observed scope is narrower than the ceiling.
    pub fn clamped(&self) -> bool {
        match self {
            Self::Unscoped => false,
            Self::Scoped {
                observed, ceiling, ..
            } => ceiling.is_some_and(|c| c > *observed),
        }
    }
}

/// What the watcher publishes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeState {
    /// The mode.
    pub mode: ModeView,
    /// Every drifting record of every labeler: a diff, a
    /// missing record or a failed read. Empty with no registry attached.
    pub drift: Vec<DriftLine>,
}

/// A read handle on the published mode.
#[derive(Debug, Clone)]
pub struct ScopeHandle {
    rx: watch::Receiver<ScopeState>,
}

impl ScopeHandle {
    /// The current state: read once per request.
    pub fn current(&self) -> ScopeState {
        self.rx.borrow().clone()
    }

    /// A handle that always reads `mode` (no watcher: tests, and paths
    /// given a mode from elsewhere).
    pub fn fixed(mode: ModeView) -> Self {
        let (_tx, rx) = watch::channel(ScopeState {
            mode,
            drift: Vec::new(),
        });
        Self { rx }
    }
}

/// Effective mode: the observed scope, or the ceiling if narrower.
pub fn effective_mode(observed: Mode, ceiling: Option<Mode>) -> Mode {
    ceiling.map_or(observed, |c| c.min(observed))
}

/// The scope watcher.
pub struct ScopeWatcher<S> {
    pool: PgPool,
    source: Arc<S>,
    ceiling: Option<Mode>,
    tx: watch::Sender<ScopeState>,
    clamped: Option<(Mode, Mode)>,
    drift_logged: Vec<DriftLine>,
    registry: Option<Registry>,
    /// A `[prism]` is configured: without one, E1 is never read.
    prism: bool,
}

fn gauge(ceiling: Mode, observed: Mode, v: f64) {
    metrics::gauge!(
        "cairn_mode_clamped",
        "ceiling" => ceiling.as_str(),
        "observed" => observed.as_str()
    )
    .set(v);
}

impl<S: MembershipSource> ScopeWatcher<S> {
    /// A watcher and its handle; the mode starts unscoped until
    /// [`Self::startup`].
    pub fn new(pool: PgPool, source: Arc<S>, ceiling: Option<Mode>) -> (Self, ScopeHandle) {
        let (tx, rx) = watch::channel(ScopeState {
            mode: ModeView::Unscoped,
            drift: Vec::new(),
        });
        (
            Self {
                pool,
                source,
                ceiling,
                tx,
                clamped: None,
                drift_logged: Vec::new(),
                registry: None,
                prism: true,
            },
            ScopeHandle { rx },
        )
    }

    /// This watcher with no prism configured: it never reads E1, the mode
    /// stays unscoped (no kryphocron or Umbrae post is admitted), and the
    /// start logs that once, at INFO.
    #[must_use]
    pub fn without_prism(mut self) -> Self {
        self.prism = false;
        self
    }

    /// This watcher computing drift for every labeler of `registry` at each
    /// tick.
    #[must_use]
    pub fn with_registry(mut self, registry: Registry) -> Self {
        self.registry = Some(registry);
        self
    }

    async fn read(&self, budget: Duration) -> Option<Mode> {
        match tokio::time::timeout(budget, self.source.memberships(&[], E1Caller::Watcher)).await {
            Ok(Ok(m)) => Some(m.scope),
            _ => None,
        }
    }

    async fn persist(&self, scope: Mode) -> Result<DateTime<Utc>, sqlx::Error> {
        sqlx::query_scalar(
            "INSERT INTO service_state (key, value, updated_at)
             VALUES ($1, jsonb_build_object('scope', $2::text, 'at', clock_timestamp()), clock_timestamp())
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at
             RETURNING updated_at",
        )
        .bind(OBSERVED_KEY)
        .bind(scope.as_str())
        .fetch_one(&self.pool)
        .await
    }

    async fn persisted(&self) -> Option<(Mode, DateTime<Utc>)> {
        let row: Option<(serde_json::Value, DateTime<Utc>)> =
            sqlx::query_as("SELECT value, updated_at FROM service_state WHERE key = $1")
                .bind(OBSERVED_KEY)
                .fetch_optional(&self.pool)
                .await
                .ok()?;
        let (v, at) = row?;
        Some((Mode::parse(v.get("scope")?.as_str()?)?, at))
    }

    /// The clamp bookkeeping for a new observed scope.
    fn note_clamp(&mut self, observed: Mode) {
        let now = self
            .ceiling
            .filter(|c| *c > observed)
            .map(|c| (c, observed));
        if now == self.clamped {
            return;
        }
        if let Some((c, o)) = self.clamped {
            gauge(c, o, 0.0);
        }
        if let Some((c, o)) = now {
            tracing::warn!(
                event = "mode_ceiling_above_prism",
                ceiling = c.as_str(),
                observed = o.as_str(),
                "the configured mode is wider than prism's scope; running at prism's scope"
            );
            gauge(c, o, 1.0);
        }
        self.clamped = now;
    }

    fn publish(&mut self, observed: Mode, confirmed_at: DateTime<Utc>) {
        self.note_clamp(observed);
        let mode = ModeView::Scoped {
            effective: effective_mode(observed, self.ceiling),
            observed,
            ceiling: self.ceiling,
            confirmed_at,
        };
        self.tx.send_modify(|s| s.mode = mode);
    }

    async fn check_drift(&mut self) {
        let Some(registry) = &self.registry else {
            return;
        };
        let lines = match crate::model::labeler::publish::drift(&self.pool, registry).await {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!(event = "service_record_drift_check_failed", error = %crate::error::Error::from(e));
                return;
            }
        };
        if lines != self.drift_logged {
            for l in lines.iter().filter(|l| !self.drift_logged.contains(l)) {
                tracing::warn!(
                    event = "service_record_drift",
                    labeler = %l.labeler,
                    did = %l.did,
                    record = l.record,
                    state = l.state,
                    "a published record is not what cairn would write; an admin on the labeler publishes from the UI, or run cairn publish-service-record"
                );
            }
        }
        self.drift_logged = lines.clone();
        self.tx.send_modify(|s| s.drift = lines);
    }

    /// The startup read (before the listener binds): a live read within
    /// 10 s, else the persisted scope, else unscoped.
    pub async fn startup(&mut self) {
        if !self.prism {
            tracing::info!(
                event = "prism_not_configured",
                "no prism configured: the kryphocron and Umbrae layers are off"
            );
            self.check_drift().await;
            return;
        }
        if let Some(scope) = self.read(STARTUP_TIMEOUT).await {
            match self.persist(scope).await {
                Ok(at) => self.publish(scope, at),
                Err(_) => {
                    tracing::warn!(event = "observed_scope_persist_failed");
                }
            }
        }
        if self.tx.borrow().mode == ModeView::Unscoped {
            if let Some((scope, at)) = self.persisted().await {
                self.publish(scope, at);
            } else {
                tracing::warn!(
                    event = "scope_unavailable",
                    "prism's scope is unknown; admitting no new kryphocron posts until it is read (public subjects are not affected)"
                );
            }
        }
        self.check_drift().await;
    }

    /// One watcher read. On failure the last observed scope is kept.
    /// Returns whether the read succeeded.
    pub async fn tick(&mut self) -> bool {
        if !self.prism {
            self.check_drift().await;
            return true;
        }
        let ok = match self.read(STARTUP_TIMEOUT).await {
            Some(scope) => match self.persist(scope).await {
                Ok(at) => {
                    self.publish(scope, at);
                    true
                }
                Err(_) => false,
            },
            None => {
                tracing::warn!(event = "scope_read_failed");
                false
            }
        };
        self.check_drift().await;
        ok
    }

    /// Run forever: a tick every 60 s, every 10 s after a failure; and,
    /// with a registry, drift again at each of its changes (a labeler
    /// reloaded, disabled, re-enabled or deleted, a record published,
    /// unpublished or read back), so the status header follows them at
    /// once rather than at the next tick.
    pub async fn run(mut self) {
        let mut changes = self.registry.as_ref().map(Registry::changes);
        let mut next = tokio::time::Instant::now() + INTERVAL;
        loop {
            let changed = async {
                let ok = match changes.as_mut() {
                    Some(rx) => rx.changed().await.is_ok(),
                    None => false,
                };
                if !ok {
                    // No registry, or it is gone: ticks only.
                    std::future::pending::<()>().await;
                }
            };
            tokio::select! {
                () = tokio::time::sleep_until(next) => {
                    let wait = if self.tick().await {
                        INTERVAL
                    } else {
                        RETRY_INTERVAL
                    };
                    next = tokio::time::Instant::now() + wait;
                }
                () = changed => self.check_drift().await,
            }
        }
    }
}

/// A subject-accepting path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Path {
    /// `createReport`; `appeal` when the reason is an appeal reason.
    CreateReport {
        /// An appeal report.
        appeal: bool,
    },
    /// `emitEvent` `modEventReport` (with or without an appeal reason).
    ModeratorReport,
    /// `emitEvent` punitive: takedown, label with any created value, mute.
    Punitive,
    /// `emitEvent` restorative or bookkeeping: everything else.
    Restorative,
}

/// The path an `emitEvent` event takes.
// Every type not listed restores or records, a new one included.
#[allow(clippy::wildcard_enum_match_arm)]
pub fn emit_path(ev: &Event) -> Path {
    match ev.kind {
        EventType::Report => Path::ModeratorReport,
        // A reporter mute is punitive (its second, log-based
        // basis is the caller's, `intake::emit`); a priority score is
        // bookkeeping and a reporter unmute restorative.
        EventType::Takedown | EventType::Mute | EventType::MuteReporter => Path::Punitive,
        EventType::Label if !ev.create_label_vals.is_empty() => Path::Punitive,
        // An email that adds strikes is punitive; a
        // zero, absent or negative count is bookkeeping.
        EventType::Email if ev.strike_count.is_some_and(|n| n > 0) => Path::Punitive,
        _ => Path::Restorative,
    }
}

/// What a path needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Requirement {
    /// In scope: a mode collection, and membership when the mode checks it.
    InScope,
    /// A moderable collection (always true of a [`Subject`]), and
    /// membership when the mode checks it.
    Membership,
    /// A moderable collection only.
    ModerableOnly,
}

/// The path table: what `path` needs on a tracked or untracked subject.
pub fn requirement(path: Path, tracked: bool) -> Requirement {
    match (path, tracked) {
        (Path::CreateReport { appeal: true }, true) => Requirement::ModerableOnly,
        (Path::CreateReport { .. } | Path::ModeratorReport, _) => Requirement::InScope,
        (Path::Punitive | Path::Restorative, false) => Requirement::InScope,
        (Path::Punitive, true) => Requirement::Membership,
        (Path::Restorative, true) => Requirement::ModerableOnly,
    }
}

/// Whether `mode` checks membership (E1): every mode but `full`.
pub fn checks_membership(mode: Mode) -> bool {
    mode != Mode::Full
}

/// Whether `subject` is a public subject: an account, or a
/// record of a public collection. A kryphocron post is not, nor is an Umbrae
/// post (members only, as a kryphocron post is).
pub fn is_public(subject: &Subject) -> bool {
    // Chat subjects are admitted as an account is.
    match subject.kind() {
        SubjectKind::Record(r) => r.tier() == CollectionTier::Public,
        SubjectKind::Umbrae(_) => false,
        SubjectKind::Account | SubjectKind::Message { .. } | SubjectKind::Convo { .. } => true,
    }
}

/// Whether prism may hold the records of `subject`, for a
/// prism-side step that is skipped, not refused, when it does not: `full`
/// indexes every account; `kryphocron_only` indexes no public record; in
/// `community`, the author's E1 status (the background class, 5 s). An
/// unknown answer (unscoped, E1 down, the DID missing from the answer) is
/// `true`: the step runs. A kryphocron post is always `true`.
pub async fn prism_may_hold<S: MembershipSource>(
    mode: &ModeView,
    subject: &Subject,
    source: &S,
) -> bool {
    if !is_public(subject) {
        return true;
    }
    match mode.effective() {
        None | Some(Mode::Full) => true,
        Some(Mode::KryphocronOnly) => !matches!(subject.kind(), SubjectKind::Record(_)),
        Some(Mode::Community) => {
            let did = subject.did().to_owned();
            match tokio::time::timeout(
                MEMBERSHIP_BUDGET,
                source.memberships(std::slice::from_ref(&did), E1Caller::Background),
            )
            .await
            {
                Ok(Ok(m)) => m.statuses.get(&did).is_none_or(|s| s.is_member()),
                _ => true,
            }
        }
    }
}

fn out_of_scope() -> XrpcError {
    XrpcError::bad_request(
        "SubjectOutOfScope",
        "this labeler moderates community members only; report to another labeler",
    )
}

fn membership_unavailable() -> XrpcError {
    XrpcError::unavailable(
        "MembershipUnavailable",
        "membership could not be checked; try again",
    )
}

/// Apply the scope rule for one subject on one path, with the mode the
/// request read (module docs): a public subject is always admitted; a
/// kryphocron post follows the path table.
///
/// # Errors
///
/// For a kryphocron post only: `400 SubjectOutOfScope`, `503
/// MembershipUnavailable` (E1 failed or took over 5 s), `503
/// ScopeUnavailable` (unscoped, a subject-admitting path).
pub async fn enforce<S: MembershipSource>(
    mode: &ModeView,
    path: Path,
    subject: &Subject,
    tracked: bool,
    source: &S,
) -> Result<(), XrpcError> {
    // A public subject on the public labeler, in every
    // mode, member or not, whether prism indexes it or not.
    if is_public(subject) {
        return Ok(());
    }
    let need = requirement(path, tracked);
    if need == Requirement::ModerableOnly {
        return Ok(());
    }
    let Some(effective) = mode.effective() else {
        // Unscoped: no new subject; on a tracked subject, as a
        // membership-checking mode with E1 down.
        return Err(match need {
            Requirement::InScope => {
                XrpcError::unavailable("ScopeUnavailable", "prism's scope is not known yet")
            }
            Requirement::Membership | Requirement::ModerableOnly => membership_unavailable(),
        });
    };
    // A kryphocron post is in every mode's collections: only its author's
    // membership is left to check.
    if !checks_membership(effective) {
        return Ok(());
    }
    let did = subject.did().to_owned();
    let answer = tokio::time::timeout(
        MEMBERSHIP_BUDGET,
        source.memberships(std::slice::from_ref(&did), E1Caller::Request),
    )
    .await;
    match answer {
        Ok(Ok(m)) => match m.statuses.get(&did) {
            Some(s) if s.is_member() => Ok(()),
            Some(_) => Err(out_of_scope()),
            // An answer without the DID asked is not an answer.
            None => Err(membership_unavailable()),
        },
        _ => Err(membership_unavailable()),
    }
}

#[cfg(test)]
mod tests;
