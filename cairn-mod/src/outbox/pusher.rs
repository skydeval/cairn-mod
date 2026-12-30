//! The pusher and reconcile, in every mode.
//!
//! **Which rows have work** ([`claim`]). A row is *claimable* when
//! `pushed_generation < generation`, and *reconcile-due* when
//! `pushed_generation = generation` with `uncertain_until` set and past;
//! either only when it is not `dead`, not `restore_frozen`, not claimed
//! (`claimed_until` past), and its target's `enforcement_target` row (left
//! joined; no row is no limit) has `rate_limited_until` past.
//!
//! **One row's work.** Claim it in one short statement (`FOR UPDATE OF` the
//! outbox row, `SKIP LOCKED`, a fresh `claim_token`, a 60 s lease); then,
//! outside any transaction:
//!
//! - **push** `updateSubjectStatus` to the row's stored URL with `aud` = its
//!   stored target DID (the client's 30 s timeout is shorter than the
//!   lease). An outcome that may have been applied (timeout, connection
//!   error after sending, `502`/`503`/`504`) first writes `uncertain_until =
//!   now + 120 s` keyed on id and claim token alone. Then one statement
//!   keyed on the claim token **and** the claimed generation: success
//!   records `pushed_generation`, `pushed_applied` and `pushed_confirmed_at`
//!   (cairn's process clock); a refusal counts an attempt
//!   and makes the row `dead` at 10. A `429` counts nothing and defers the
//!   whole target; no answer counts nothing either (below);
//! - **reconcile** with `getSubjectStatus`: the PDS matching the desired
//!   state, or differing only through a takedown whose ref is not
//!   `CAIRN-*` (logged `pds_foreign_takedown`, never undone), clears
//!   `uncertain_until` (keyed on the read's generation and `uncertain_until`
//!   both unchanged); a difference that is cairn's own bumps the generation
//!   (not a desired-state change: `reconcile_attempts` counts it, the push
//!   attempts restart) and defers the next read `30 s × 2^attempts` (at most
//!   1 h); a read answered with an error counts and defers the same way. At
//!   10 reads the row
//!   is `reconcile_failed`, `uncertain_until` is cleared and nothing is
//!   bumped.
//!
//! **A target that does not answer** (no connection, a timeout, or `502`,
//! `503` or `504` in its place) has refused nothing. The row keeps when that
//! began (`unanswered_since`) and is tried again after as long as it has
//! waited so far, at least 30 s and at most [`UNANSWERED_RETRY_MAX_SECS`],
//! until [`UNANSWERED_LIMIT_SECS`] (a day) have passed; only then is it
//! `dead` (a push) or `reconcile_failed` (a read). Any answer clears it. For
//! the rest of a pass a silent target's other rows are left alone, so one
//! that is down holds up no other target.
//!
//! The claim is then released (keyed on the claim token alone), so a change
//! that arrived during the push is picked up at once.
//!
//! **Timing.** [`Pusher::run`] makes a pass when kicked (an event path calls
//! [`PusherHandle::kick`] after its commit) and every 30 s. A pass works each
//! row at most once, so a failing row is retried once per pass and reaches
//! `dead` after 10 refusals in 10 passes, not 10 back-to-back calls. A `429` upserts the
//! target's row with `GREATEST`, so a concurrent `429` never shortens it.
//!
//! Every stored time here is the database clock except
//! `pushed_confirmed_at`, which the own-takedown rule compares with PDS read
//! send times on cairn's process clock.

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use tokio::sync::Notify;
use url::Url;

use crate::clients::pds::{AdminSubject, PdsAdmin, PushOutcome, StatusOutcome, Takedown};
use crate::clock::Clock;
use crate::outbox::own_takedown::RESTORE_AT_KEY;

/// The claim's lease.
pub const LEASE_SECS: i32 = 60;
/// How long a push that may have been applied waits for its reconcile read.
pub const UNCERTAIN_SECS: i32 = 120;
/// A row is `dead` after this many refused pushes of one generation.
pub const MAX_ATTEMPTS: i32 = 10;
/// A row whose target does not answer is given up on after this long.
pub const UNANSWERED_LIMIT_SECS: i32 = 24 * 60 * 60;
/// The shortest wait between two tries of a row whose target does not answer.
pub const UNANSWERED_RETRY_MIN_SECS: i32 = 30;
/// The longest wait between two tries of a row whose target does not answer.
pub const UNANSWERED_RETRY_MAX_SECS: i32 = 10 * 60;
/// A row is `reconcile_failed` after this many reconcile reads.
pub const MAX_RECONCILE: i32 = 10;
/// A `429` without `ratelimit-reset` defers the target this long.
pub const RATE_LIMIT_DEFAULT_SECS: i32 = 30;
/// A `429` defers the target at most this long, whatever it asks for.
pub const RATE_LIMIT_MAX_SECS: i32 = 60 * 60;
/// The pusher's poll.
pub const POLL: Duration = Duration::from_secs(30);
/// The `metrics` gauge of `dead` rows.
pub const DEAD_GAUGE: &str = "cairn_outbox_dead";
/// The `metrics` gauge of `reconcile_failed` rows.
pub const RECONCILE_FAILED_GAUGE: &str = "cairn_outbox_reconcile_failed";
/// The `metrics` gauge of rows whose target does not answer, still tried.
pub const UNANSWERED_GAUGE: &str = "cairn_outbox_unanswered";

/// A claimed row.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct Claimed {
    /// The row id.
    pub id: i64,
    /// `account`, `record` or `blob`.
    pub kind: String,
    /// The stored target DID (`aud`).
    pub target_did: String,
    /// The stored target URL (where the push goes).
    pub target_url: String,
    /// The subject DID.
    pub did: String,
    /// A record row's URI.
    pub uri: Option<String>,
    /// A blob row's CID.
    pub blob_cid: Option<String>,
    /// A record row's `strongRef` cid.
    pub record_cid: Option<String>,
    /// The ref.
    pub reference: String,
    /// The desired state.
    pub applied: bool,
    /// The claimed generation.
    pub generation: i64,
    /// Reconcile-due (else claimable).
    pub reconcile: bool,
    /// `uncertain_until` as claimed (`None`: `-infinity`, not set).
    pub uncertain_until: Option<DateTime<Utc>>,
    /// The claim token.
    pub token: String,
    /// `pds` or `appview`.
    pub target_kind: String,
    /// The target answers `getSubjectStatus` (`enforcement_target`, true
    /// without a row): a reconcile-due row of one that does not is pushed
    /// again instead.
    pub reconcile_supported: bool,
}

/// Claim one row with work, skipping `skip` (rows this pass already
/// worked) and every row of a target in `silent` (one that did not answer in
/// this pass). `None` when no row has work.
///
/// # Errors
///
/// A database error.
pub async fn claim(
    pool: &PgPool,
    skip: &[i64],
    silent: &[String],
) -> Result<Option<Claimed>, sqlx::Error> {
    sqlx::query_as(
        "WITH now AS (SELECT clock_timestamp() AS t),
         c AS (
             SELECT o.id FROM enforcement_outbox o
             LEFT JOIN enforcement_target et ON et.target_did = o.target_did
             CROSS JOIN now
             WHERE NOT o.dead AND NOT o.restore_frozen AND o.claimed_until < now.t
               AND coalesce(et.rate_limited_until, '-infinity') < now.t
               AND ((o.pushed_generation < o.generation AND o.next_attempt_at < now.t)
                    OR (o.pushed_generation = o.generation
                        AND o.uncertain_until <> '-infinity' AND o.uncertain_until < now.t))
               AND NOT (o.id = ANY($1)) AND NOT (o.target_did = ANY($3))
             ORDER BY o.id
             LIMIT 1
             FOR UPDATE OF o SKIP LOCKED)
         UPDATE enforcement_outbox o
         SET claim_token = gen_random_uuid(),
             claimed_until = (SELECT t FROM now) + $2 * interval '1 second'
         FROM c WHERE o.id = c.id
         RETURNING o.id, o.kind, o.target_did, o.target_url, o.did, o.uri, o.blob_cid,
                   o.record_cid, o.ref AS reference, o.applied, o.generation,
                   o.pushed_generation = o.generation AS reconcile,
                   CASE WHEN isfinite(o.uncertain_until) THEN o.uncertain_until END
                       AS uncertain_until,
                   o.claim_token::text AS token, o.target_kind,
                   coalesce((SELECT et.reconcile_supported FROM enforcement_target et
                             WHERE et.target_did = o.target_did), true)
                       AS reconcile_supported",
    )
    .bind(skip)
    .bind(LEASE_SECS)
    .bind(silent)
    .fetch_optional(pool)
    .await
}

/// Whether a failed `getSubjectStatus` says the target has no such method:
/// `501`, or `404 MethodNotImplemented`.
fn no_status_method(f: &crate::clients::pds::ReadFailure) -> bool {
    use crate::clients::pds::ReadFailure as F;
    match f {
        F::Status(501) => true,
        F::Xrpc { status, error } => {
            *status == 501 || (*status == 404 && error == "MethodNotImplemented")
        }
        _ => false,
    }
}

/// The event id a ref names (`CAIRN-…-<epoch>-<eventId>`).
fn ref_event(reference: &str) -> Option<i64> {
    reference.rsplit('-').next()?.parse().ok()
}

/// Whether a PDS-side ref is cairn's.
pub fn is_cairn_ref(reference: Option<&str>) -> bool {
    reference.is_some_and(|r| r.starts_with("CAIRN-"))
}

/// What one row's work came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Worked {
    /// The push or the read confirmed it.
    Confirmed,
    /// Its target answered, and did not confirm it.
    Unconfirmed,
    /// Its target did not answer.
    Unanswered,
}

impl Worked {
    fn confirmed(rows: u64) -> Self {
        if rows == 1 {
            Self::Confirmed
        } else {
            Self::Unconfirmed
        }
    }
}

/// How long a row's target has not answered, in seconds, as SQL (0 for a
/// row whose last call was answered).
const WAITED: &str = "extract(epoch FROM clock_timestamp()
         - CASE WHEN isfinite(unanswered_since) THEN unanswered_since
                ELSE clock_timestamp() END)";

/// What a pass did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PassReport {
    /// Pushes sent.
    pub pushed: usize,
    /// Pushes confirmed.
    pub confirmed: usize,
    /// Reconcile reads made.
    pub reconciled: usize,
}

/// A handle event paths use to start a pass after their commit.
#[derive(Debug, Clone, Default)]
pub struct PusherHandle {
    kick: Arc<Notify>,
    completed: Arc<Notify>,
}

impl PusherHandle {
    /// A new handle.
    pub fn new() -> Self {
        Self::default()
    }

    /// Start a pass now (a commit wrote rows with work).
    pub fn kick(&self) {
        self.kick.notify_one();
    }

    /// Notified after every pass that confirmed a push or a reconcile read:
    /// the negation release runs then.
    pub fn completed(&self) -> Arc<Notify> {
        self.completed.clone()
    }
}

/// The pusher.
#[derive(Debug)]
pub struct Pusher<P> {
    /// The database.
    pub pool: PgPool,
    /// The PDS admin client.
    pub pds: Arc<P>,
    /// cairn's process clock (`pushed_confirmed_at`).
    pub clock: Arc<dyn Clock>,
    /// The kick and completion signals.
    pub handle: PusherHandle,
}

impl<P: PdsAdmin> Pusher<P> {
    /// Run a pass when kicked and every [`POLL`], forever.
    pub async fn run(self) {
        loop {
            match self.pass().await {
                // One consumer (the negation release): the permit is kept
                // when it is mid-pass.
                Ok(r) if r.confirmed > 0 => self.handle.completed.notify_one(),
                Ok(_) => {}
                Err(e) => tracing::warn!(
                    event = "outbox_pass_failed",
                    error = %crate::error::Error::from(e)
                ),
            }
            let _ = tokio::time::timeout(POLL, self.handle.kick.notified()).await;
        }
    }

    /// One pass: every row with work, each at most once, then the gauges.
    ///
    /// # Errors
    ///
    /// A database error (the claim of the row in hand is released first
    /// where possible).
    pub async fn pass(&self) -> Result<PassReport, sqlx::Error> {
        let mut report = PassReport::default();
        let mut seen = Vec::new();
        let mut silent = Vec::new();
        while let Some(row) = claim(&self.pool, &seen, &silent).await? {
            seen.push(row.id);
            // A target with no `getSubjectStatus` relies on push
            // confirmations: an uncertain push is pushed again.
            let worked = if row.reconcile && row.reconcile_supported {
                report.reconciled += 1;
                self.reconcile(&row).await
            } else {
                report.pushed += 1;
                self.push(&row).await
            };
            let released = self.release(&row).await;
            match worked? {
                Worked::Confirmed => report.confirmed += 1,
                Worked::Unconfirmed => {}
                Worked::Unanswered => silent.push(row.target_did.clone()),
            }
            released?;
        }
        self.gauges().await?;
        Ok(report)
    }

    fn subject(&self, row: &Claimed, record_uri: Option<String>) -> AdminSubject {
        match row.kind.as_str() {
            "account" => AdminSubject::Repo {
                did: row.did.clone(),
            },
            "record" => AdminSubject::Record {
                uri: row.uri.clone().unwrap_or_default(),
                cid: row.record_cid.clone().unwrap_or_default(),
            },
            _ => AdminSubject::Blob {
                did: row.did.clone(),
                cid: row.blob_cid.clone().unwrap_or_default(),
                record_uri,
            },
        }
    }

    /// A blob row's `recordUri`: the subject URI of the event its ref names.
    async fn record_uri(&self, row: &Claimed) -> Result<Option<String>, sqlx::Error> {
        if row.kind != "blob" {
            return Ok(None);
        }
        let Some(id) = ref_event(&row.reference) else {
            return Ok(None);
        };
        Ok(
            sqlx::query_scalar("SELECT subject_uri FROM moderation_event WHERE id = $1")
                .bind(id)
                .fetch_optional(&self.pool)
                .await?
                .flatten(),
        )
    }

    fn host(row: &Claimed) -> Option<Url> {
        Url::parse(&row.target_url).ok()
    }

    /// Push a claimed row.
    async fn push(&self, row: &Claimed) -> Result<Worked, sqlx::Error> {
        let subject = self.subject(row, self.record_uri(row).await?);
        let takedown = Takedown {
            applied: row.applied,
            r#ref: row.applied.then(|| row.reference.clone()),
        };
        let outcome = match Self::host(row) {
            Some(host) => {
                self.pds
                    .update_subject_status(&host, &row.target_did, &subject, &takedown)
                    .await
                    .outcome
            }
            None => PushOutcome::Failure("the stored target URL does not parse".into()),
        };
        match outcome {
            PushOutcome::Success => {
                // A re-push of an uncertain row (its target reads no status)
                // settles the uncertainty too.
                let done = sqlx::query(
                    "UPDATE enforcement_outbox
                     SET pushed_generation = $3, pushed_applied = $4, pushed_confirmed_at = $5,
                         unanswered_since = '-infinity', next_attempt_at = '-infinity',
                         uncertain_until = CASE WHEN $6 THEN '-infinity'::timestamptz
                                                ELSE uncertain_until END
                     WHERE id = $1 AND claim_token = $2::uuid AND generation = $3",
                )
                .bind(row.id)
                .bind(&row.token)
                .bind(row.generation)
                .bind(row.applied)
                .bind(self.clock.now())
                .bind(row.reconcile)
                .execute(&self.pool)
                .await?;
                Ok(Worked::confirmed(done.rows_affected()))
            }
            PushOutcome::RateLimited { reset } => {
                self.rate_limit(&row.target_did, reset).await?;
                self.answered(row).await?;
                Ok(Worked::Unconfirmed)
            }
            PushOutcome::MayHaveApplied(why) => {
                sqlx::query(
                    "UPDATE enforcement_outbox
                     SET uncertain_until = clock_timestamp() + $3 * interval '1 second'
                     WHERE id = $1 AND claim_token = $2::uuid",
                )
                .bind(row.id)
                .bind(&row.token)
                .bind(UNCERTAIN_SECS)
                .execute(&self.pool)
                .await?;
                self.unanswered_push(row, &why).await?;
                Ok(Worked::Unanswered)
            }
            PushOutcome::Unreachable(why) => {
                self.unanswered_push(row, &why).await?;
                Ok(Worked::Unanswered)
            }
            PushOutcome::Failure(why) => {
                self.fail(row, &why).await?;
                Ok(Worked::Unconfirmed)
            }
        }
    }

    /// The row's target answered: it is no longer waited for.
    async fn answered(&self, row: &Claimed) -> Result<(), sqlx::Error> {
        sqlx::query(
            "UPDATE enforcement_outbox
             SET unanswered_since = '-infinity', next_attempt_at = '-infinity'
             WHERE id = $1 AND claim_token = $2::uuid AND unanswered_since <> '-infinity'",
        )
        .bind(row.id)
        .bind(&row.token)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// A push of the claimed generation its target did not answer: tried
    /// again later, `dead` once the target has not answered for a day
    /// (module docs). A miss (a newer generation, or the claim lost) changes
    /// nothing.
    async fn unanswered_push(&self, row: &Claimed, why: &str) -> Result<(), sqlx::Error> {
        let dead: Option<bool> = sqlx::query_scalar(&format!(
            "UPDATE enforcement_outbox SET
                 dead = {WAITED} >= $5,
                 next_attempt_at = clock_timestamp()
                     + least($4, greatest($6, {WAITED})) * interval '1 second',
                 unanswered_since = CASE WHEN isfinite(unanswered_since) THEN unanswered_since
                                         ELSE clock_timestamp() END
             WHERE id = $1 AND claim_token = $2::uuid AND generation = $3
             RETURNING dead"
        ))
        .bind(row.id)
        .bind(&row.token)
        .bind(row.generation)
        .bind(UNANSWERED_RETRY_MAX_SECS)
        .bind(UNANSWERED_LIMIT_SECS)
        .bind(UNANSWERED_RETRY_MIN_SECS)
        .fetch_optional(&self.pool)
        .await?;
        tracing::warn!(
            event = "outbox_push_unanswered",
            row = row.id,
            target = %row.target_did,
            error = why
        );
        if dead == Some(true) {
            tracing::error!(event = "outbox_dead", row = row.id, target = %row.target_did);
        }
        Ok(())
    }

    /// A reconcile read its target did not answer: read again later,
    /// `reconcile_failed` once the target has not answered for a day.
    async fn unanswered_read(&self, row: &Claimed) -> Result<(), sqlx::Error> {
        let failed: Option<bool> = sqlx::query_scalar(&format!(
            "UPDATE enforcement_outbox SET
                 reconcile_failed = {WAITED} >= $5,
                 uncertain_until = CASE
                     WHEN {WAITED} >= $5 THEN '-infinity'
                     ELSE clock_timestamp()
                          + least($4, greatest($6, {WAITED})) * interval '1 second'
                 END,
                 unanswered_since = CASE WHEN isfinite(unanswered_since) THEN unanswered_since
                                         ELSE clock_timestamp() END
             WHERE id = $1 AND claim_token = $2::uuid AND generation = $3
             RETURNING reconcile_failed"
        ))
        .bind(row.id)
        .bind(&row.token)
        .bind(row.generation)
        .bind(UNANSWERED_RETRY_MAX_SECS)
        .bind(UNANSWERED_LIMIT_SECS)
        .bind(UNANSWERED_RETRY_MIN_SECS)
        .fetch_optional(&self.pool)
        .await?;
        tracing::warn!(
            event = "outbox_reconcile_unanswered",
            row = row.id,
            target = %row.target_did
        );
        if failed == Some(true) {
            tracing::error!(
                event = "outbox_reconcile_failed",
                row = row.id,
                target = %row.target_did
            );
        }
        Ok(())
    }

    /// Count a refused push of the claimed generation (`dead` at 10). A miss
    /// (a newer generation, or the claim lost) changes nothing.
    async fn fail(&self, row: &Claimed, why: &str) -> Result<(), sqlx::Error> {
        let dead: Option<bool> = sqlx::query_scalar(
            "UPDATE enforcement_outbox
             SET attempts = attempts + 1, dead = attempts + 1 >= $4,
                 unanswered_since = '-infinity', next_attempt_at = '-infinity'
             WHERE id = $1 AND claim_token = $2::uuid AND generation = $3
             RETURNING dead",
        )
        .bind(row.id)
        .bind(&row.token)
        .bind(row.generation)
        .bind(MAX_ATTEMPTS)
        .fetch_optional(&self.pool)
        .await?;
        tracing::warn!(event = "outbox_push_failed", row = row.id, error = why);
        if dead == Some(true) {
            tracing::error!(event = "outbox_dead", row = row.id, target = %row.target_did);
        }
        Ok(())
    }

    /// The target's `enforcement_target` row: `rate_limited_until` raised to
    /// `reset` (or 30 s from now), at most an hour from now, never lowered.
    async fn rate_limit(
        &self,
        target_did: &str,
        reset: Option<DateTime<Utc>>,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO enforcement_target (target_did, rate_limited_until)
             VALUES ($1, least(coalesce($2, clock_timestamp() + $3 * interval '1 second'),
                               clock_timestamp() + $4 * interval '1 second'))
             ON CONFLICT (target_did) DO UPDATE SET rate_limited_until =
                 GREATEST(enforcement_target.rate_limited_until, EXCLUDED.rate_limited_until)",
        )
        .bind(target_did)
        .bind(reset)
        .bind(RATE_LIMIT_DEFAULT_SECS)
        .bind(RATE_LIMIT_MAX_SECS)
        .execute(&self.pool)
        .await?;
        tracing::info!(event = "outbox_rate_limited", target = target_did);
        Ok(())
    }

    /// Reconcile a claimed row.
    async fn reconcile(&self, row: &Claimed) -> Result<Worked, sqlx::Error> {
        let subject = self.subject(row, None);
        let outcome = match Self::host(row) {
            Some(host) => {
                self.pds
                    .get_subject_status(&host, &row.target_did, &subject)
                    .await
                    .outcome
            }
            None => StatusOutcome::Failed(crate::clients::pds::ReadFailure::Parse),
        };
        let found = match outcome {
            StatusOutcome::Status(t) => t,
            StatusOutcome::RateLimited { reset } => {
                self.rate_limit(&row.target_did, reset).await?;
                self.reconcile_miss(row, false).await?;
                return Ok(Worked::Unconfirmed);
            }
            StatusOutcome::Failed(f) if f.is_unanswered() => {
                self.unanswered_read(row).await?;
                return Ok(Worked::Unanswered);
            }
            StatusOutcome::Failed(f) => {
                // An AppView that has no `getSubjectStatus` is marked, and its
                // rows rely on push confirmations from now on.
                if row.target_kind == "appview" && no_status_method(&f) {
                    sqlx::query(
                        "INSERT INTO enforcement_target (target_did, reconcile_supported)
                         VALUES ($1, false)
                         ON CONFLICT (target_did) DO UPDATE SET reconcile_supported = false",
                    )
                    .bind(&row.target_did)
                    .execute(&self.pool)
                    .await?;
                    tracing::info!(event = "outbox_reconcile_unsupported", target = %row.target_did);
                }
                self.reconcile_miss(row, false).await?;
                return Ok(Worked::Unconfirmed);
            }
        };
        let own = found.applied && is_cairn_ref(found.r#ref.as_deref());
        let foreign = found.applied && !own;
        let mismatch = (row.applied && !found.applied) || (!row.applied && own);
        if mismatch {
            self.reconcile_miss(row, true).await?;
            return Ok(Worked::Unconfirmed);
        }
        if foreign && !row.applied {
            tracing::info!(event = "pds_foreign_takedown", row = row.id, target = %row.target_did);
        }
        let done = sqlx::query(
            "UPDATE enforcement_outbox
             SET pushed_applied = $5, pushed_confirmed_at = $6, uncertain_until = '-infinity',
                 unanswered_since = '-infinity', next_attempt_at = '-infinity'
             WHERE id = $1 AND claim_token = $2::uuid AND generation = $3
               AND uncertain_until = coalesce($4, '-infinity'::timestamptz)",
        )
        .bind(row.id)
        .bind(&row.token)
        .bind(row.generation)
        .bind(row.uncertain_until)
        .bind(own)
        .bind(self.clock.now())
        .execute(&self.pool)
        .await?;
        Ok(Worked::confirmed(done.rows_affected()))
    }

    /// A reconcile read answered with an error, or that found cairn's own difference
    /// (`bump`): one more `reconcile_attempts`, the next read deferred
    /// `30 s × 2^attempts` (at most 1 h), a mismatch re-pushed under a new
    /// generation; at 10, `reconcile_failed` with `uncertain_until` cleared
    /// and no bump. Conditional on the claimed generation.
    async fn reconcile_miss(&self, row: &Claimed, bump: bool) -> Result<(), sqlx::Error> {
        let failed: Option<bool> = sqlx::query_scalar(
            "UPDATE enforcement_outbox SET
                 reconcile_attempts = reconcile_attempts + 1,
                 reconcile_failed = reconcile_attempts + 1 >= $4,
                 unanswered_since = '-infinity', next_attempt_at = '-infinity',
                 generation = CASE WHEN $5 AND reconcile_attempts + 1 < $4
                                   THEN generation + 1 ELSE generation END,
                 attempts = CASE WHEN $5 AND reconcile_attempts + 1 < $4
                                 THEN 0 ELSE attempts END,
                 uncertain_until = CASE
                     WHEN reconcile_attempts + 1 >= $4 THEN '-infinity'
                     ELSE clock_timestamp()
                          + least(3600, 30 * power(2, reconcile_attempts)) * interval '1 second'
                 END
             WHERE id = $1 AND claim_token = $2::uuid AND generation = $3
             RETURNING reconcile_failed",
        )
        .bind(row.id)
        .bind(&row.token)
        .bind(row.generation)
        .bind(MAX_RECONCILE)
        .bind(bump)
        .fetch_optional(&self.pool)
        .await?;
        if failed == Some(true) {
            tracing::error!(
                event = "outbox_reconcile_failed",
                row = row.id,
                target = %row.target_did
            );
        }
        Ok(())
    }

    /// Release the claim (keyed on the token alone).
    async fn release(&self, row: &Claimed) -> Result<(), sqlx::Error> {
        sqlx::query(
            "UPDATE enforcement_outbox SET claim_token = NULL, claimed_until = '-infinity'
             WHERE id = $1 AND claim_token = $2::uuid",
        )
        .bind(row.id)
        .bind(&row.token)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// The `dead`, `reconcile_failed` and unanswered gauges.
    async fn gauges(&self) -> Result<(), sqlx::Error> {
        let (dead, failed, unanswered): (i64, i64, i64) = sqlx::query_as(
            "SELECT count(*) FILTER (WHERE dead), count(*) FILTER (WHERE reconcile_failed),
                    count(*) FILTER (WHERE unanswered_since <> '-infinity'
                                     AND NOT dead AND NOT reconcile_failed)
             FROM enforcement_outbox",
        )
        .fetch_one(&self.pool)
        .await?;
        #[allow(clippy::cast_precision_loss)]
        {
            metrics::gauge!(DEAD_GAUGE).set(dead as f64);
            metrics::gauge!(RECONCILE_FAILED_GAUGE).set(failed as f64);
            metrics::gauge!(UNANSWERED_GAUGE).set(unanswered as f64);
        }
        Ok(())
    }
}

/// What `cairn admin retry <row>` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Retry {
    /// Retried: `dead` and `reconcile_failed` cleared with their counters;
    /// a `reconcile_failed` row made reconcile-due.
    Retried,
    /// No such row.
    NotFound,
    /// Neither `dead` nor `reconcile_failed`: nothing to retry.
    NotFailed,
    /// `restore_frozen`: `cairn admin unfreeze` releases it.
    Frozen,
    /// Desired `applied = false` within the 7-day restore window, without
    /// `--force`: pushing or reconciling it could lift a takedown the
    /// restore lost.
    RestoreWindow,
}

/// The rows `retry` may touch, as SQL over `enforcement_outbox`, with `$2`
/// the `--force` flag and `$3` the `restore_at` key.
const RETRYABLE: &str = "(dead OR reconcile_failed) AND NOT restore_frozen
     AND (applied OR $2 OR NOT EXISTS (
         SELECT 1 FROM service_state
         WHERE key = $3 AND jsonb_typeof(value) = 'string'
           AND (value #>> '{}')::timestamptz + interval '7 days' > clock_timestamp()))";

/// The retry's one statement.
const RETRY_SET: &str = "dead = false, attempts = 0, next_attempt_at = '-infinity',
     reconcile_failed = false, reconcile_attempts = 0, reconcile_next_at = '-infinity',
     unanswered_since = '-infinity',
     uncertain_until = CASE WHEN reconcile_failed THEN clock_timestamp()
                            ELSE uncertain_until END";

fn log_retry(id: i64, forced: bool) {
    tracing::info!(event = "outbox_retry", row = id, forced);
}

/// `cairn admin retry <row>`, in one
/// statement; logs `outbox_retry`.
///
/// # Errors
///
/// A database error.
pub async fn retry_row(pool: &PgPool, id: i64, force: bool) -> Result<Retry, sqlx::Error> {
    let done: Option<i64> = sqlx::query_scalar(&format!(
        "UPDATE enforcement_outbox SET {RETRY_SET} WHERE id = $1 AND {RETRYABLE} RETURNING id"
    ))
    .bind(id)
    .bind(force)
    .bind(RESTORE_AT_KEY)
    .fetch_optional(pool)
    .await?;
    if done.is_some() {
        log_retry(id, force);
        return Ok(Retry::Retried);
    }
    let row: Option<(bool, bool, bool)> = sqlx::query_as(
        "SELECT dead OR reconcile_failed, restore_frozen, applied
         FROM enforcement_outbox WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?;
    Ok(match row {
        None => Retry::NotFound,
        Some((false, _, _)) => Retry::NotFailed,
        Some((true, true, _)) => Retry::Frozen,
        Some((true, false, _)) => Retry::RestoreWindow,
    })
}

/// What `cairn admin retry --target <did>` did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TargetRetry {
    /// The rows retried.
    pub retried: Vec<i64>,
    /// Failed rows refused as `restore_frozen`.
    pub frozen: usize,
    /// Failed rows refused inside the restore window (no `--force`).
    pub restore_window: usize,
}

/// `cairn admin retry --target <did>`: every failed row of the target, as
/// [`retry_row`] would (`force` passed on to each); logs `outbox_retry` per
/// row.
///
/// # Errors
///
/// A database error.
pub async fn retry_target(
    pool: &PgPool,
    target_did: &str,
    force: bool,
) -> Result<TargetRetry, sqlx::Error> {
    let retried: Vec<i64> = sqlx::query_scalar(&format!(
        "UPDATE enforcement_outbox SET {RETRY_SET}
         WHERE target_did = $1 AND {RETRYABLE} RETURNING id"
    ))
    .bind(target_did)
    .bind(force)
    .bind(RESTORE_AT_KEY)
    .fetch_all(pool)
    .await?;
    for id in &retried {
        log_retry(*id, force);
    }
    let (frozen, restore_window): (i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE restore_frozen), count(*) FILTER (WHERE NOT restore_frozen)
         FROM enforcement_outbox WHERE target_did = $1 AND (dead OR reconcile_failed)",
    )
    .bind(target_did)
    .fetch_one(pool)
    .await?;
    let mut retried = retried;
    retried.sort_unstable();
    Ok(TargetRetry {
        retried,
        frozen: usize::try_from(frozen).unwrap_or(0),
        restore_window: usize::try_from(restore_window).unwrap_or(0),
    })
}

#[cfg(test)]
mod tests;
