//! The scheduler, ported from
//! Ozone's `ScheduledActionProcessor`: its own worker, in every mode, held
//! with the timed reverser after a restore.
//!
//! **The tick.** Once a minute, aligned to the database clock's
//! minute, the next pass scheduled when one ends (passes never overlap). A
//! pass ([`Scheduler::pass`]): nothing while `timed_reversals_held_after_
//! restore` is set (no source read, no write); after waiting at most 30
//! s for the timed reverser's pass of the same minute ([`Scheduler::run`]),
//! one `SELECT clock_timestamp()` read `T`, the pending rows due at `T`
//! (bound into the select, by id), the randomized gate drawn for each
//! randomized row up front ([`gate`]), then the rest fired one at a time in
//! id order.
//!
//! **Firing one row.** Pre-checks, unlocked, in order: the labels
//! hold (it stops the whole pass); the row still `pending` (else skip);
//! the account taken down (then the takedown checks run under the event
//! locks at once: a row whose account is still taken down fails "Account is
//! already taken down"; one reversed in between goes on); protected tags as
//! Ozone's daemon evaluates them (the row's creator, as an admin). There is
//! no scope step: the subject is an account, a public
//! subject, admitted in every mode, member or not. Then the fire
//! itself is the ordinary account takedown, [`crate::intake::Intake::emit`]
//! with [`EmitOptions::scheduled`]: the PDS target (`503
//! PdsResolutionUnavailable` leaves it pending), the capture before a
//! takedown with every E5 call on the background class and an `emitEvent`
//! account takedown's budget, started when the capture starts, and the event
//! transaction, which takes the row `FOR UPDATE` after the chain-tip lock,
//! re-checks it under the lock and marks it `executed` with the takedown.
//! The scheduler acts as the service: `created_by` is the row's, no
//! role is checked.
//!
//! **Failure and deferral.** A refusal marks the row `failed`
//! in its own short transaction ([`crate::model::scheduled::mark_failed`]);
//! an unexpected error stores "Unknown error" and logs
//! `scheduled_action_failed`. The labels hold, PDS resolution unavailable, a database connection loss, a serialization
//! failure, deadlock or held `NOWAIT` row (SQLSTATE `40001`, `40P01`,
//! `55P03`, carried out of
//! [`crate::intake::Intake::emit`] as [`XrpcError::retryable`]) and a due
//! test that fails at the after-lock clock read leave the row `pending`, logged
//! `scheduled_action_deferred` at most once per row per hour; the first
//! deferral's pass time and the latest reason are kept in memory
//! ([`deferral`]) for the scheduled-actions screen, never stored.
//!
//! **The email.** After the takedown commits, a row
//! whose `emailSubject` and `emailContent` are both non-empty is sent
//! through the route's send path ([`EmitRoute::mailer`]) with the
//! scheduler's slot wait ([`SCHEDULER_WAIT`]), in no transaction; then its
//! `modEventEmail` is written in its own transaction through the common
//! event path ([`EmitOptions::scheduled`] on the email: no second send, no
//! scope step, no auto-tagger), with the row's `created_by` and `modTool`
//! and Ozone's comment ([`EMAIL_DELIVERED`], [`EMAIL_FAILED`]). The send
//! runs inside the pass, so later due rows wait behind it, as in Ozone. A
//! failed email transaction logs `scheduled_action_email_lost`, and
//! `email_sent_unrecorded` when the email was delivered.
//!
//! The takedown's transaction marks the email due (`email_due`), and the
//! mark is cleared with the send's intent row, just before the send. An
//! email whose turn never came (cairn stopped in between) is therefore sent
//! by the next pass (`Scheduler::send_waiting_emails`), unless the
//! takedown no longer stands; one that may have been sent never is again.
//!
//! **One clock.** `T` and every stamp are database clock reads; the
//! process clock only paces (the 30 s reverser wait, the hourly log).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::auth::roles::Role;
use crate::clients::pds::RecordSource;
use crate::communication::send::{EmailRequest, NotDelivered, Outcome, SCHEDULER_WAIT, Sent};
use crate::error::XrpcError;
use crate::intake::AuthorResolver;
use crate::intake::emit::{EmitOptions, Landed, OutsideCalls, RetryBudget};
use crate::model::events::{Event, EventType, is_already_taken_down};
use crate::model::scheduled::{self, COLUMNS, NOT_DUE, NOT_PENDING, Row, UNKNOWN_ERROR};
use crate::model::scope::MembershipSource;
use crate::model::snapshot::chain::{AppviewSource, IndexSource};
use crate::model::snapshot::e5::RequestBudget;
use crate::model::subject::Subject;
use crate::outbox::restore;
use crate::outbox::rows::TargetResolver;
use crate::outside::intent::{self, Kind, NewIntent, Outcome as Settle, Settled, Settlement};
use crate::workers::reverser::{next_minute, timed_hold};
use crate::xrpc::emit_event::EmitRoute;

/// The longest wait for the timed reverser's pass of the same minute.
pub const REVERSER_WAIT: Duration = Duration::from_secs(30);
/// A deferred row is logged at most this often.
pub const DEFERRAL_LOG_EVERY: Duration = Duration::from_secs(3600);
/// A window row with no `executeUntil` closes this long after
/// `executeAfter` (Ozone's).
pub const DEFAULT_WINDOW: chrono::TimeDelta = chrono::TimeDelta::seconds(30);

/// Whether a fire runs the `acknowledgeAccountSubjects` cascade its schedule
/// asks for. Off: every open record of the account costs a few statements
/// while the chain tip is held, which every other event waits for, and
/// nobody is there to see it. The flag is stored either way.
pub const FIRE_CASCADES: bool = false;

/// The fail message for a taken-down account (Ozone's).
pub const ALREADY_TAKEN_DOWN: &str = "Account is already taken down";
/// The labeler-key refusals the retry list gains: a
/// fire refused with one of these leaves the row `pending`.
pub const KEY_RETRYABLE: [&str; 3] = [
    "LabelerRotating",
    "LabelerKeyUnavailable",
    "LabelerKeyMismatch",
];

/// Ozone's gate for a randomized row at `t`, with `draw` uniform in
/// `[0, 1)`: `until` is `execute_until`, or `execute_after + 30 s`; before
/// `execute_after` never; at or after `until` always; between, with
/// probability `0.1 · p`, `p` the share of the window passed.
pub fn gate(
    t: DateTime<Utc>,
    execute_after: DateTime<Utc>,
    execute_until: Option<DateTime<Utc>>,
    draw: f64,
) -> bool {
    let until = execute_until.unwrap_or(execute_after + DEFAULT_WINDOW);
    if t < execute_after {
        return false;
    }
    if t >= until {
        return true;
    }
    let span = (until - execute_after).num_milliseconds();
    let p = if span <= 0 {
        1.0
    } else {
        #[allow(clippy::cast_precision_loss)]
        let p = (t - execute_after).num_milliseconds() as f64 / span as f64;
        p.min(1.0)
    };
    // Ozone skips when `random() > p * 0.1`.
    draw <= p * 0.1
}

/// One uniform draw in `[0, 1)` from the operating system's generator.
pub fn draw() -> f64 {
    let b = proto_blue::crypto::random_bytes(8);
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[..8]);
    #[allow(clippy::cast_precision_loss)]
    let x = (u64::from_le_bytes(a) >> 11) as f64;
    #[allow(clippy::cast_precision_loss)]
    let scale = (1u64 << 53) as f64;
    x / scale
}

/// A deferred row, in memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deferral {
    /// The pass time `T` of the first deferral (a database clock read).
    pub since: DateTime<Utc>,
    /// The latest reason.
    pub reason: String,
}

#[derive(Debug)]
struct Entry {
    deferral: Deferral,
    logged: Instant,
}

/// A row's key in the registry: its database's name and its id.
type Key = (String, i64);

/// The deferrals of this process's scheduler (one instance per database),
/// by database and row id.
fn registry() -> &'static Mutex<HashMap<Key, Entry>> {
    static R: OnceLock<Mutex<HashMap<Key, Entry>>> = OnceLock::new();
    R.get_or_init(|| Mutex::new(HashMap::new()))
}

fn key(pool: &PgPool, id: i64) -> Key {
    (
        pool.connect_options()
            .get_database()
            .unwrap_or_default()
            .to_owned(),
        id,
    )
}

/// The scheduler's deferral of row `id` in `pool`'s database, if it is
/// deferred now (the screen's "deferred since").
pub fn deferral(pool: &PgPool, id: i64) -> Option<Deferral> {
    registry()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&key(pool, id))
        .map(|e| e.deferral.clone())
}

/// Note a deferral of `id` at pass time `t`; returns whether to log it (the
/// first time, then at most once an hour).
fn note_deferral(pool: &PgPool, id: i64, t: DateTime<Utc>, reason: &str) -> bool {
    let mut r = registry().lock().unwrap_or_else(PoisonError::into_inner);
    let now = Instant::now();
    let id = key(pool, id);
    match r.get_mut(&id) {
        Some(e) => {
            reason.clone_into(&mut e.deferral.reason);
            if now.duration_since(e.logged) >= DEFERRAL_LOG_EVERY {
                e.logged = now;
                true
            } else {
                false
            }
        }
        None => {
            r.insert(
                id,
                Entry {
                    deferral: Deferral {
                        since: t,
                        reason: reason.to_owned(),
                    },
                    logged: now,
                },
            );
            true
        }
    }
}

fn clear_deferral(pool: &PgPool, id: i64) {
    registry()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(&key(pool, id));
}

/// The scheduler's email comment when delivered (Ozone's `join('.')`).
pub const EMAIL_DELIVERED: &str = "Communication attached to scheduled action.";
/// The same when not delivered.
pub const EMAIL_FAILED: &str = "Communication attached to scheduled action.Email delivery failed";

/// A fired row's email.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FiredEmail {
    /// The row's labeler: its email event's case space.
    pub labeler_id: i64,
    /// The `scheduled_action` row.
    pub row_id: i64,
    /// The fired takedown's event id.
    pub event_id: i64,
    /// The account.
    pub did: String,
    /// The row's creator (the email event's `created_by`).
    pub created_by: String,
    /// `emailSubject`.
    pub subject: String,
    /// `emailContent`.
    pub content: String,
    /// The row's `modTool` bytes.
    pub mod_tool: Option<Vec<u8>>,
}

impl FiredEmail {
    /// The email of `row`, fired as event `event_id`.
    fn of(row: &Row, event_id: i64) -> Self {
        let action = row.takedown();
        Self {
            labeler_id: row.labeler_id,
            row_id: row.id,
            event_id,
            did: row.did.clone(),
            created_by: row.created_by.clone(),
            subject: action.email_subject.unwrap_or_default(),
            content: action.email_content.unwrap_or_default(),
            mod_tool: row.mod_tool.clone(),
        }
    }
}

/// What a pass did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PassReport {
    /// The timed hold was set: nothing ran.
    pub held: bool,
    /// The labels hold stopped the pass.
    pub stopped: bool,
    /// The pass time `T`.
    pub at: Option<DateTime<Utc>>,
    /// Rows due at `T`.
    pub due: usize,
    /// Rows the randomized gate held back.
    pub gated: usize,
    /// Rows fired, with their takedown ids.
    pub fired: Vec<(i64, i64)>,
    /// Rows failed, with their reasons.
    pub failed: Vec<(i64, String)>,
    /// Rows skipped (no longer pending).
    pub skipped: Vec<i64>,
    /// Rows left pending, with their reasons.
    pub deferred: Vec<(i64, String)>,
}

/// One row's outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Fire {
    Fired(i64),
    Failed(String),
    Skipped,
    Deferred(String),
    Stop(String),
}

/// The scheduler.
pub struct Scheduler<M, I, R, A, D> {
    /// The event path: the intake, both labelers, E5 on the background
    /// class, the pusher.
    pub route: EmitRoute<M, I, R, A, D>,
    /// The randomized gate's source (tests fix it).
    pub draw: fn() -> f64,
    /// E5 for the fire's capture: every call on the background reserve,
    /// never waiting ([`crate::clients::prism::CallClass::BackgroundNow`]).
    pub background: Arc<I>,
    /// Whether a fire cascades ([`FIRE_CASCADES`]).
    pub cascade: bool,
}

impl<M, I, R, A, D> Clone for Scheduler<M, I, R, A, D> {
    fn clone(&self) -> Self {
        Self {
            route: self.route.clone(),
            draw: self.draw,
            background: self.background.clone(),
            cascade: self.cascade,
        }
    }
}

impl<M, I, R, A, D> Scheduler<M, I, R, A, D>
where
    M: MembershipSource + 'static,
    I: IndexSource + 'static,
    R: RecordSource + 'static,
    A: AppviewSource + 'static,
    D: AuthorResolver + TargetResolver + 'static,
{
    /// A scheduler over `route` (its send path sends the rows' emails), with
    /// the system draw and the route's background E5.
    pub fn new(route: EmitRoute<M, I, R, A, D>) -> Self {
        Self {
            background: route.background.clone(),
            route,
            draw,
            cascade: FIRE_CASCADES,
        }
    }

    /// The same with `background` as the capture's E5 (`cairn serve` gives
    /// it the never-waiting class).
    #[must_use]
    pub fn with_background(mut self, background: Arc<I>) -> Self {
        self.background = background;
        self
    }

    fn pool(&self) -> &PgPool {
        &self.route.intake.pool
    }

    fn stop(&self) -> &crate::outside::Stop {
        &self.route.app.stop
    }

    /// One pass (module docs), without the reverser wait.
    ///
    /// # Errors
    ///
    /// A database error reading the hold, the clock or the due rows; one
    /// row's failure is handled and listed.
    pub async fn pass(&self) -> Result<PassReport, sqlx::Error> {
        let mut report = PassReport::default();
        if timed_hold(self.pool()).await? {
            report.held = true;
            return Ok(report);
        }
        let t: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(self.pool())
            .await?;
        report.at = Some(t);
        self.send_waiting_emails().await?;
        let due: Vec<Row> = sqlx::query_as(&format!(
            "SELECT {COLUMNS} FROM scheduled_action
             WHERE status = 'pending' AND (execute_at <= $1 OR execute_after <= $1)
             ORDER BY id"
        ))
        .bind(t)
        .fetch_all(self.pool())
        .await?;
        report.due = due.len();
        // The gates, all up front, one draw per row per pass.
        let rows: Vec<Row> = due
            .into_iter()
            .filter(|r| match (r.randomize_execution, r.execute_after) {
                (true, Some(after)) => gate(t, after, r.execute_until, (self.draw)()),
                _ => true,
            })
            .collect();
        report.gated = report.due - rows.len();
        for row in &rows {
            #[cfg(feature = "stubs")]
            pause_point().await;
            // Once the stop has begun no fire starts: the row stays pending
            // for the next start.
            if self.stop().is_stopping() {
                break;
            }
            // The fire (its takedown, then the row's email send and email
            // event) as one unit on the stop's tracker: aborting the
            // scheduler does not cancel it, and the stop waits for it.
            let unit = {
                let me = self.clone();
                let row = row.clone();
                self.stop().spawn(async move { me.fire(&row).await })
            };
            let outcome = match unit.await {
                Ok(f) => f,
                Err(e) => {
                    tracing::error!(event = "scheduled_action_failed", id = row.id, error = %e);
                    Fire::Deferred("the fire did not finish".to_owned())
                }
            };
            let pool = self.pool();
            match outcome {
                Fire::Fired(event_id) => {
                    clear_deferral(pool, row.id);
                    tracing::info!(event = "scheduled_action_executed", id = row.id, did = %row.did, event_id);
                    report.fired.push((row.id, event_id));
                }
                Fire::Failed(reason) => {
                    clear_deferral(pool, row.id);
                    match scheduled::mark_failed(pool, row.id, &reason).await {
                        Ok(_) => {
                            tracing::info!(event = "scheduled_action_marked_failed", id = row.id, did = %row.did, reason = %reason);
                        }
                        Err(e) => {
                            tracing::warn!(event = "scheduled_action_deferred", id = row.id, reason = "failure mark", error = %e);
                        }
                    }
                    report.failed.push((row.id, reason));
                }
                Fire::Skipped => {
                    clear_deferral(pool, row.id);
                    report.skipped.push(row.id);
                }
                Fire::Deferred(reason) => {
                    if note_deferral(pool, row.id, t, &reason) {
                        tracing::warn!(event = "scheduled_action_deferred", id = row.id, did = %row.did, reason = %reason);
                    }
                    report.deferred.push((row.id, reason));
                }
                Fire::Stop(reason) => {
                    if note_deferral(pool, row.id, t, &reason) {
                        tracing::warn!(event = "scheduled_action_deferred", id = row.id, did = %row.did, reason = %reason);
                    }
                    report.deferred.push((row.id, reason));
                    report.stopped = true;
                    break;
                }
            }
        }
        Ok(report)
    }

    /// Fire `row`.
    async fn fire(&self, row: &Row) -> Fire {
        match self.try_fire(row).await {
            Ok(f) => f,
            Err(e) => {
                if let Some(reason) = e.retryable().or_else(|| e.unavailable_reason()) {
                    return Fire::Deferred(reason.to_owned());
                }
                tracing::error!(event = "scheduled_action_failed", id = row.id, error = %e);
                if self.database_reachable().await {
                    Fire::Failed(UNKNOWN_ERROR.to_owned())
                } else {
                    Fire::Deferred("the database is unavailable".to_owned())
                }
            }
        }
    }

    async fn database_reachable(&self) -> bool {
        matches!(
            tokio::time::timeout(
                Duration::from_secs(5),
                sqlx::query_scalar::<_, i32>("SELECT 1").fetch_one(self.pool()),
            )
            .await,
            Ok(Ok(1))
        )
    }

    async fn try_fire(&self, row: &Row) -> Result<Fire, crate::error::Error> {
        let pool = self.pool();
        let Ok(subject) = Subject::account(&row.did) else {
            return Ok(Fire::Failed(UNKNOWN_ERROR.to_owned()));
        };
        // 1. The labels hold: stop the pass.
        {
            let mut c = pool.acquire().await?;
            if restore::labels_held(&mut c).await? {
                return Ok(Fire::Stop("labels are held after a restore".to_owned()));
            }
        }
        // 2. Still pending.
        let status: Option<String> =
            sqlx::query_scalar("SELECT status FROM scheduled_action WHERE id = $1")
                .bind(row.id)
                .fetch_optional(pool)
                .await?;
        if status.as_deref() != Some("pending") {
            return Ok(Fire::Skipped);
        }
        // 3. Taken down (in the row's labeler): confirm under
        // the event locks at once.
        let taken: bool = sqlx::query_scalar(&format!(
            "SELECT coalesce((SELECT takendown FROM moderation_subject_status
                                  WHERE did = $1 AND {} AND labeler_id = $2), false)",
            crate::model::subject::sql::account_status_sql("")
        ))
        .bind(&row.did)
        .bind(row.labeler_id)
        .fetch_one(pool)
        .await?;
        // Reversed in between (`None`): go on from pre-check 4.
        if taken && let Some(f) = self.confirm_taken_down(row).await? {
            return Ok(f);
        }
        // 4. Protected tags, as the daemon: the creator, as an admin.
        {
            let mut c = pool.acquire().await?;
            let service = self.route.intake.config.service.did.as_str();
            let tags =
                crate::model::settings::protected_tags(&mut c, row.labeler_id, service).await?;
            if !tags.is_empty() {
                let subject_tags: Option<Vec<String>> = sqlx::query_scalar(&format!(
                    "SELECT tags FROM moderation_subject_status
                     WHERE did = $1 AND {} AND labeler_id = $2",
                    crate::model::subject::sql::account_status_sql("")
                ))
                .bind(&row.did)
                .bind(row.labeler_id)
                .fetch_optional(&mut *c)
                .await?;
                if let Err(e) = crate::model::protected_tags::assert_protected_action(
                    &tags,
                    &subject_tags.unwrap_or_default(),
                    Role::Admin,
                    &row.created_by,
                ) {
                    return Ok(Fire::Failed(message(&e)));
                }
            }
        }
        // 5. No scope step: an account is a public subject. Then the
        // fire: the ordinary account takedown.
        let action = row.takedown();
        let mut ev = action.takedown_event(subject, &row.created_by);
        // The row's labeler acts: its case space and its
        // identities' labels.
        ev.labeler_id = row.labeler_id;
        let opts = EmitOptions {
            outside: OutsideCalls {
                stop: self.stop().clone(),
                ..Default::default()
            },
            umbrae_evidence: None,
            labelers: &self.route.app.labelers,
            deadline: RequestBudget::start().deadline(),
            interactive_first: 0,
            background: &*self.background,
            cascade: self.cascade,
            caller: None,
            scheduled: Some(row.id),
            // The fire is a takedown; its email, when the row has one, is
            // the hook's after the commit.
            mailer: None,
            audience: None,
        };
        match self.route.intake.emit(&ev, &opts).await {
            Ok(emitted) => {
                if emitted.outbox_changed
                    && let Some(p) = &self.route.pusher
                {
                    p.kick();
                }
                if action.has_email() {
                    self.send_email(&FiredEmail::of(row, emitted.event_id))
                        .await;
                }
                Ok(Fire::Fired(emitted.event_id))
            }
            Err(e) => Ok(self.refused(&e).await),
        }
    }

    /// The emails still due from an earlier pass (module docs), oldest
    /// first, each as one unit on the stop's tracker.
    ///
    /// # Errors
    ///
    /// A database error reading them or their takedowns.
    async fn send_waiting_emails(&self) -> Result<(), sqlx::Error> {
        let rows: Vec<Row> = sqlx::query_as(&format!(
            "SELECT {COLUMNS} FROM scheduled_action
             WHERE email_due AND status = 'executed' ORDER BY id"
        ))
        .fetch_all(self.pool())
        .await?;
        for row in rows {
            if self.stop().is_stopping() {
                break;
            }
            let stands: bool = sqlx::query_scalar(&format!(
                "SELECT coalesce((SELECT takendown FROM moderation_subject_status
                                  WHERE did = $1 AND {} AND labeler_id = $2), false)",
                crate::model::subject::sql::account_status_sql("")
            ))
            .bind(&row.did)
            .bind(row.labeler_id)
            .fetch_one(self.pool())
            .await?;
            if !stands || !row.takedown().has_email() {
                sqlx::query("UPDATE scheduled_action SET email_due = false WHERE id = $1")
                    .bind(row.id)
                    .execute(self.pool())
                    .await?;
                tracing::info!(event = "scheduled_action_email_dropped", id = row.id, did = %row.did);
                continue;
            }
            let email = FiredEmail::of(&row, row.execution_event_id.unwrap_or_default());
            tracing::info!(event = "scheduled_action_email_resumed", id = row.id, did = %row.did);
            let me = self.clone();
            let unit = self
                .stop()
                .spawn(async move { me.send_email(&email).await });
            if let Err(e) = unit.await {
                tracing::error!(event = "scheduled_action_email_lost", id = row.id, error = %e);
            }
        }
        Ok(())
    }

    /// Take the row's email: no longer due, and with a send path its intent
    /// row (no host yet: the send resolves it), in one transaction. `None`
    /// when it was not due; else the intent row's id, if one was written.
    async fn take_email(&self, email: &FiredEmail) -> Result<Option<Option<i64>>, sqlx::Error> {
        let mut tx = crate::db::begin(self.pool()).await?;
        let due = sqlx::query(
            "UPDATE scheduled_action SET email_due = false WHERE id = $1 AND email_due",
        )
        .bind(email.row_id)
        .execute(&mut *tx)
        .await?
        .rows_affected()
            == 1;
        if !due {
            tx.rollback().await?;
            return Ok(None);
        }
        let id = if self.route.mailer.is_some() {
            let row = NewIntent {
                kind: Kind::Email,
                labeler_id: email.labeler_id,
                subject_did: &email.did,
                subject_uri: None,
                host: None,
                created_by: &email.created_by,
            };
            Some(intent::insert_in(&mut tx, self.stop().serve_id(), &row).await?)
        } else {
            None
        };
        tx.commit().await?;
        Ok(Some(id))
    }

    /// A fired row's email: the send, outside every
    /// transaction, then its `modEventEmail` in its own transaction. Neither
    /// changes the row's outcome: the takedown stands whatever happens here.
    async fn send_email(&self, email: &FiredEmail) {
        // The stopping flag, then the email taken ([`Self::take_email`]),
        // immediately before the send. Stopping, or an email that could not
        // be taken: nothing is sent, and the email stays due.
        if self.stop().is_stopping() {
            tracing::info!(event = "scheduled_action_email_waits", id = email.row_id, did = %email.did);
            return;
        }
        let intent_id = match self.take_email(email).await {
            Ok(Some(id)) => id,
            Ok(None) => return,
            Err(e) => {
                tracing::warn!(
                    event = "scheduled_action_email_waits",
                    id = email.row_id,
                    did = %email.did,
                    error = %crate::error::Error::from(e),
                );
                return;
            }
        };
        let sent = match &self.route.mailer {
            Some(m) => {
                m.send(EmailRequest {
                    recipient_did: &email.did,
                    subject: &email.subject,
                    content: &email.content,
                    wait: SCHEDULER_WAIT,
                    resolved: None,
                })
                .await
            }
            // `cairn serve` always gives the route a send path; without one
            // nothing is sent, and the event records that.
            None => {
                tracing::error!(event = "email_sender_missing", did = %email.did);
                Sent {
                    outcome: Outcome::NotDelivered(NotDelivered::NoPds),
                    host: None,
                }
            }
        };
        let delivered = sent.outcome.is_delivered();
        let host = sent.host.clone();
        // The event is not written: the row is settled with what the send
        // says (a delivered mail `unrecorded`; one whose send ended before
        // its first attempt `not_sent`; any other `unknown`).
        let lost = async |error: &str| {
            tracing::error!(
                event = "scheduled_action_email_lost",
                id = email.row_id,
                did = %email.did,
                error = error,
            );
            let Some(id) = intent_id else {
                return;
            };
            let outcome = match &sent.outcome {
                Outcome::Delivered => Settle::Unrecorded,
                Outcome::NotDelivered(
                    NotDelivered::Busy
                    | NotDelivered::Stopping
                    | NotDelivered::NoPds
                    | NotDelivered::PdsNotHttps,
                ) => Settle::NotSent,
                Outcome::NotDelivered(_) => Settle::Unknown,
            };
            let mut s = Settlement::of(
                outcome,
                serde_json::json!({"error": error, "delivered": delivered}),
            );
            s.host.clone_from(&host);
            let settled = intent::settle(self.pool(), id, &s).await;
            if delivered && !matches!(settled, Settled::Missed { .. }) {
                tracing::error!(
                    event = "email_sent_unrecorded",
                    intent_id = id,
                    did = %email.did,
                    host = host.as_deref().unwrap_or(""),
                    error = error,
                );
            }
        };
        let Ok(subject) = Subject::account(&email.did) else {
            lost("InvalidSubject").await;
            return;
        };
        let mut ev = Event::new(EventType::Email, subject, &email.created_by);
        ev.labeler_id = email.labeler_id;
        ev.email_subject_line = Some(email.subject.clone());
        ev.email_content = Some(email.content.clone());
        ev.email_is_delivered = delivered;
        ev.comment = Some(
            if delivered {
                EMAIL_DELIVERED
            } else {
                EMAIL_FAILED
            }
            .to_owned(),
        );
        ev.mod_tool.clone_from(&email.mod_tool);
        let detail = match &sent.outcome {
            Outcome::Delivered => serde_json::json!({"delivered": true}),
            Outcome::NotDelivered(r) => {
                serde_json::json!({"delivered": false, "reason": r.tag()})
            }
        };
        let opts = EmitOptions {
            // After a send, its recording's budget, from the intent row.
            outside: OutsideCalls {
                stop: self.stop().clone(),
                retry: intent_id.map_or(RetryBudget::Request, |id| {
                    RetryBudget::PostCall(Landed::Intent(id))
                }),
                host: host.clone(),
                detail: Some(detail),
            },
            umbrae_evidence: None,
            labelers: &self.route.app.labelers,
            deadline: RequestBudget::start().deadline(),
            interactive_first: 0,
            background: &*self.background,
            cascade: false,
            caller: None,
            scheduled: Some(email.row_id),
            mailer: None,
            audience: None,
        };
        match self.route.intake.emit(&ev, &opts).await {
            Ok(emitted) => {
                if emitted.outbox_changed
                    && let Some(p) = &self.route.pusher
                {
                    p.kick();
                }
            }
            Err(e) => lost(e.body().error.as_ref()).await,
        }
    }

    /// What a refusal of the fire's takedown means for the row.
    async fn refused(&self, e: &XrpcError) -> Fire {
        let name = e.body().error.as_ref();
        if name == NOT_PENDING {
            return Fire::Skipped;
        }
        if name == NOT_DUE {
            return Fire::Deferred("not due at the fire's clock read".to_owned());
        }
        if is_already_taken_down(e) {
            return Fire::Failed(ALREADY_TAKEN_DOWN.to_owned());
        }
        if name == restore::HELD_ERROR {
            return Fire::Stop("labels are held after a restore".to_owned());
        }
        if let Some(reason) = e.retryable().or_else(|| e.unavailable_reason()) {
            return Fire::Deferred(reason.to_owned());
        }
        if KEY_RETRYABLE.contains(&name) {
            return Fire::Deferred(name.to_owned());
        }
        match e.status().as_u16() {
            503 => Fire::Deferred(name.to_owned()),
            500..=599 => {
                if self.database_reachable().await {
                    tracing::error!(event = "scheduled_action_failed", error = %e);
                    Fire::Failed(UNKNOWN_ERROR.to_owned())
                } else {
                    Fire::Deferred("the database is unavailable".to_owned())
                }
            }
            _ => Fire::Failed(message(e)),
        }
    }

    /// Pre-check 3's confirmation: the event path's locks, the row, the
    /// clock, the flag re-read. `Some` when the row is settled (no longer
    /// pending: skip; still taken down: fail), `None` when the account was
    /// reversed in between. Writes nothing.
    async fn confirm_taken_down(&self, row: &Row) -> Result<Option<Fire>, crate::error::Error> {
        let mut tx = crate::db::OrderedTx::begin(self.pool()).await?;
        crate::model::events::lock_for_event(&mut tx, &row.did)
            .await
            .map_err(|e| match e {
                crate::model::events::EventError::Refused(x) => crate::error::Error::Xrpc(x),
                crate::model::events::EventError::Tx(t) => tx_db(t),
            })?;
        let status = tx.lock_scheduled_action(row.id).await.map_err(tx_db)?;
        tx.db_now().await?;
        if status.as_deref() != Some("pending") {
            tx.rollback().await?;
            return Ok(Some(Fire::Skipped));
        }
        let taken: bool = sqlx::query_scalar(&format!(
            "SELECT coalesce((SELECT takendown FROM moderation_subject_status
                                  WHERE did = $1 AND {} AND labeler_id = $2), false)",
            crate::model::subject::sql::account_status_sql("")
        ))
        .bind(&row.did)
        .bind(row.labeler_id)
        .fetch_one(tx.conn())
        .await?;
        tx.rollback().await?;
        Ok(taken.then(|| Fire::Failed(ALREADY_TAKEN_DOWN.to_owned())))
    }

    /// Run a pass every minute, forever (module docs). `reverser` carries
    /// the timed reverser's finished minutes.
    pub async fn run(self, mut reverser: Option<watch::Receiver<Option<DateTime<Utc>>>>) {
        loop {
            let minute = next_minute(self.pool()).await;
            if let (Some(rx), Some(m)) = (reverser.as_mut(), minute) {
                wait_for_reverser(rx, m, REVERSER_WAIT).await;
            }
            if let Err(e) = self.pass().await {
                tracing::warn!(
                    event = "scheduled_action_pass_failed",
                    error = %crate::error::Error::from(e)
                );
            }
        }
    }
}

/// Wait, at most `max`, until `marks` shows the timed reverser's pass for
/// `minute` finished; whether it did. The reverser never waits on
/// the scheduler.
pub async fn wait_for_reverser(
    marks: &mut watch::Receiver<Option<DateTime<Utc>>>,
    minute: DateTime<Utc>,
    max: Duration,
) -> bool {
    tokio::time::timeout(
        max,
        marks.wait_for(|done| done.is_some_and(|d| d >= minute)),
    )
    .await
    .is_ok_and(|r| r.is_ok())
}

fn message(e: &XrpcError) -> String {
    e.body()
        .message
        .as_deref()
        .unwrap_or(e.body().error.as_ref())
        .to_owned()
}

fn tx_db(t: crate::db::TxError) -> crate::error::Error {
    match t {
        crate::db::TxError::Db(d) => d.into(),
        crate::db::TxError::Order(o) => {
            tracing::error!(event = "scheduled_action_failed", error = %o);
            crate::error::Error::Xrpc(XrpcError::internal())
        }
    }
}

/// The `stubs`-only pause point between rows (a deterministic mid-pass
/// departure): while the file named by
/// `CAIRN_SCHEDULER_PAUSE_FILE` exists, the pass waits before its next
/// row. Never in a release build.
#[cfg(feature = "stubs")]
async fn pause_point() {
    let Some(path) = std::env::var_os("CAIRN_SCHEDULER_PAUSE_FILE") else {
        return;
    };
    let path = std::path::PathBuf::from(path);
    if path.exists() {
        tracing::info!(event = "scheduler_paused");
        while path.exists() {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        tracing::info!(event = "scheduler_resumed");
    }
}

#[cfg(test)]
mod closure_tests;
#[cfg(test)]
mod tests;
