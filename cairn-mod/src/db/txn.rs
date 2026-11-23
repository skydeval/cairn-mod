//! The transaction pipeline: a transaction that takes its locks only in one
//! fixed order, and reads the one clock after them.
//!
//! The order, each step taken only where a transaction needs it:
//!
//! 0. an outside call's intent row, first of all, in the transaction that
//!    records the call ([`OrderedTx::lock_intent`]);
//! 1. the per-URI lock (at most one per transaction);
//! 2. the DID's `tracked_account` row;
//! 3. the DID's `relay_chain` rows;
//! 4. the DID's `relay_gap` row;
//! 5. the chain-tip lock, then `scheduled_action` rows,
//!    before the clock read;
//! 6. outbox rows: account and record rows first, then blob rows in
//!    ascending `(target_did, did, blob_cid)`.
//!
//! `label_negation_pending`, `prism_reindex_check` and `prism_reindex_note`
//! are written with the outbox rows, after the chain-tip lock, which is where
//! every writer already writes them: use
//! [`OrderedTx::after_chain_tip`] for them.
//!
//! An event transaction that carries a `reportAction`
//! adds, between 5 and 6, **report rows in ascending id**
//! ([`OrderedTx::lock_report_rows`]); its `moderator_assignment` reads take
//! no lock.
//!
//! **Report-layer transactions** take no per-URI lock and
//! no chain-tip lock. Their order is:
//!
//! 1. the router's `service_state` cursor row ([`OrderedTx::lock_router_cursor`]);
//! 2. the DID's purge step ([`OrderedTx::clear_purging`]), which
//!    takes the `tracked_account` row when a purge is running;
//! 3. the queue-config advisory lock ([`OrderedTx::lock_queue_config`]);
//! 4. queue rows, ascending id ([`OrderedTx::lock_queue_rows`]);
//! 5. report rows, ascending id ([`OrderedTx::lock_report_rows`]);
//! 6. `moderator_assignment` rows, ascending id
//!    ([`OrderedTx::lock_assignment_rows`]).
//!
//! Both kinds share one [`Step`] order and one checker. A transaction is of
//! the kind of its first kind-specific step, and a step of the other kind is
//! refused ([`LockOrderError::WrongKind`]); report rows are shared, and in an
//! event transaction they need the chain-tip lock first.
//!
//! An out-of-order step is refused with [`LockOrderError`] and takes nothing.
//!
//! **One clock.** [`OrderedTx::db_now`] is one read of the database server's
//! `clock_timestamp()`, taken once and reused for the rest of the
//! transaction. It must come after the transaction's locks (for an event
//! transaction, after the chain-tip lock), so once it is read no further lock
//! step is allowed, with one exception: an event transaction may lock its
//! report rows after the event's read. Postgres `now()` and the application
//! clock are never used for a stored or compared time (`pushed_confirmed_at`
//! and PDS read send times stay on the process clock).
//!
//! **The report clock.** [`OrderedTx::report_now`] is
//! the time a transaction stamps on report rows and activities. In a
//! report-layer transaction it is the transaction's one read
//! ([`OrderedTx::db_now`]). In an event transaction it is a second read,
//! taken after the event's own read and after the report rows are locked, so
//! a report time is never earlier than the event's `created_at`, also when
//! the transaction waited on a report row another session held. Once it is
//! read, no lock step at all is allowed (report rows included).

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgPool, Postgres, Transaction};

use super::locks;

/// A lock step, in the required order. Event-transaction and report-layer
/// steps share the order; a transaction takes steps of one kind only
/// ([`LockOrderError::WrongKind`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Step {
    /// Nothing taken yet.
    Start,
    /// An outside call's intent row, `FOR UPDATE`, as a recording
    /// transaction's first statement ([`OrderedTx::lock_intent`]).
    Intent,
    /// Report layer: the router's `service_state` cursor row.
    RouterCursor,
    /// Event: the per-URI lock.
    UriLock,
    /// The DID's `tracked_account` row: an event transaction's row lock, or
    /// a report-layer transaction's purge step.
    TrackedAccount,
    /// Event: the DID's `relay_chain` rows.
    RelayChain,
    /// Event: the DID's `relay_gap` row.
    RelayGap,
    /// Report layer: the queue-config advisory lock.
    QueueConfig,
    /// Report layer: queue rows, ascending id.
    QueueRows,
    /// Event: the chain-tip lock.
    ChainTip,
    /// Event: `scheduled_action` rows, after the
    /// chain-tip lock and before any outbox row.
    ScheduledAction,
    /// Both: report rows, ascending id (after the chain-tip lock in an event
    /// transaction).
    ReportRows,
    /// Report layer: `moderator_assignment` rows, ascending id.
    AssignmentRows,
    /// Event: outbox rows (and the tables written with them).
    Outbox,
}

/// The kind of a transaction, fixed by its first kind-specific step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxKind {
    /// An event, snapshot or relay transaction.
    Event,
    /// A report-layer transaction: no per-URI or chain-tip
    /// lock.
    ReportLayer,
}

impl Step {
    /// The kind this step belongs to, or `None` for a step both take.
    fn kind(self) -> Option<TxKind> {
        match self {
            Self::Start | Self::Intent | Self::TrackedAccount | Self::ReportRows => None,
            Self::UriLock
            | Self::RelayChain
            | Self::RelayGap
            | Self::ChainTip
            | Self::ScheduledAction
            | Self::Outbox => Some(TxKind::Event),
            Self::RouterCursor | Self::QueueConfig | Self::QueueRows | Self::AssignmentRows => {
                Some(TxKind::ReportLayer)
            }
        }
    }
}

/// A refused lock step. Nothing was taken.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LockOrderError {
    /// A step at or before one already taken (a per-URI lock after the
    /// chain-tip lock, for example).
    #[error("lock order: {attempted:?} after {held:?}")]
    OutOfOrder {
        /// The step asked for.
        attempted: Step,
        /// The latest step already taken.
        held: Step,
    },
    /// A second per-URI lock.
    #[error("lock order: a transaction takes at most one per-URI lock")]
    SecondUriLock,
    /// A lock step after the transaction read its clock.
    #[error("lock order: {0:?} after the transaction's clock was read")]
    AfterClock(Step),
    /// An outbox row out of the fixed row order.
    #[error("outbox row order: account and record rows first, then blob rows ascending")]
    OutboxOrder,
    /// A step that needs the chain-tip lock first.
    #[error("needs the chain-tip lock first")]
    NeedsChainTip,
    /// A step of the other transaction kind (a queue lock in an event
    /// transaction, a per-URI lock in a report-layer one).
    #[error("lock order: {attempted:?} in a {kind:?} transaction")]
    WrongKind {
        /// The step asked for.
        attempted: Step,
        /// The transaction's kind.
        kind: TxKind,
    },
    /// Rows of one table not in ascending id: a second call whose lowest id
    /// is not above every id already locked.
    #[error("lock order: {0:?} must be locked in ascending id")]
    RowOrder(Step),
}

/// A row lock mode for the `tracked_account` step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowLock {
    /// `FOR UPDATE`.
    Update,
    /// `FOR SHARE` (the relay consumer, in a transaction with no per-URI
    /// lock).
    Share,
}

/// The key of an outbox row, for the row-order check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutboxKey {
    /// An account row.
    Account,
    /// A record row.
    Record,
    /// A blob row: `(target_did, did, blob_cid)`, `blob_cid` canonical.
    Blob {
        /// The target DID.
        target_did: String,
        /// The blob's DID.
        did: String,
        /// The canonical blob CID.
        blob_cid: String,
    },
}

/// Errors of the pipeline.
#[derive(Debug, thiserror::Error)]
pub enum TxError {
    /// A lock-order refusal.
    #[error(transparent)]
    Order(#[from] LockOrderError),
    /// A database error.
    #[error(transparent)]
    Db(#[from] sqlx::Error),
}

/// A transaction's connection, proven to hold the chain-tip lock: built
/// only by [`OrderedTx::chain_tip_conn`], so a function that takes it cannot
/// be called without the lock, nor with another transaction's connection.
#[derive(Debug)]
pub(crate) struct ChainTipConn<'tx> {
    conn: &'tx mut PgConnection,
}

impl ChainTipConn<'_> {
    /// The connection.
    pub(crate) fn conn(&mut self) -> &mut PgConnection {
        &mut *self.conn
    }
}

/// A transaction that enforces the lock order.
#[derive(Debug)]
pub struct OrderedTx {
    tx: Transaction<'static, Postgres>,
    step: Step,
    uri: Option<String>,
    tracked_did: Option<String>,
    last_blob: Option<(String, String, String)>,
    now: Option<DateTime<Utc>>,
    kind: Option<TxKind>,
    chain_tip: bool,
    last_queue: Option<i32>,
    last_report: Option<i64>,
    last_assignment: Option<i64>,
    report_now: Option<DateTime<Utc>>,
}

/// The ids of `ids`, sorted ascending without duplicates, and checked to lie
/// above `last`.
fn ascending<T: Ord + Copy>(
    ids: &[T],
    last: Option<T>,
    step: Step,
) -> Result<Vec<T>, LockOrderError> {
    let mut sorted = ids.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    if let (Some(first), Some(last)) = (sorted.first(), last)
        && *first <= last
    {
        return Err(LockOrderError::RowOrder(step));
    }
    Ok(sorted)
}

impl OrderedTx {
    /// Begin a transaction.
    ///
    /// # Errors
    ///
    /// The database is unreachable.
    pub async fn begin(pool: &PgPool) -> Result<Self, sqlx::Error> {
        Ok(Self {
            tx: pool.begin().await?,
            step: Step::Start,
            uri: None,
            tracked_did: None,
            last_blob: None,
            now: None,
            kind: None,
            chain_tip: false,
            last_queue: None,
            last_report: None,
            last_assignment: None,
            report_now: None,
        })
    }

    /// The transaction's kind, once a kind-specific step fixed it.
    pub fn kind(&self) -> Option<TxKind> {
        self.kind
    }

    /// The DID whose `tracked_account` row this transaction locked (step 2),
    /// if any.
    pub fn tracked_did(&self) -> Option<&str> {
        self.tracked_did.as_deref()
    }

    /// The latest step taken.
    pub fn step(&self) -> Step {
        self.step
    }

    /// The URI whose lock this transaction holds, if any.
    pub fn locked_uri(&self) -> Option<&str> {
        self.uri.as_deref()
    }

    /// Check `to` against the order without taking it.
    fn check(&self, to: Step, kind: Option<TxKind>) -> Result<(), LockOrderError> {
        if let (Some(want), Some(have)) = (kind, self.kind)
            && want != have
        {
            return Err(LockOrderError::WrongKind {
                attempted: to,
                kind: have,
            });
        }
        if to < Step::Outbox {
            // Once the report clock is read, nothing more is locked. After
            // the event's own read, only an event transaction's report rows.
            if self.report_now.is_some() {
                return Err(LockOrderError::AfterClock(to));
            }
            if self.now.is_some() && !(to == Step::ReportRows && self.chain_tip) {
                return Err(LockOrderError::AfterClock(to));
            }
        }
        // An event transaction locks report rows only under the chain tip.
        if to == Step::ReportRows && self.kind == Some(TxKind::Event) && !self.chain_tip {
            return Err(LockOrderError::NeedsChainTip);
        }
        // Rows that come several per transaction repeat (each table checks
        // its own ascending order); every other step is taken once.
        let repeatable = matches!(
            to,
            Step::RelayChain
                | Step::QueueRows
                | Step::ReportRows
                | Step::AssignmentRows
                | Step::Outbox
        );
        if to < self.step || (to == self.step && !repeatable) {
            return Err(LockOrderError::OutOfOrder {
                attempted: to,
                held: self.step,
            });
        }
        Ok(())
    }

    fn advance(&mut self, to: Step) -> Result<(), LockOrderError> {
        self.advance_as(to, to.kind())
    }

    fn advance_as(&mut self, to: Step, kind: Option<TxKind>) -> Result<(), LockOrderError> {
        self.check(to, kind)?;
        if kind.is_some() {
            self.kind = kind;
        }
        self.step = to;
        Ok(())
    }

    /// Before every other step: lock an outside call's intent row (`FOR
    /// UPDATE`) and read its `outcome` and `event_id`, so a recording run
    /// after one whose commit landed unseen finds it `recorded`. Allowed
    /// only as the transaction's first step; no transaction holding an
    /// intent row waits for another.
    ///
    /// # Errors
    ///
    /// Out of order, or a database error (a missing row is
    /// `RowNotFound`).
    pub async fn lock_intent(&mut self, id: i64) -> Result<(Option<String>, Option<i64>), TxError> {
        self.advance(Step::Intent)?;
        let row = sqlx::query_as(
            "SELECT outcome, event_id FROM outside_call_intent WHERE id = $1 FOR UPDATE",
        )
        .bind(id)
        .fetch_one(&mut *self.tx)
        .await?;
        Ok(row)
    }

    /// Step 1: take the per-URI lock.
    ///
    /// # Errors
    ///
    /// Out of order, a second per-URI lock, or a database error.
    pub async fn lock_uri(&mut self, uri: &str) -> Result<(), TxError> {
        if self.uri.is_some() {
            return Err(LockOrderError::SecondUriLock.into());
        }
        self.advance(Step::UriLock)?;
        sqlx::query("SELECT pg_advisory_xact_lock($1, $2)")
            .bind(locks::URI_CLASS)
            .bind(locks::uri_key(uri))
            .execute(&mut *self.tx)
            .await?;
        self.uri = Some(uri.to_owned());
        Ok(())
    }

    /// Step 2: create the DID's `tracked_account` row if absent (when
    /// `create`) and lock it. Returns whether the row exists.
    ///
    /// # Errors
    ///
    /// Out of order, or a database error.
    pub async fn lock_tracked_account(
        &mut self,
        did: &str,
        mode: RowLock,
        create: bool,
    ) -> Result<bool, TxError> {
        self.advance_as(Step::TrackedAccount, Some(TxKind::Event))?;
        if create {
            sqlx::query(
                "INSERT INTO tracked_account (did) VALUES ($1) ON CONFLICT (did) DO NOTHING",
            )
            .bind(did)
            .execute(&mut *self.tx)
            .await?;
        }
        let sql = match mode {
            RowLock::Update => "SELECT 1 FROM tracked_account WHERE did = $1 FOR UPDATE",
            RowLock::Share => "SELECT 1 FROM tracked_account WHERE did = $1 FOR SHARE",
        };
        let found: Option<i32> = sqlx::query_scalar(sql)
            .bind(did)
            .fetch_optional(&mut *self.tx)
            .await?;
        self.tracked_did = Some(did.to_owned());
        Ok(found.is_some())
    }

    /// Step 2 for a writer that is not an event transaction and takes no
    /// per-URI lock (the relay consumer's account, identity and chain rows,
    /// the worker's `relay_gap` writes; the deleted-account purge):
    /// lock the DID's existing `tracked_account` row and return whether the
    /// writer may write: false when the row is absent, or when `purging_at`
    /// or `purged_at` is set. Never creates the row.
    ///
    /// # Errors
    ///
    /// Out of order, or a database error.
    pub async fn lock_tracked_unpurged(
        &mut self,
        did: &str,
        mode: RowLock,
    ) -> Result<bool, TxError> {
        self.advance_as(Step::TrackedAccount, Some(TxKind::Event))?;
        let sql = match mode {
            RowLock::Update => {
                "SELECT purging_at IS NULL AND purged_at IS NULL FROM tracked_account
                 WHERE did = $1 FOR UPDATE"
            }
            RowLock::Share => {
                "SELECT purging_at IS NULL AND purged_at IS NULL FROM tracked_account
                 WHERE did = $1 FOR SHARE"
            }
        };
        let free: Option<bool> = sqlx::query_scalar(sql)
            .bind(did)
            .fetch_optional(&mut *self.tx)
            .await?;
        self.tracked_did = Some(did.to_owned());
        Ok(free == Some(true))
    }

    /// Step 2 for an account takedown's capture transaction (the
    /// deleted-account purge): it writes on behalf of an event, so it
    /// clears `purging_at` and `purged_at` with one conditional update of the
    /// DID's row (`WHERE purging_at IS NOT NULL OR purged_at IS NOT NULL`),
    /// stopping a running purge and tracking a purged DID again. Takes no row
    /// lock when neither is set, and never creates the row. Returns whether
    /// it cleared anything.
    ///
    /// # Errors
    ///
    /// Out of order, or a database error.
    pub async fn clear_purge_marks(&mut self, did: &str) -> Result<bool, TxError> {
        self.advance_as(Step::TrackedAccount, Some(TxKind::Event))?;
        let done = sqlx::query(
            "UPDATE tracked_account SET purging_at = NULL, purged_at = NULL
             WHERE did = $1 AND (purging_at IS NOT NULL OR purged_at IS NOT NULL)",
        )
        .bind(did)
        .execute(&mut *self.tx)
        .await?;
        self.tracked_did = Some(did.to_owned());
        Ok(done.rows_affected() > 0)
    }

    /// Step 3: lock one `relay_chain` row. Several rows may be locked;
    /// returns whether the row exists.
    ///
    /// # Errors
    ///
    /// Out of order, or a database error.
    pub async fn lock_relay_chain(&mut self, relay: &str, did: &str) -> Result<bool, TxError> {
        self.advance(Step::RelayChain)?;
        let found: Option<i32> = sqlx::query_scalar(
            "SELECT 1 FROM relay_chain WHERE relay = $1 AND did = $2 FOR UPDATE",
        )
        .bind(relay)
        .bind(did)
        .fetch_optional(&mut *self.tx)
        .await?;
        Ok(found.is_some())
    }

    /// Step 4: lock the DID's `relay_gap` row. Returns whether it exists.
    ///
    /// # Errors
    ///
    /// Out of order, or a database error.
    pub async fn lock_relay_gap(&mut self, did: &str) -> Result<bool, TxError> {
        self.advance(Step::RelayGap)?;
        let found: Option<i32> =
            sqlx::query_scalar("SELECT 1 FROM relay_gap WHERE did = $1 FOR UPDATE")
                .bind(did)
                .fetch_optional(&mut *self.tx)
                .await?;
        Ok(found.is_some())
    }

    /// Step 5: take the chain-tip lock.
    ///
    /// # Errors
    ///
    /// Out of order, or a database error.
    pub async fn lock_chain_tip(&mut self) -> Result<(), TxError> {
        self.advance(Step::ChainTip)?;
        sqlx::query("SELECT pg_advisory_xact_lock($1, $2)")
            .bind(locks::CHAIN_TIP_CLASS)
            .bind(locks::CHAIN_TIP_KEY)
            .execute(&mut *self.tx)
            .await?;
        self.chain_tip = true;
        Ok(())
    }

    /// Whether the chain-tip lock is held.
    pub fn holds_chain_tip(&self) -> bool {
        self.chain_tip
    }

    /// Lock `did`'s pending `scheduled_action` rows of
    /// labeler `labeler_id` (`FOR UPDATE`), after the
    /// chain-tip lock and before any outbox row and the clock read; returns
    /// their ids. Scheduling and cancelling take this step; inserts and
    /// updates of those rows then use [`Self::conn`].
    ///
    /// # Errors
    ///
    /// Out of order, or a database error.
    pub async fn lock_pending_scheduled(
        &mut self,
        labeler_id: i64,
        did: &str,
    ) -> Result<Vec<i64>, TxError> {
        self.advance(Step::ScheduledAction)?;
        Ok(sqlx::query_scalar(
            "SELECT id FROM scheduled_action
             WHERE did = $1 AND status = 'pending' AND labeler_id = $2
             ORDER BY id FOR UPDATE",
        )
        .bind(did)
        .bind(labeler_id)
        .fetch_all(&mut *self.tx)
        .await?)
    }

    /// Lock one `scheduled_action` row by id (`FOR
    /// UPDATE`) and return its status, `None` when absent. A fire takes it
    /// after the chain-tip lock; the failure mark takes it alone.
    ///
    /// # Errors
    ///
    /// Out of order, or a database error.
    pub async fn lock_scheduled_action(&mut self, id: i64) -> Result<Option<String>, TxError> {
        self.advance(Step::ScheduledAction)?;
        Ok(
            sqlx::query_scalar("SELECT status FROM scheduled_action WHERE id = $1 FOR UPDATE")
                .bind(id)
                .fetch_optional(&mut *self.tx)
                .await?,
        )
    }

    /// Report layer, step 1: lock the router's cursor row
    /// (`service_state` key `report_router_cursor`) and return
    /// the last materialized event id (`{"event_id": <id>}`).
    ///
    /// # Errors
    ///
    /// Out of order, the row is missing or malformed, or a database error.
    pub async fn lock_router_cursor(&mut self) -> Result<i64, TxError> {
        self.advance(Step::RouterCursor)?;
        let id: Option<i64> = sqlx::query_scalar(
            "SELECT (value->>'event_id')::bigint FROM service_state
             WHERE key = 'report_router_cursor' FOR UPDATE",
        )
        .fetch_one(&mut *self.tx)
        .await?;
        id.ok_or_else(|| sqlx::Error::Decode("report_router_cursor has no event_id".into()).into())
    }

    /// Report layer, step 2: the DID's purge step.
    /// Clears a running purge's `purging_at` on the DID's `tracked_account`
    /// row, so every purge transaction that has not yet committed stops.
    /// Never touches `purged_at`, never creates the row, and takes no row
    /// lock when no purge is running. Returns whether a purge was stopped.
    ///
    /// # Errors
    ///
    /// Out of order (it comes before every queue and report row lock), or a
    /// database error.
    pub async fn clear_purging(&mut self, did: &str) -> Result<bool, TxError> {
        self.advance_as(Step::TrackedAccount, Some(TxKind::ReportLayer))?;
        let done = sqlx::query(
            "UPDATE tracked_account SET purging_at = NULL
             WHERE did = $1 AND purging_at IS NOT NULL",
        )
        .bind(did)
        .execute(&mut *self.tx)
        .await?;
        self.tracked_did = Some(did.to_owned());
        Ok(done.rows_affected() > 0)
    }

    /// Report layer, step 3: the queue-config advisory lock
    /// (`createQueue`, `updateQueue`).
    ///
    /// # Errors
    ///
    /// Out of order, or a database error.
    pub async fn lock_queue_config(&mut self) -> Result<(), TxError> {
        self.advance(Step::QueueConfig)?;
        sqlx::query("SELECT pg_advisory_xact_lock($1, $2)")
            .bind(locks::QUEUE_CONFIG_CLASS)
            .bind(locks::QUEUE_CONFIG_KEY)
            .execute(&mut *self.tx)
            .await?;
        Ok(())
    }

    /// Report layer, step 4: lock `report_queue` rows in ascending id.
    /// Returns the ids found. A later call must start above every id already
    /// locked.
    ///
    /// # Errors
    ///
    /// Out of order, not ascending, or a database error.
    pub async fn lock_queue_rows(&mut self, ids: &[i32]) -> Result<Vec<i32>, TxError> {
        let sorted = ascending(ids, self.last_queue, Step::QueueRows)?;
        if sorted.is_empty() {
            self.check(Step::QueueRows, Step::QueueRows.kind())?;
            return Ok(Vec::new());
        }
        self.advance(Step::QueueRows)?;
        self.last_queue = sorted.last().copied();
        Ok(sqlx::query_scalar(
            "SELECT id FROM report_queue WHERE id = ANY($1) ORDER BY id FOR UPDATE",
        )
        .bind(&sorted)
        .fetch_all(&mut *self.tx)
        .await?)
    }

    /// Report rows, ascending id: `SELECT … ORDER BY id FOR
    /// UPDATE`. In an event transaction it needs the chain-tip lock and may
    /// follow the event's [`db_now`](Self::db_now) read; it is refused once
    /// [`report_now`](Self::report_now) was read. Returns the ids found. A
    /// later call must start above every id already locked.
    ///
    /// # Errors
    ///
    /// Out of order, not ascending, or a database error.
    pub async fn lock_report_rows(&mut self, ids: &[i64]) -> Result<Vec<i64>, TxError> {
        let sorted = ascending(ids, self.last_report, Step::ReportRows)?;
        let kind = Some(self.kind.unwrap_or(TxKind::ReportLayer));
        if sorted.is_empty() {
            self.check(Step::ReportRows, kind)?;
            return Ok(Vec::new());
        }
        self.advance_as(Step::ReportRows, kind)?;
        self.last_report = sorted.last().copied();
        Ok(
            sqlx::query_scalar("SELECT id FROM report WHERE id = ANY($1) ORDER BY id FOR UPDATE")
                .bind(&sorted)
                .fetch_all(&mut *self.tx)
                .await?,
        )
    }

    /// Report layer, step 6: lock `moderator_assignment` rows in ascending
    /// id. Returns the ids found. A later call must start above every id
    /// already locked. (An event transaction reads these rows unlocked.)
    ///
    /// # Errors
    ///
    /// Out of order, not ascending, or a database error.
    pub async fn lock_assignment_rows(&mut self, ids: &[i64]) -> Result<Vec<i64>, TxError> {
        let sorted = ascending(ids, self.last_assignment, Step::AssignmentRows)?;
        if sorted.is_empty() {
            self.check(Step::AssignmentRows, Step::AssignmentRows.kind())?;
            return Ok(Vec::new());
        }
        self.advance(Step::AssignmentRows)?;
        self.last_assignment = sorted.last().copied();
        Ok(sqlx::query_scalar(
            "SELECT id FROM moderator_assignment WHERE id = ANY($1) ORDER BY id FOR UPDATE",
        )
        .bind(&sorted)
        .fetch_all(&mut *self.tx)
        .await?)
    }

    /// Step 6: permission to write the outbox row `key`, checked against the
    /// fixed row order. Returns the connection to write it on.
    ///
    /// A transaction that takes the chain-tip lock writes no outbox row
    /// before it; a snapshot transaction that takes none may write outbox
    /// rows (a blob join) without it.
    ///
    /// # Errors
    ///
    /// Out of order.
    pub fn outbox_row(&mut self, key: &OutboxKey) -> Result<&mut PgConnection, LockOrderError> {
        match key {
            OutboxKey::Account | OutboxKey::Record => {
                if self.last_blob.is_some() {
                    return Err(LockOrderError::OutboxOrder);
                }
            }
            OutboxKey::Blob {
                target_did,
                did,
                blob_cid,
            } => {
                let this = (target_did.clone(), did.clone(), blob_cid.clone());
                if self.last_blob.as_ref().is_some_and(|last| *last >= this) {
                    return Err(LockOrderError::OutboxOrder);
                }
                self.advance(Step::Outbox)?;
                self.last_blob = Some(this);
                return Ok(&mut self.tx);
            }
        }
        self.advance(Step::Outbox)?;
        Ok(&mut self.tx)
    }

    /// The connection for the tables written with the outbox rows, after the
    /// chain-tip lock: `label_negation_pending`, `prism_reindex_check`,
    /// `prism_reindex_note`, and the audit-chain appends.
    ///
    /// # Errors
    ///
    /// The chain-tip lock is not held.
    pub fn after_chain_tip(&mut self) -> Result<&mut PgConnection, LockOrderError> {
        if !self.holds_chain_tip() {
            return Err(LockOrderError::NeedsChainTip);
        }
        Ok(&mut self.tx)
    }

    /// As [`Self::after_chain_tip`], wrapped as the proof that the
    /// connection is this transaction's and holds the chain-tip lock.
    ///
    /// # Errors
    ///
    /// The chain-tip lock is not held.
    pub(crate) fn chain_tip_conn(&mut self) -> Result<ChainTipConn<'_>, LockOrderError> {
        if !self.holds_chain_tip() {
            return Err(LockOrderError::NeedsChainTip);
        }
        Ok(ChainTipConn {
            conn: &mut *self.tx,
        })
    }

    /// `SAVEPOINT <name>`, allowed only once the chain-tip lock is held, so
    /// every lock the order tracks (the DID's row, the chain-tip lock) is
    /// taken outside the savepoint and a rollback to it releases none of
    /// them. `name` is a fixed SQL identifier.
    ///
    /// # Errors
    ///
    /// The chain-tip lock is not held, or a database error.
    pub async fn savepoint(&mut self, name: &'static str) -> Result<(), TxError> {
        let conn = self.after_chain_tip()?;
        sqlx::query(&format!("SAVEPOINT {name}"))
            .execute(conn)
            .await?;
        Ok(())
    }

    /// `RELEASE SAVEPOINT <name>`, under the chain-tip lock
    /// ([`Self::savepoint`]).
    ///
    /// # Errors
    ///
    /// The chain-tip lock is not held, or a database error.
    pub async fn release_savepoint(&mut self, name: &'static str) -> Result<(), TxError> {
        let conn = self.after_chain_tip()?;
        sqlx::query(&format!("RELEASE SAVEPOINT {name}"))
            .execute(conn)
            .await?;
        Ok(())
    }

    /// `ROLLBACK TO SAVEPOINT <name>`, under the chain-tip lock
    /// ([`Self::savepoint`]): it undoes the rows written since the savepoint
    /// and the row locks their writes took, and none of the locks of the
    /// order.
    ///
    /// # Errors
    ///
    /// The chain-tip lock is not held, or a database error.
    pub async fn rollback_to_savepoint(&mut self, name: &'static str) -> Result<(), TxError> {
        let conn = self.after_chain_tip()?;
        sqlx::query(&format!("ROLLBACK TO SAVEPOINT {name}"))
            .execute(conn)
            .await?;
        Ok(())
    }

    /// The connection, for statements that take no lock of the order (plain
    /// reads, and writes to rows the steps above already cover, such as the
    /// snapshot rows under the per-URI lock).
    pub fn conn(&mut self) -> &mut PgConnection {
        &mut self.tx
    }

    /// The transaction's one clock read: the database server's
    /// `clock_timestamp()`, read on first call and reused after. Call it
    /// after the transaction's locks; no lock step is allowed afterwards.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn db_now(&mut self) -> Result<DateTime<Utc>, sqlx::Error> {
        if let Some(now) = self.now {
            return Ok(now);
        }
        let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&mut *self.tx)
            .await?;
        self.now = Some(now);
        Ok(now)
    }

    /// The report clock: the time this transaction
    /// stamps on report rows (`updated_at`, `closed_at`, `queued_at`) and
    /// activities, read once and reused.
    ///
    /// In a report-layer transaction it is the transaction's one read,
    /// [`db_now`](Self::db_now). In an event transaction (one holding the
    /// chain-tip lock) it is a second `clock_timestamp()` read, taken after
    /// the event's own read (made here first if it was not yet), so it is
    /// never earlier than the event's `created_at`. Call it after the report
    /// rows are locked; no lock step is allowed afterwards.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn report_now(&mut self) -> Result<DateTime<Utc>, sqlx::Error> {
        if let Some(now) = self.report_now {
            return Ok(now);
        }
        let event_now = self.db_now().await?;
        let now = if self.chain_tip {
            sqlx::query_scalar("SELECT clock_timestamp()")
                .fetch_one(&mut *self.tx)
                .await?
        } else {
            event_now
        };
        self.report_now = Some(now);
        Ok(now)
    }

    /// Commit.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn commit(self) -> Result<(), sqlx::Error> {
        self.tx.commit().await
    }

    /// Roll back.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn rollback(self) -> Result<(), sqlx::Error> {
        self.tx.rollback().await
    }
}
