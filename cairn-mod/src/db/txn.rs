//! The transaction pipeline: a transaction that takes its locks only in the
//! design's order,
//! and reads the one clock after them.
//!
//! The order, each step taken only where a transaction needs it:
//!
//! 1. the per-URI lock (at most one per transaction);
//! 2. the DID's `tracked_account` row;
//! 3. the DID's `relay_chain` rows;
//! 4. the DID's `relay_gap` row;
//! 5. the chain-tip lock;
//! 6. outbox rows: account and record rows first, then blob rows in
//!    ascending `(target_did, did, blob_cid)`.
//!
//! `label_negation_pending`, `prism_reindex_check` and `prism_reindex_note`
//! are written with the outbox rows, after the chain-tip lock, which is where
//! every writer names already writes them (note9, N837): use
//! [`OrderedTx::after_chain_tip`] for them.
//!
//! An out-of-order step is refused with [`LockOrderError`] and takes nothing.
//!
//! **One clock.** [`OrderedTx::db_now`] is one read of the database server's
//! `clock_timestamp()`, taken once and reused for the rest of the
//! transaction. It must come after the transaction's locks (for an event
//! transaction, after the chain-tip lock), so once it is read no further lock
//! step (1–5) is allowed. Postgres `now()` and the application clock are
//! never used for a stored or compared time ( keeps
//! `pushed_confirmed_at` and PDS read send times on the process clock).

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgPool, Postgres, Transaction};

use super::locks;

/// A lock step, in the required order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Step {
    /// Nothing taken yet.
    Start,
    /// 1: the per-URI lock.
    UriLock,
    /// 2: the DID's `tracked_account` row.
    TrackedAccount,
    /// 3: the DID's `relay_chain` rows.
    RelayChain,
    /// 4: the DID's `relay_gap` row.
    RelayGap,
    /// 5: the chain-tip lock.
    ChainTip,
    /// 6: outbox rows (and the tables written with them).
    Outbox,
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

/// A transaction that enforces the lock order.
#[derive(Debug)]
pub struct OrderedTx {
    tx: Transaction<'static, Postgres>,
    step: Step,
    uri: Option<String>,
    tracked_did: Option<String>,
    last_blob: Option<(String, String, String)>,
    now: Option<DateTime<Utc>>,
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
        })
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

    fn advance(&mut self, to: Step) -> Result<(), LockOrderError> {
        if self.now.is_some() && to < Step::Outbox {
            return Err(LockOrderError::AfterClock(to));
        }
        // Steps 3 (several relay rows) and 6 (several outbox rows) repeat;
        // every other step is taken once.
        let repeatable = matches!(to, Step::RelayChain | Step::Outbox);
        if to < self.step || (to == self.step && !repeatable) {
            return Err(LockOrderError::OutOfOrder {
                attempted: to,
                held: self.step,
            });
        }
        self.step = to;
        Ok(())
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
        self.advance(Step::TrackedAccount)?;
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
        Ok(())
    }

    /// Whether the chain-tip lock is held.
    pub fn holds_chain_tip(&self) -> bool {
        self.step >= Step::ChainTip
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
                self.last_blob = Some(this);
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
