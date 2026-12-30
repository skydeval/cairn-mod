//! Hosting events from the relay log: the worker that turns the relay
//! consumer's `hosting_event` rows into `accountEvent`, `identityEvent` and
//! `recordEvent`s, so a subject's hosting columns stay live with no outside
//! firehose consumer.
//!
//! - **The cursor.** `service_state.hosting_event_writer_cursor` holds `{"id":
//!   N, "held": [...]}` (and `"off": true` while the switch is off). Rows
//!   are read in id order after `id`, at most [`BATCH`] a pass; only the
//!   read is batched. A pass reads the cursor from the database first, so a
//!   commit whose answer was lost is never repeated.
//! - **Commit lag.** A row is read only once it is [`COMMIT_LAG`] old by
//!   the database clock, and a pass stops at the first row that is not, so
//!   by the time a row is read every lower id has committed (a relay
//!   transaction open longer than that could still be passed: a known
//!   limit).
//! - **One transaction per row.** A row that the read alone shows writes
//!   nothing (a `create` op, a `#sync` row, a record op not yet `verified`,
//!   whose id is held) only moves the cursor, in at most one small
//!   transaction per pass with no event lock (or with the next row's
//!   commit). Every other row gets its own transaction, in this order:
//!   1. the DID's `tracked_account` row through
//!      [`OrderedTx::lock_tracked_unpurged`], so a purging or purged DID is
//!      never written for (and never tracked again): false writes nothing;
//!   2. the reads that decide, per labeler, whether the row changes
//!      anything (the status rows, then the change rules below), under that
//!      row lock alone, before the chain-tip lock;
//!   3. when some labeler has a change: [`lock_for_event`] (which finds the
//!      DID's row held and takes only the chain-tip lock) and the clock;
//!   4. per labeler with a change, in `labeler_id` order: a savepoint, then
//!      the event through [`write_event`] (the fold, the producer and the
//!      strike recompute run as for any event); a refusal rolls back to the
//!      savepoint, is logged `hosting_event_row_refused`, and the next
//!      labeler goes on;
//!   5. the cursor, then the commit.
//! - **For whom.** One event per labeler holding a status row for the
//!   subject, found by the full key (the account for account and identity
//!   rows, the record for record rows). The event's subject is built from
//!   that row ([`StatusKey::to_subject`]), never by the live constructors.
//! - **Changes only.** An `accountEvent` when the fold would change
//!   `hosting_status`; an `identityEvent` when the handle differs from the
//!   latest `identityEvent`'s on that labeler (or, with none, from the DID's
//!   previous `#identity` row); a `recordEvent` for an `update` or `delete`
//!   whose `(op, cid)` has no `recordEvent` on the record yet. So the same
//!   frame from two relays, or a re-announcement, writes one event or none.
//! - **Held rows.** A record op whose class is not `verified` is held (its
//!   id in `held`, re-checked first by each pass), written once it reads
//!   `verified`, and dropped (`hosting_event_unverified_skipped`) when
//!   [`HELD_MAX_AGE`] old or when the list passes [`HELD_MAX`]. The fold
//!   takes events in the order they are written, so an op whose record has a
//!   newer verified `update` or `delete` (by `rev`) already moved past writes
//!   nothing: a late `update` never makes a deleted record live again.
//! - **No row stalls the worker.** Every outcome moves the cursor past the
//!   row, in order. A transaction's error other than a refusal rolls it back
//!   and the row is tried again first, at most [`MAX_ATTEMPTS`] times in all;
//!   then it is moved past and logged `hosting_event_row_failed`. A database
//!   that is unavailable ([`is_unavailable`]) is never counted: the worker
//!   backs off (1 s doubling to 60 s) and starts the next pass from the
//!   stored cursor. The count lives in memory.
//! - **The switch** ([`prepare`]): `[relays] hosting_events`.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool};

use crate::db::txn::{OrderedTx, RowLock, TxError};
use crate::model::events::{
    Event, EventError, EventType, HostingMeta, lock_for_event, write_event,
};
use crate::model::subject::sql::account_event_sql;
use crate::model::subject::{Pred, StatusKey, stored_record_path};
use crate::outside::Stop;
use crate::relay::verify::Class;

/// The cursor's `service_state` key.
pub const CURSOR_KEY: &str = "hosting_event_writer_cursor";
/// Rows read per pass.
pub const BATCH: i64 = 500;
/// How old a row must be, by the database clock, before it is read.
pub const COMMIT_LAG: Duration = Duration::from_secs(60);
/// How long a held row waits for `verified`.
pub const HELD_MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);
/// The held list's cap; beyond it the oldest id is dropped.
pub const HELD_MAX: usize = 1000;
/// The attempts a row's transaction gets before the row is moved past.
pub const MAX_ATTEMPTS: u32 = 3;
/// The time between passes.
pub const POLL: Duration = Duration::from_secs(15);
/// The longest back-off while the database is unavailable.
pub const MAX_BACKOFF: Duration = Duration::from_secs(60);

/// The savepoint each labeler's event is written under.
const SAVEPOINT: &str = "hosting_event";

/// The stored cursor.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cursor {
    /// The last row moved past.
    pub id: i64,
    /// Record rows waiting for `verified`, oldest first.
    #[serde(default)]
    pub held: Vec<i64>,
    /// Marked while the switch is off.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub off: bool,
}

/// Read the cursor row, if any.
///
/// # Errors
///
/// A database error (a malformed value is a decode error).
pub async fn read_cursor(conn: &mut PgConnection) -> Result<Option<Cursor>, sqlx::Error> {
    let v: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT value FROM service_state WHERE key = $1")
            .bind(CURSOR_KEY)
            .fetch_optional(&mut *conn)
            .await?;
    v.map(|v| serde_json::from_value(v).map_err(|e| sqlx::Error::Decode(Box::new(e))))
        .transpose()
}

async fn write_cursor(conn: &mut PgConnection, c: &Cursor) -> Result<(), sqlx::Error> {
    let v = serde_json::to_value(c).map_err(|e| sqlx::Error::Encode(Box::new(e)))?;
    sqlx::query(
        "INSERT INTO service_state (key, value, updated_at) VALUES ($1, $2, clock_timestamp())
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at",
    )
    .bind(CURSOR_KEY)
    .bind(v)
    .execute(conn)
    .await?;
    Ok(())
}

/// The switch, at each start, before the worker's first pass. Off: the
/// cursor row is marked `off` (inserted as `{"id": 0, "held": [], "off":
/// true}` when absent). On: with no row (the first start after the upgrade)
/// or one marked `off` (the switch was turned on since the last start), the
/// row is written at the relay log's current head, `{"id": max(id), "held":
/// []}`, so old frames are never back-filled; otherwise the worker resumes
/// from it. Returns whether the worker runs.
///
/// # Errors
///
/// A database error.
pub async fn prepare(pool: &PgPool, on: bool) -> Result<bool, sqlx::Error> {
    let mut tx = crate::db::begin(pool).await?;
    // The row, if any, held for the start's write.
    let current: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT value FROM service_state WHERE key = $1 FOR UPDATE")
            .bind(CURSOR_KEY)
            .fetch_optional(&mut *tx)
            .await?;
    let current: Option<Cursor> = current
        .map(|v| serde_json::from_value(v).map_err(|e| sqlx::Error::Decode(Box::new(e))))
        .transpose()?;
    if !on {
        let c = current.map_or_else(
            || Cursor {
                id: 0,
                held: Vec::new(),
                off: true,
            },
            |c| Cursor { off: true, ..c },
        );
        write_cursor(&mut tx, &c).await?;
        tx.commit().await?;
        tracing::info!(event = "hosting_events_off");
        return Ok(false);
    }
    match current {
        Some(c) if !c.off => {
            tracing::info!(
                event = "hosting_events_resumed",
                id = c.id,
                held = c.held.len()
            );
        }
        Some(_) | None => {
            let head: Option<i64> = sqlx::query_scalar("SELECT max(id) FROM hosting_event")
                .fetch_one(&mut *tx)
                .await?;
            let c = Cursor {
                id: head.unwrap_or(0),
                held: Vec::new(),
                off: false,
            };
            write_cursor(&mut tx, &c).await?;
            tracing::info!(event = "hosting_events_started", id = c.id);
        }
    }
    tx.commit().await?;
    Ok(true)
}

/// Whether `e` is the database being unavailable, which is never counted
/// as a row's attempt: an I/O, TLS, pool-timeout or pool-closed error, or a
/// database error of SQLSTATE class `08` (connection exception) or `53`
/// (insufficient resources), or `57P01`, `57P02`, `57P03` or `57P05`
/// (administrator, crash or startup shutdown, an idle session closed).
/// `57014` (a cancelled statement) and the serialization and deadlock
/// classes are errors of the row.
pub fn is_unavailable(e: &sqlx::Error) -> bool {
    match e {
        sqlx::Error::Io(_)
        | sqlx::Error::Tls(_)
        | sqlx::Error::PoolTimedOut
        | sqlx::Error::PoolClosed => true,
        sqlx::Error::Database(d) => d.code().is_some_and(|c| unavailable_state(&c)),
        _ => false,
    }
}

/// [`is_unavailable`]'s SQLSTATEs.
pub fn unavailable_state(code: &str) -> bool {
    code.starts_with("08")
        || code.starts_with("53")
        || matches!(code, "57P01" | "57P02" | "57P03" | "57P05")
}

fn tx_unavailable(e: &TxError) -> bool {
    match e {
        TxError::Db(d) => is_unavailable(d),
        TxError::Order(_) => false,
    }
}

/// One `hosting_event` row, as the worker reads it.
#[derive(Debug, Clone, sqlx::FromRow)]
struct Row {
    id: i64,
    did: String,
    uri: Option<String>,
    kind: String,
    op: Option<String>,
    status: Option<String>,
    active: Option<bool>,
    cid: Option<String>,
    rev: Option<String>,
    handle: Option<String>,
    verification: Option<String>,
    event_time: Option<DateTime<Utc>>,
    received_at: DateTime<Utc>,
}

const ROW_COLUMNS: &str = "id, did, uri, kind, op, status, active, cid, rev, handle, verification, \
     event_time, received_at";

/// What the read alone decides of a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Plan {
    /// Never written (a `create` op, a `#sync` row): the cursor moves.
    Skip,
    /// A record op not yet `verified`: the cursor moves and its id is held.
    Hold,
    /// Decided in its own transaction.
    Write,
}

/// Whether a record op of class `c` is written now; every other class is
/// held (no wildcard: a new class must be placed here).
fn written_now(c: Class) -> bool {
    match c {
        Class::Verified => true,
        Class::Pending
        | Class::IdentityUnavailable
        | Class::NoKey
        | Class::UnsupportedKey
        | Class::NotChecked
        | Class::BadSignature
        | Class::CommitMissing
        | Class::CommitInvalid
        | Class::FrameMismatch
        | Class::MstMismatch
        | Class::MstIncomplete
        | Class::MstInvalid
        | Class::DeferredCap
        | Class::Unchecked => false,
    }
}

fn plan(row: &Row) -> Plan {
    match row.kind.as_str() {
        "account" | "identity" => Plan::Write,
        "record" => match row.op.as_deref() {
            Some("update" | "delete") => {
                let verified = row
                    .verification
                    .as_deref()
                    .and_then(Class::parse)
                    .is_some_and(written_now);
                if verified { Plan::Write } else { Plan::Hold }
            }
            // `create` is never written (Ozone's fold ignores it).
            _ => Plan::Skip,
        },
        // `sync`: none of the hosting events stands for it.
        _ => Plan::Skip,
    }
}

/// The row's subject key: the account for account and identity rows, the
/// record for record rows.
fn status_key(row: &Row) -> StatusKey {
    match (row.kind.as_str(), row.uri.as_deref()) {
        ("record", Some(uri)) => StatusKey::new(&row.did, &stored_record_path(uri), ""),
        _ => StatusKey::new(&row.did, "", ""),
    }
}

/// The event's `timestamp`: the frame's `time`, else the row's arrival.
fn timestamp(row: &Row) -> String {
    row.event_time
        .unwrap_or(row.received_at)
        .to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// The event type and its `meta` for `row` (Ozone's keys).
fn shape(row: &Row) -> (EventType, HostingMeta) {
    let timestamp = Some(timestamp(row));
    match row.kind.as_str() {
        "account" => (
            EventType::Account,
            HostingMeta {
                timestamp,
                active: row.active,
                status: row.status.clone(),
                ..HostingMeta::default()
            },
        ),
        "identity" => (
            EventType::Identity,
            HostingMeta {
                timestamp,
                handle: row.handle.clone(),
                ..HostingMeta::default()
            },
        ),
        _ => (
            EventType::Record,
            HostingMeta {
                timestamp,
                op: row.op.clone(),
                cid: row.cid.clone().filter(|c| !c.is_empty()),
                ..HostingMeta::default()
            },
        ),
    }
}

/// How a pass ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The batch was full: run again at once.
    More,
    /// Caught up.
    Idle,
    /// A row's transaction failed and is tried again next poll.
    Retry,
    /// The database is unavailable: back off.
    Unavailable,
    /// The stop began; nothing more starts.
    Stopped,
}

/// What a row's transaction did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RowDone {
    /// Events written.
    pub written: usize,
    /// Labelers whose event was refused.
    pub refused: usize,
}

/// Faults a test injects into a row's transaction.
#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct Faults {
    /// Row id → the SQLSTATE raised in its transaction, at every attempt.
    pub(crate) fail: HashMap<i64, &'static str>,
    /// `(row id, labeler)` pairs whose event is refused.
    pub(crate) refuse: HashSet<(i64, i64)>,
}

/// The worker.
#[derive(Debug)]
pub struct HostingWorker {
    pool: PgPool,
    service_did: String,
    /// Row id → its counted failures, in memory only.
    attempts: Mutex<HashMap<i64, u32>>,
    #[cfg(test)]
    pub(crate) faults: Mutex<Faults>,
}

/// Why a pass stopped at a row.
enum Stall {
    Retry,
    Unavailable,
}

impl HostingWorker {
    /// A worker writing its events as `service_did` (the service).
    pub fn new(pool: PgPool, service_did: &str) -> Self {
        Self {
            pool,
            service_did: service_did.to_owned(),
            attempts: Mutex::new(HashMap::new()),
            #[cfg(test)]
            faults: Mutex::new(Faults::default()),
        }
    }

    /// Run passes until the stop: each pass is one unit on the stop's
    /// tracker, so the stop waits for the row in hand (and starts no new
    /// one), while this loop itself is aborted with the other workers.
    pub async fn run(self: Arc<Self>, stop: Stop) {
        let mut backoff = Duration::from_secs(1);
        loop {
            if stop.is_stopping() {
                return;
            }
            let unit = {
                let (me, stop) = (self.clone(), stop.clone());
                stop.clone().spawn(async move { me.pass(&stop).await })
            };
            let outcome = unit.await.unwrap_or(Outcome::Retry);
            let wait = match outcome {
                Outcome::More => {
                    backoff = Duration::from_secs(1);
                    Duration::ZERO
                }
                Outcome::Idle | Outcome::Retry => {
                    backoff = Duration::from_secs(1);
                    POLL
                }
                Outcome::Unavailable => {
                    let w = backoff;
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                    w
                }
                Outcome::Stopped => return,
            };
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                () = stop.stopped() => return,
            }
        }
    }

    /// One pass: the held rows first, then up to [`BATCH`] new rows, from
    /// the cursor as stored.
    pub async fn pass(&self, stop: &Stop) -> Outcome {
        match self.pass_inner(stop).await {
            Ok(o) => o,
            Err(e) if is_unavailable(&e) => {
                tracing::warn!(event = "hosting_events_unavailable", error = %e);
                Outcome::Unavailable
            }
            Err(e) => {
                tracing::warn!(event = "hosting_events_pass_failed", error = %e);
                Outcome::Retry
            }
        }
    }

    async fn pass_inner(&self, stop: &Stop) -> Result<Outcome, sqlx::Error> {
        let mut conn = self.pool.acquire().await?;
        let Some(stored) = read_cursor(&mut conn).await? else {
            // No cursor: the start writes it; nothing to do before that.
            return Ok(Outcome::Idle);
        };
        if stored.off {
            return Ok(Outcome::Idle);
        }
        let mut state = stored.clone();
        let mut committed = stored;

        // The held rows, re-checked first.
        if !state.held.is_empty() {
            let rows: Vec<(Row, bool)> = held_rows(&mut conn, &state.held).await?;
            drop(conn);
            let found: HashSet<i64> = rows.iter().map(|(r, _)| r.id).collect();
            // A held id whose row is gone (a purge deleted it) is dropped.
            state.held.retain(|id| found.contains(id));
            for (row, expired) in rows {
                if stop.is_stopping() {
                    self.flush(&committed, &state).await;
                    return Ok(Outcome::Stopped);
                }
                if plan(&row) == Plan::Write {
                    let mut next = state.clone();
                    next.held.retain(|h| *h != row.id);
                    match self.row(&row, &mut state, &mut committed, next).await {
                        Ok(()) => {}
                        Err(stall) => return Ok(self.stalled(stall, &committed, &state).await),
                    }
                } else if expired {
                    state.held.retain(|h| *h != row.id);
                    tracing::warn!(
                        event = "hosting_event_unverified_skipped",
                        row = row.id,
                        did = %row.did,
                        class = row.verification.as_deref().unwrap_or("none"),
                        reason = "held 24 hours"
                    );
                }
            }
            conn = self.pool.acquire().await?;
        }

        // The new rows, in id order, up to the first one not yet old enough.
        let rows: Vec<(Row, bool)> = sqlx::query_as::<_, RowRipe>(&format!(
            "SELECT {ROW_COLUMNS},
                    received_at < clock_timestamp() - make_interval(secs => $3) AS ripe
             FROM hosting_event WHERE id > $1 ORDER BY id LIMIT $2"
        ))
        .bind(state.id)
        .bind(BATCH)
        .bind(COMMIT_LAG.as_secs_f64())
        .fetch_all(&mut *conn)
        .await?
        .into_iter()
        .map(|r| (r.row, r.flag))
        .collect();
        drop(conn);
        let full = i64::try_from(rows.len()).unwrap_or(BATCH) >= BATCH;
        let mut caught_up = false;
        for (row, ripe) in rows {
            if !ripe {
                caught_up = true;
                break;
            }
            if stop.is_stopping() {
                self.flush(&committed, &state).await;
                return Ok(Outcome::Stopped);
            }
            match plan(&row) {
                Plan::Skip => state.id = row.id,
                Plan::Hold => {
                    state.id = row.id;
                    state.held.push(row.id);
                    while state.held.len() > HELD_MAX {
                        let dropped = state.held.remove(0);
                        tracing::warn!(
                            event = "hosting_event_unverified_skipped",
                            row = dropped,
                            reason = "held list full"
                        );
                    }
                }
                Plan::Write => {
                    let next = Cursor {
                        id: row.id,
                        ..state.clone()
                    };
                    if let Err(stall) = self.row(&row, &mut state, &mut committed, next).await {
                        return Ok(self.stalled(stall, &committed, &state).await);
                    }
                }
            }
        }
        self.flush(&committed, &state).await;
        Ok(if full && !caught_up {
            Outcome::More
        } else {
            Outcome::Idle
        })
    }

    /// Write `row` in its own transaction, with the cursor at `next`; on
    /// success, or once its failures are used up, `state` (and `committed`
    /// when it committed) move to `next`.
    async fn row(
        &self,
        row: &Row,
        state: &mut Cursor,
        committed: &mut Cursor,
        next: Cursor,
    ) -> Result<(), Stall> {
        match self.write_row(row, &next).await {
            Ok(_) => {
                self.forget(row.id);
                *state = next.clone();
                *committed = next;
                Ok(())
            }
            Err(e) if tx_unavailable(&e) => {
                tracing::warn!(event = "hosting_events_unavailable", row = row.id, error = %e);
                Err(Stall::Unavailable)
            }
            Err(e) => {
                let n = self.count(row.id);
                if n < MAX_ATTEMPTS {
                    tracing::warn!(
                        event = "hosting_event_row_retry",
                        row = row.id,
                        did = %row.did,
                        attempt = n,
                        error = %e
                    );
                    return Err(Stall::Retry);
                }
                self.forget(row.id);
                tracing::error!(
                    event = "hosting_event_row_failed",
                    row = row.id,
                    did = %row.did,
                    error = %e
                );
                // Moved past: the next commit (or the pass's flush) stores it.
                *state = next;
                Ok(())
            }
        }
    }

    async fn stalled(&self, stall: Stall, committed: &Cursor, state: &Cursor) -> Outcome {
        match stall {
            Stall::Retry => {
                // What was decided before the row is kept.
                self.flush(committed, state).await;
                Outcome::Retry
            }
            Stall::Unavailable => Outcome::Unavailable,
        }
    }

    /// Store `state` when it moved past `committed` with no row's commit:
    /// one small transaction, no event lock. A failure is logged; the next
    /// pass decides those rows again from the stored cursor.
    async fn flush(&self, committed: &Cursor, state: &Cursor) {
        if committed == state {
            return;
        }
        let r = async {
            let mut tx = crate::db::begin(&self.pool).await?;
            write_cursor(&mut tx, state).await?;
            tx.commit().await
        }
        .await;
        if let Err(e) = r {
            tracing::warn!(event = "hosting_events_cursor_write_failed", error = %e);
        }
    }

    fn count(&self, id: i64) -> u32 {
        let mut a = self
            .attempts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let n = a.entry(id).or_insert(0);
        *n += 1;
        *n
    }

    fn forget(&self, id: i64) {
        self.attempts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&id);
    }

    /// The row's transaction (module docs, steps 1–5).
    async fn write_row(&self, row: &Row, next: &Cursor) -> Result<RowDone, TxError> {
        let mut tx = OrderedTx::begin(&self.pool).await?;
        let mut done = RowDone::default();
        // 1. The DID's row, never for a purging or purged DID.
        let free = tx.lock_tracked_unpurged(&row.did, RowLock::Update).await?;
        self.inject_failure(&mut tx, row.id).await?;
        if free {
            // 2. The reads that decide, before the chain-tip lock.
            let changed = if superseded(tx.conn(), row, next).await? {
                Vec::new()
            } else {
                changes(tx.conn(), row).await?
            };
            if !changed.is_empty() {
                // 3. The chain-tip lock and the clock, before any savepoint.
                lock_for_event(&mut tx, &row.did).await.map_err(event_tx)?;
                tx.db_now().await?;
                // 4. One savepoint per labeler.
                let (kind, meta) = shape(row);
                for key_and_labeler in changed {
                    let (labeler_id, key) = key_and_labeler;
                    let mut ev = Event::new(kind, key.to_subject(), &self.service_did);
                    ev.labeler_id = labeler_id;
                    ev.hosting = Some(meta.clone());
                    tx.savepoint(SAVEPOINT).await?;
                    match self.write_one(&mut tx, row.id, &ev).await {
                        Ok(()) => {
                            tx.release_savepoint(SAVEPOINT).await?;
                            done.written += 1;
                        }
                        Err(EventError::Refused(e)) => {
                            tx.rollback_to_savepoint(SAVEPOINT).await?;
                            tracing::warn!(
                                event = "hosting_event_row_refused",
                                row = row.id,
                                labeler = labeler_id,
                                code = %e.body().error,
                                message = e.body().message.as_deref().unwrap_or("")
                            );
                            done.refused += 1;
                        }
                        Err(EventError::Tx(e)) => return Err(e),
                    }
                }
            }
        }
        // 5. The cursor, then the commit.
        let conn = if tx.holds_chain_tip() {
            tx.after_chain_tip()?
        } else {
            tx.conn()
        };
        write_cursor(conn, next).await?;
        tx.commit().await?;
        Ok(done)
    }

    /// One labeler's event: the hosting checks, then the write.
    async fn write_one(
        &self,
        tx: &mut OrderedTx,
        row_id: i64,
        ev: &Event,
    ) -> Result<(), EventError> {
        if self.refused_by_test(row_id, ev.labeler_id) {
            return Err(EventError::Refused(
                crate::error::XrpcError::invalid_request("refused by the test"),
            ));
        }
        crate::model::hosting::check(ev)?;
        write_event(tx, ev).await?;
        Ok(())
    }

    #[cfg(test)]
    fn refused_by_test(&self, row_id: i64, labeler_id: i64) -> bool {
        self.faults
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .refuse
            .contains(&(row_id, labeler_id))
    }

    #[cfg(not(test))]
    fn refused_by_test(&self, _row_id: i64, _labeler_id: i64) -> bool {
        false
    }

    #[cfg(not(test))]
    async fn inject_failure(&self, _tx: &mut OrderedTx, _row_id: i64) -> Result<(), TxError> {
        Ok(())
    }

    #[cfg(test)]
    async fn inject_failure(&self, tx: &mut OrderedTx, row_id: i64) -> Result<(), TxError> {
        let code = self
            .faults
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .fail
            .get(&row_id)
            .copied();
        if let Some(code) = code {
            sqlx::query(&format!(
                "DO $$ BEGIN RAISE EXCEPTION 'injected' USING ERRCODE = '{code}'; END $$"
            ))
            .execute(tx.conn())
            .await?;
        }
        Ok(())
    }
}

fn event_tx(e: EventError) -> TxError {
    match e {
        EventError::Tx(t) => t,
        // `lock_for_event` refuses nothing; a refusal here is an ordering
        // fault of the caller.
        EventError::Refused(_) => TxError::Order(crate::db::txn::LockOrderError::NeedsChainTip),
    }
}

/// A row with one computed flag.
#[derive(sqlx::FromRow)]
struct RowRipe {
    #[sqlx(flatten)]
    row: Row,
    #[sqlx(rename = "ripe")]
    flag: bool,
}

/// A held row with whether it is past [`HELD_MAX_AGE`].
#[derive(sqlx::FromRow)]
struct RowExpired {
    #[sqlx(flatten)]
    row: Row,
    #[sqlx(rename = "expired")]
    flag: bool,
}

async fn held_rows(conn: &mut PgConnection, held: &[i64]) -> Result<Vec<(Row, bool)>, sqlx::Error> {
    Ok(sqlx::query_as::<_, RowExpired>(&format!(
        "SELECT {ROW_COLUMNS},
                received_at < clock_timestamp() - make_interval(secs => $2) AS expired
         FROM hosting_event WHERE id = ANY($1) ORDER BY id"
    ))
    .bind(held)
    .bind(HELD_MAX_AGE.as_secs_f64())
    .fetch_all(conn)
    .await?
    .into_iter()
    .map(|r| (r.row, r.flag))
    .collect())
}

/// Whether record op `row` is older than one already moved past: a verified
/// `update` or `delete` of the same record with a higher `rev`, at or below
/// the cursor `next` and not held there.
async fn superseded(
    conn: &mut PgConnection,
    row: &Row,
    next: &Cursor,
) -> Result<bool, sqlx::Error> {
    let (Some(uri), Some(rev)) = (row.uri.as_deref(), row.rev.as_deref()) else {
        return Ok(false);
    };
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM hosting_event
                        WHERE did = $1 AND uri = $2 AND kind = 'record'
                          AND op IN ('update', 'delete') AND verification = 'verified'
                          AND rev COLLATE \"C\" > $3 COLLATE \"C\"
                          AND id <= $4 AND id <> ALL($5))",
    )
    .bind(&row.did)
    .bind(uri)
    .bind(rev)
    .bind(next.id)
    .bind(&next.held)
    .fetch_one(conn)
    .await
}

/// Step 2: each labeler holding a status for the row's subject whose event
/// would change something, in `labeler_id` order, with the status row's key.
async fn changes(conn: &mut PgConnection, row: &Row) -> Result<Vec<(i64, StatusKey)>, sqlx::Error> {
    let key = status_key(row);
    let p = key.pred("s");
    let statuses: Vec<(i64, String, String, String, String)> = p
        .bind(sqlx::query_as::<
            sqlx::Postgres,
            (i64, String, String, String, String),
        >(&format!(
            "SELECT s.labeler_id, s.hosting_status, s.did, s.record_path, s.convo_id
             FROM moderation_subject_status s WHERE {} ORDER BY s.labeler_id",
            p.render(1)
        )))
        .fetch_all(&mut *conn)
        .await?;
    let mut out = Vec::new();
    for (labeler_id, hosting_status, did, path, convo) in statuses {
        let key = StatusKey::new(&did, &path, &convo);
        let change = match row.kind.as_str() {
            "account" => {
                crate::model::hosting::folded_account_status(
                    &hosting_status,
                    row.status.as_deref(),
                    row.active.unwrap_or(false),
                ) != hosting_status
            }
            "identity" => identity_changes(conn, row, labeler_id).await?,
            _ => record_changes(conn, row, &path, labeler_id).await?,
        };
        if change {
            out.push((labeler_id, key));
        }
    }
    Ok(out)
}

/// The `identityEvent` rule: the handle differs from the latest
/// `identityEvent`'s on the account in this labeler, or, with none, from the
/// DID's previous `#identity` row.
async fn identity_changes(
    conn: &mut PgConnection,
    row: &Row,
    labeler_id: i64,
) -> Result<bool, sqlx::Error> {
    let latest: Option<Option<String>> = sqlx::query_scalar(&format!(
        "SELECT e.meta->>'handle' FROM moderation_event e
         WHERE e.subject_did = $1 AND {} AND e.action = 'identityEvent' AND e.labeler_id = $2
         ORDER BY e.id DESC LIMIT 1",
        account_event_sql("e")
    ))
    .bind(&row.did)
    .bind(labeler_id)
    .fetch_optional(&mut *conn)
    .await?;
    let before = match latest {
        Some(h) => h,
        None => sqlx::query_scalar::<_, Option<String>>(
            "SELECT handle FROM hosting_event
             WHERE did = $1 AND kind = 'identity' AND id < $2 ORDER BY id DESC LIMIT 1",
        )
        .bind(&row.did)
        .bind(row.id)
        .fetch_optional(&mut *conn)
        .await?
        .flatten(),
    };
    Ok(before != row.handle)
}

/// The `recordEvent` rule: no `recordEvent` with this op and CID on the
/// record in this labeler yet.
async fn record_changes(
    conn: &mut PgConnection,
    row: &Row,
    path: &str,
    labeler_id: i64,
) -> Result<bool, sqlx::Error> {
    let p = Pred::prefixed("e.subject_record_path", 64, path);
    let seen: Option<i32> = p
        .bind(
            sqlx::query_scalar::<sqlx::Postgres, i32>(&format!(
                "SELECT 1 FROM moderation_event e
                 WHERE e.subject_did = $1 AND e.subject_type = 'record'
                   AND e.action = 'recordEvent' AND e.labeler_id = $2
                   AND e.meta->>'op' = $3 AND coalesce(e.meta->>'cid', '') = $4 AND {}
                 LIMIT 1",
                p.render(5)
            ))
            .bind(&row.did)
            .bind(labeler_id)
            .bind(row.op.as_deref().unwrap_or(""))
            .bind(row.cid.as_deref().unwrap_or("")),
        )
        .fetch_optional(&mut *conn)
        .await?;
    Ok(seen.is_none())
}

#[cfg(test)]
mod tests;
