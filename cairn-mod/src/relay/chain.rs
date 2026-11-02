//! Per-relay chains and gaps (, "A DID gap
//! is persisted at once", "Where the chain is written", "Gaps").
//!
//! Each relay keeps its own `relay_chain` row per DID: a commit counts only
//! on the chain of the relay that delivered it, so one relay can never move
//! another's. For a commit whose `rev` is above that relay's `last_rev`:
//!
//! - a `rev` more than 5 minutes past cairn's clock (the database clock):
//!   `relay_future_rev`, `last_rev` unchanged, a DID gap;
//! - the relay's first commit for the DID, or `since` equal to `last_rev`:
//!   `last_rev` moves to `rev`;
//! - `since` later than `last_rev`: `last_rev` moves, and `since` is
//!   remembered as missing with the time first seen (at most 16; past that a
//!   DID gap at once); if the relay does not deliver it within 60 s, the
//!   worker raises a DID gap ([`expire_missing_once`]);
//! - `since` older than `last_rev`, or none: `last_rev` moves, and a DID gap.
//!
//! A commit at or below `last_rev` (a replay) never makes a gap, and fills
//! the missing rev it matches, on its own relay's chain only.
//!
//! A gap is a `relay_gap` row `(did, kind, version)`, every `version` drawn
//! from the `relay_gap_version` sequence, merged to the wider kind (a relay
//! gap is wider than a DID gap), in the same transaction as what found it.
//!
//! The per-day op counter (10,000 per relay and DID) lives in the same row;
//! only the consumer touches it.

use chrono::{DateTime, NaiveDate, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool};

use crate::db::{OrderedTx, RowLock, TxError};

/// A rev this far past cairn's clock is a future rev.
pub const FUTURE_SLACK: TimeDelta = TimeDelta::minutes(5);
/// How long a relay has to deliver a missing rev.
pub const MISSING_DEADLINE: TimeDelta = TimeDelta::seconds(60);
/// The most missing revs remembered per relay and DID.
pub const MAX_MISSING: usize = 16;
/// The most ops written per relay and DID per day.
pub const OPS_PER_DAY: i32 = 10_000;

/// A gap's kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GapKind {
    /// One DID's chain.
    Did,
    /// A whole relay (`OutdatedCursor`, a rejected cursor, an unreadable
    /// frame).
    Relay,
}

impl GapKind {
    /// The column value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Did => "did",
            Self::Relay => "relay",
        }
    }
}

/// A remembered missing rev.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Missing {
    /// The rev.
    pub rev: String,
    /// When first seen (database clock), RFC 3339.
    pub first_seen_at: String,
}

impl Missing {
    fn seen(&self) -> Option<DateTime<Utc>> {
        DateTime::parse_from_rfc3339(&self.first_seen_at)
            .ok()
            .map(|d| d.with_timezone(&Utc))
    }
}

/// The TID alphabet (base32-sortable).
const S32: &[u8] = b"234567abcdefghijklmnopqrstuvwxyz";

/// The timestamp of a TID rev, if it is one.
pub fn tid_time(rev: &str) -> Option<DateTime<Utc>> {
    if rev.len() != 13 {
        return None;
    }
    let mut v: u64 = 0;
    for b in rev.bytes() {
        let d = S32.iter().position(|c| *c == b)? as u64;
        v = v.checked_mul(32)?.checked_add(d)?;
    }
    let micros = (v >> 10) & ((1u64 << 53) - 1);
    DateTime::from_timestamp_micros(i64::try_from(micros).ok()?)
}

/// The TID for `t` (clock id 0), for tests and stubs.
pub fn tid_at(t: DateTime<Utc>) -> String {
    let micros = u64::try_from(t.timestamp_micros()).unwrap_or(0);
    let mut v = micros << 10;
    let mut out = [0u8; 13];
    for slot in out.iter_mut().rev() {
        *slot = S32[(v & 31) as usize];
        v >>= 5;
    }
    String::from_utf8(out.to_vec()).expect("ascii")
}

/// Write (or merge) a gap for `did`, in the caller's transaction, which has
/// taken the DID's `relay_gap` step. Returns the row's new version.
///
/// # Errors
///
/// A database error.
pub async fn write_gap(
    conn: &mut PgConnection,
    did: &str,
    kind: GapKind,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO relay_gap (did, kind, version) VALUES ($1, $2, nextval('relay_gap_version'))
         ON CONFLICT (did) DO UPDATE SET
             version = nextval('relay_gap_version'),
             kind = CASE WHEN relay_gap.kind = 'relay' OR EXCLUDED.kind = 'relay'
                         THEN 'relay' ELSE 'did' END
         RETURNING version",
    )
    .bind(did)
    .bind(kind.as_str())
    .fetch_one(conn)
    .await
}

/// What a commit did to its relay's chain.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StepOutcome {
    /// A DID gap was written.
    pub gap: bool,
    /// The rev was a future rev.
    pub future: bool,
    /// A missing rev was filled.
    pub filled: bool,
}

/// The input of a chain step.
#[derive(Debug, Clone, Copy)]
pub struct StepInput<'a> {
    /// The relay.
    pub relay: &'a str,
    /// The DID.
    pub did: &'a str,
    /// The commit's rev.
    pub rev: &'a str,
    /// The commit's `since`.
    pub since: Option<&'a str>,
    /// Ops counted on the day counter.
    pub counted: i32,
    /// Write a DID gap whatever the chain says (the op cap).
    pub force_gap: bool,
}

/// Ensure the relay's chain row exists (the insert itself is the row's
/// first lock; the caller then takes the step).
///
/// # Errors
///
/// A database error.
pub async fn ensure_row(
    conn: &mut PgConnection,
    relay: &str,
    did: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO relay_chain (relay, did) VALUES ($1, $2) ON CONFLICT (relay, did) DO NOTHING",
    )
    .bind(relay)
    .bind(did)
    .execute(conn)
    .await?;
    Ok(())
}

type Row = (Option<String>, serde_json::Value, Option<NaiveDate>, i32);

/// One commit's chain step, in the caller's transaction, which holds the
/// relay's `relay_chain` row and the DID's `relay_gap` step and read its
/// clock (`now`).
///
/// # Errors
///
/// A database error.
pub async fn step(
    conn: &mut PgConnection,
    input: StepInput<'_>,
    now: DateTime<Utc>,
) -> Result<StepOutcome, sqlx::Error> {
    let (last, missing, ops_day, ops_count): Row = sqlx::query_as(
        "SELECT last_rev, missing_revs, ops_day, ops_count FROM relay_chain
         WHERE relay = $1 AND did = $2",
    )
    .bind(input.relay)
    .bind(input.did)
    .fetch_one(&mut *conn)
    .await?;
    let mut missing: Vec<Missing> = serde_json::from_value(missing).unwrap_or_default();
    let mut last = last;
    let mut out = StepOutcome {
        gap: input.force_gap,
        ..StepOutcome::default()
    };
    let rev = input.rev;
    match last.as_deref() {
        Some(l) if rev <= l => {
            // A replay never makes a gap; a late commit fills its own missing
            // rev.
            let before = missing.len();
            missing.retain(|m| m.rev != rev);
            out.filled = missing.len() < before;
        }
        _ if tid_time(rev).is_some_and(|t| t > now + FUTURE_SLACK) => {
            tracing::warn!(
                event = "relay_future_rev",
                relay = input.relay,
                did = input.did
            );
            out.future = true;
            out.gap = true;
        }
        None => last = Some(rev.to_owned()),
        Some(l) => {
            let l = l.to_owned();
            last = Some(rev.to_owned());
            match input.since {
                Some(s) if s == l => {}
                Some(s) if s > l.as_str() => {
                    if missing.len() >= MAX_MISSING {
                        out.gap = true;
                    } else if !missing.iter().any(|m| m.rev == s) {
                        missing.push(Missing {
                            rev: s.to_owned(),
                            first_seen_at: now.to_rfc3339(),
                        });
                    }
                }
                _ => out.gap = true,
            }
        }
    }
    let today = now.date_naive();
    let count = if ops_day == Some(today) { ops_count } else { 0 };
    sqlx::query(
        "UPDATE relay_chain SET last_rev = $3, missing_revs = $4, ops_day = $5, ops_count = $6
         WHERE relay = $1 AND did = $2",
    )
    .bind(input.relay)
    .bind(input.did)
    .bind(&last)
    .bind(serde_json::to_value(&missing).expect("serializable"))
    .bind(today)
    .bind(count.saturating_add(input.counted))
    .execute(&mut *conn)
    .await?;
    if out.gap {
        write_gap(conn, input.did, GapKind::Did).await?;
    }
    Ok(out)
}

/// Today's op count of the relay for the DID (read without a lock: only
/// this relay's consumer writes it).
///
/// # Errors
///
/// A database error.
pub async fn ops_today(pool: &PgPool, relay: &str, did: &str) -> Result<i32, sqlx::Error> {
    let row: Option<(Option<NaiveDate>, i32, NaiveDate)> = sqlx::query_as(
        "SELECT ops_day, ops_count, (clock_timestamp() AT TIME ZONE 'UTC')::date
         FROM relay_chain WHERE relay = $1 AND did = $2",
    )
    .bind(relay)
    .bind(did)
    .fetch_optional(pool)
    .await?;
    Ok(row.map_or(0, |(d, n, today)| if d == Some(today) { n } else { 0 }))
}

/// A chain step with no per-URI lock (a commit touching no tracked URI, or
/// one over the op cap): the `tracked_account` row `FOR SHARE`, the chain
/// row, the gap row. Returns `None` when the DID has no `tracked_account`
/// row.
///
/// # Errors
///
/// A database error.
pub async fn step_alone(
    pool: &PgPool,
    input: StepInput<'_>,
) -> Result<Option<StepOutcome>, TxError> {
    let mut tx = OrderedTx::begin(pool).await?;
    if !tx
        .lock_tracked_account(input.did, RowLock::Share, false)
        .await?
    {
        tx.rollback().await?;
        return Ok(None);
    }
    ensure_row(tx.conn(), input.relay, input.did).await?;
    tx.lock_relay_chain(input.relay, input.did).await?;
    tx.lock_relay_gap(input.did).await?;
    let now = tx.db_now().await?;
    let out = step(tx.conn(), input, now).await?;
    tx.commit().await?;
    Ok(Some(out))
}

/// A `#sync` of a tracked DID: reset the relay's chain (`last_rev` = the
/// frame's rev, missing revs cleared), write a `sync` hosting row and a
/// gap. Returns false when the DID has no `tracked_account` row.
///
/// # Errors
///
/// A database error.
pub async fn sync_reset(
    pool: &PgPool,
    relay: &str,
    did: &str,
    rev: &str,
    seq: i64,
    time: Option<DateTime<Utc>>,
) -> Result<bool, TxError> {
    let mut tx = OrderedTx::begin(pool).await?;
    if !tx.lock_tracked_account(did, RowLock::Share, false).await? {
        tx.rollback().await?;
        return Ok(false);
    }
    ensure_row(tx.conn(), relay, did).await?;
    tx.lock_relay_chain(relay, did).await?;
    tx.lock_relay_gap(did).await?;
    let now = tx.db_now().await?;
    sqlx::query(
        "UPDATE relay_chain SET last_rev = $3, missing_revs = '[]' WHERE relay = $1 AND did = $2",
    )
    .bind(relay)
    .bind(did)
    .bind(rev)
    .execute(tx.conn())
    .await?;
    sqlx::query(
        "INSERT INTO hosting_event (did, kind, rev, relay, seq, event_time, received_at)
         VALUES ($1, 'sync', $2, $3, $4, $5, $6)",
    )
    .bind(did)
    .bind(rev)
    .bind(relay)
    .bind(seq)
    .bind(time)
    .bind(now)
    .execute(tx.conn())
    .await?;
    write_gap(tx.conn(), did, GapKind::Did).await?;
    tx.commit().await?;
    Ok(true)
}

/// A gap for one DID in a short transaction of its own (`tracked_account`
/// `FOR SHARE`, then the gap row). Returns false when the DID has no
/// `tracked_account` row.
///
/// # Errors
///
/// A database error.
pub async fn gap_alone(pool: &PgPool, did: &str, kind: GapKind) -> Result<bool, TxError> {
    let mut tx = OrderedTx::begin(pool).await?;
    if !tx.lock_tracked_account(did, RowLock::Share, false).await? {
        tx.rollback().await?;
        return Ok(false);
    }
    tx.lock_relay_gap(did).await?;
    write_gap(tx.conn(), did, kind).await?;
    tx.commit().await?;
    Ok(true)
}

/// A relay gap: one `relay_gap` row per tracked DID, each in its own short
/// transaction. Returns how many were written.
///
/// # Errors
///
/// A database error.
pub async fn relay_gap(pool: &PgPool, relay: &str) -> Result<usize, TxError> {
    tracing::warn!(event = "relay_gap_relay_wide", relay);
    let dids: Vec<String> = sqlx::query_scalar("SELECT did FROM tracked_account ORDER BY did")
        .fetch_all(pool)
        .await?;
    let mut n = 0;
    for did in dids {
        if gap_alone(pool, &did, GapKind::Relay).await? {
            n += 1;
        }
    }
    Ok(n)
}

/// The worker's pass over missing revs: each one past its 60 s deadline is
/// removed from its relay's chain and raised as a DID gap, in one short
/// transaction (`tracked_account` `FOR SHARE`, the chain row, the gap row),
/// so it is raised once. Returns how many chains raised a gap.
///
/// # Errors
///
/// A database error.
pub async fn expire_missing_once(pool: &PgPool) -> Result<usize, TxError> {
    let due: Vec<(String, String)> = sqlx::query_as(
        "SELECT relay, did FROM relay_chain c
         WHERE EXISTS (SELECT 1 FROM jsonb_array_elements(c.missing_revs) m
                       WHERE (m->>'first_seen_at')::timestamptz + interval '60 seconds'
                             <= clock_timestamp())",
    )
    .fetch_all(pool)
    .await?;
    let mut raised = 0;
    for (relay, did) in due {
        let mut tx = OrderedTx::begin(pool).await?;
        if !tx.lock_tracked_account(&did, RowLock::Share, false).await? {
            tx.rollback().await?;
            continue;
        }
        tx.lock_relay_chain(&relay, &did).await?;
        tx.lock_relay_gap(&did).await?;
        let now = tx.db_now().await?;
        let v: serde_json::Value = sqlx::query_scalar(
            "SELECT missing_revs FROM relay_chain WHERE relay = $1 AND did = $2",
        )
        .bind(&relay)
        .bind(&did)
        .fetch_one(tx.conn())
        .await?;
        let mut missing: Vec<Missing> = serde_json::from_value(v).unwrap_or_default();
        let before = missing.len();
        // An entry whose time does not parse is expired (raised, not kept).
        missing.retain(|m| m.seen().is_some_and(|t| t + MISSING_DEADLINE > now));
        if missing.len() == before {
            tx.rollback().await?;
            continue;
        }
        sqlx::query("UPDATE relay_chain SET missing_revs = $3 WHERE relay = $1 AND did = $2")
            .bind(&relay)
            .bind(&did)
            .bind(serde_json::to_value(&missing).expect("serializable"))
            .execute(tx.conn())
            .await?;
        write_gap(tx.conn(), &did, GapKind::Did).await?;
        tx.commit().await?;
        raised += 1;
    }
    Ok(raised)
}
