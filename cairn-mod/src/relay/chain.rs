//! Per-relay chains and gaps.
//!
//! Each relay keeps its own `relay_chain` row per DID: a commit counts only
//! on the chain of the relay that delivered it, so one relay can never move
//! another's. For a commit whose `rev` is above that relay's `last_rev`:
//!
//! - a `rev` more than 5 minutes past cairn's clock (the database clock):
//!   `relay_future_rev`, `last_rev` unchanged, a DID gap;
//! - a `rev` that is not a TID ([`tid_time`]: 13 base32-sortable
//!   characters, the first of `234567ab`): `relay_invalid_rev`, `last_rev`
//!   unchanged, a DID gap;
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
//! **Which frames step.** A frame with a
//! commit-level keyless failure takes no step: [`count_only`] updates the
//! day counter and leaves `last_rev`, `missing_revs` and `last_data`
//! alone. A frame whose signature verified now steps with
//! [`Data::Verified`]: first the `prevData` check (`since` = `last_rev`, the
//! frame carries `prevData`, `last_data` is set, and they differ:
//! `relay_prevdata_mismatch`, a DID gap), then `last_data` = the commit's
//! `data` when the step moves `last_rev`. Any other step ([`Data::Unverified`]:
//! a pending or unchecked frame, the op cap's forced gap) clears
//! `last_data` when it moves `last_rev`. A `#sync` resets the chain only
//! when verified, above `last_rev` and not in the future ([`sync_reset`]).
//!
//! A gap is a `relay_gap` row `(did, kind, version)`, every `version` drawn
//! from the `relay_gap_version` sequence, merged to the wider kind (a relay
//! gap is wider than a DID gap), in the same transaction as what found it.
//!
//! The per-day op counter (10,000 per relay and DID) lives in the same row;
//! only the consumer touches it.

use chrono::{DateTime, NaiveDate, TimeDelta, Utc};
use proto_blue::lex_data::Cid;
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool};

use super::verify::Class;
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

/// The first characters a TID may start with: its 64-bit value has the top
/// bit 0, so the first of the 13 base32 digits (65 bits) is at most `b`.
const TID_FIRST: &[u8] = b"234567ab";

/// The timestamp of a TID rev, if it is one: exactly 13 characters of the
/// base32-sortable alphabet, the first one of `234567ab`; the timestamp is
/// the value shifted right by 10, unmasked, so string order and time order
/// agree. Anything else, a
/// top-bit rev (`c`–`z` first) included, is not a TID.
pub fn tid_time(rev: &str) -> Option<DateTime<Utc>> {
    let bytes = rev.as_bytes();
    if bytes.len() != 13 || !TID_FIRST.contains(&bytes[0]) {
        return None;
    }
    let mut v: u64 = 0;
    for b in bytes {
        let d = S32.iter().position(|c| c == b)? as u64;
        v = v.checked_mul(32)?.checked_add(d)?;
    }
    DateTime::from_timestamp_micros(i64::try_from(v >> 10).ok()?)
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
    /// The step moved `last_rev`.
    pub moved: bool,
    /// The `prevData` check found a mismatch (a DID gap).
    pub prevdata_mismatch: bool,
}

/// What a stepping frame's commit-level result lets the step do with
/// `last_data`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Data<'a> {
    /// The signature verified now: the `prevData` check, then `last_data` =
    /// `data` when the step moves `last_rev`.
    Verified {
        /// The commit's `data`.
        data: &'a Cid,
        /// The frame's `prevData` (unsigned), when it carries one.
        prev_data: Option<&'a Cid>,
    },
    /// Not verified now (`pending`, `unchecked`, or the op cap's forced
    /// step): `last_data` is cleared when the step moves `last_rev`.
    Unverified,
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
    /// The frame's commit-level result, for `last_data`.
    pub data: Data<'a>,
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

type Row = (
    Option<String>,
    serde_json::Value,
    Option<NaiveDate>,
    i32,
    Option<String>,
);

/// One commit's chain step, in the caller's transaction, which holds the
/// relay's `relay_chain` row and the DID's `relay_gap` step and read its
/// clock (`now`). Only a frame that passed its commit-level keyless checks
/// steps (a keyless failure takes [`count_only`]); `input.data` decides
/// the `prevData` check and `last_data` (module docs).
///
/// # Errors
///
/// A database error.
pub async fn step(
    conn: &mut PgConnection,
    input: StepInput<'_>,
    now: DateTime<Utc>,
) -> Result<StepOutcome, sqlx::Error> {
    let (last, missing, ops_day, ops_count, last_data): Row = sqlx::query_as(
        "SELECT last_rev, missing_revs, ops_day, ops_count, last_data FROM relay_chain
         WHERE relay = $1 AND did = $2",
    )
    .bind(input.relay)
    .bind(input.did)
    .fetch_one(&mut *conn)
    .await?;
    let mut missing: Vec<Missing> = serde_json::from_value(missing).unwrap_or_default();
    let before = last.clone();
    let mut last = last;
    let mut out = StepOutcome {
        gap: input.force_gap,
        ..StepOutcome::default()
    };
    // The `prevData` continuity check: unsigned, so a forger gains
    // only a gap.
    if let Data::Verified {
        prev_data: Some(prev),
        ..
    } = input.data
        && input.since.is_some()
        && input.since == last.as_deref()
        && let Some(ld) = &last_data
        && *ld != prev.to_string_base32()
    {
        tracing::warn!(
            event = "relay_prevdata_mismatch",
            relay = input.relay,
            did = input.did
        );
        out.prevdata_mismatch = true;
        out.gap = true;
    }
    let rev = input.rev;
    match last.as_deref() {
        Some(l) if rev <= l => {
            // A replay never makes a gap; a late commit fills its own missing
            // rev.
            let before = missing.len();
            missing.retain(|m| m.rev != rev);
            out.filled = missing.len() < before;
        }
        // Above `last_rev` (or the first commit) but not a TID: it has no
        // time, and as a string it can sort above every genuine rev (a
        // top-bit rev), so it never moves `last_rev`; a DID gap, as for a
        // future rev.
        _ if tid_time(rev).is_none() => {
            tracing::warn!(
                event = "relay_invalid_rev",
                relay = input.relay,
                did = input.did
            );
            out.gap = true;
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
    // `last_data` is the `data` of the verified commit at `last_rev`, and
    // null whenever anything else last moved it; a step that leaves
    // `last_rev` alone leaves it alone.
    out.moved = last != before;
    let last_data = if out.moved {
        match input.data {
            Data::Verified { data, .. } => Some(data.to_string_base32()),
            Data::Unverified => None,
        }
    } else {
        last_data
    };
    let today = now.date_naive();
    let count = if ops_day == Some(today) { ops_count } else { 0 };
    sqlx::query(
        "UPDATE relay_chain SET last_rev = $3, missing_revs = $4, ops_day = $5, ops_count = $6,
             last_data = $7
         WHERE relay = $1 AND did = $2",
    )
    .bind(input.relay)
    .bind(input.did)
    .bind(&last)
    .bind(serde_json::to_value(&missing).expect("serializable"))
    .bind(today)
    .bind(count.saturating_add(input.counted))
    .bind(&last_data)
    .execute(&mut *conn)
    .await?;
    if out.gap {
        write_gap(conn, input.did, GapKind::Did).await?;
    }
    Ok(out)
}

/// A frame with a commit-level keyless failure: its tracked ops are
/// counted on the relay's day counter, in the caller's transaction (which
/// holds the `relay_chain` row and read `now`); `last_rev`, `missing_revs`
/// and `last_data` are not touched. The DID gap is the caller's (each
/// refused op writes it).
///
/// # Errors
///
/// A database error.
pub async fn count_only(
    conn: &mut PgConnection,
    relay: &str,
    did: &str,
    counted: i32,
    now: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE relay_chain SET
             ops_count = least(CASE WHEN ops_day = $3 THEN ops_count ELSE 0 END::bigint + $4,
                               2147483647)::int,
             ops_day = $3
         WHERE relay = $1 AND did = $2",
    )
    .bind(relay)
    .bind(did)
    .bind(now.date_naive())
    .bind(i64::from(counted))
    .execute(conn)
    .await?;
    Ok(())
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
    if !tx.lock_tracked_unpurged(input.did, RowLock::Share).await? {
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

/// A `#sync` of a tracked DID, as checked.
#[derive(Debug, Clone, Copy)]
pub struct SyncRow<'a> {
    /// The delivering relay.
    pub relay: &'a str,
    /// The DID.
    pub did: &'a str,
    /// The frame's rev.
    pub rev: &'a str,
    /// The relay's sequence number.
    pub seq: i64,
    /// The frame's own time.
    pub time: Option<DateTime<Utc>>,
    /// Its class: `verified`, `unchecked`, or a keyless failure.
    pub class: Class,
    /// The commit CID (the CAR's first root), canonical base32, when the
    /// CAR has one.
    pub commit_cid: Option<&'a str>,
    /// For a `verified` `#sync`, the commit's `data`.
    pub data: Option<&'a Cid>,
}

/// What a `#sync` did to its relay's chain.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SyncStep {
    /// The chain was reset.
    pub reset: bool,
}

/// A `#sync` of a tracked DID: a `sync` hosting row with its class and a DID gap, always; the
/// relay's chain is reset (`last_rev` = the signed rev, missing revs
/// cleared, `last_data` = the commit's `data`) only when the `#sync`
/// verified, its rev is above `last_rev` (or there is none) and not more
/// than [`FUTURE_SLACK`] past the database clock. A rev that is not a TID
/// is logged `relay_invalid_rev`. Returns `None` when the DID has no
/// `tracked_account` row.
///
/// # Errors
///
/// A database error.
pub async fn sync_reset(pool: &PgPool, s: &SyncRow<'_>) -> Result<Option<SyncStep>, TxError> {
    let (relay, did, rev) = (s.relay, s.did, s.rev);
    let mut tx = OrderedTx::begin(pool).await?;
    if !tx.lock_tracked_unpurged(did, RowLock::Share).await? {
        tx.rollback().await?;
        return Ok(None);
    }
    ensure_row(tx.conn(), relay, did).await?;
    tx.lock_relay_chain(relay, did).await?;
    tx.lock_relay_gap(did).await?;
    let now = tx.db_now().await?;
    let last: Option<String> =
        sqlx::query_scalar("SELECT last_rev FROM relay_chain WHERE relay = $1 AND did = $2")
            .bind(relay)
            .bind(did)
            .fetch_one(tx.conn())
            .await?;
    let at = tid_time(rev);
    if at.is_none() {
        // Never a reset (it could sort above every genuine rev).
        tracing::warn!(event = "relay_invalid_rev", relay, did);
    }
    let future = at.is_some_and(|t| t > now + FUTURE_SLACK);
    let verified = match (s.class, s.data) {
        (Class::Verified, Some(data)) => Some(data),
        _ => None,
    };
    if verified.is_some() && future {
        tracing::warn!(event = "relay_future_rev", relay, did);
    }
    let above = last.as_deref().is_none_or(|l| rev > l);
    let mut out = SyncStep::default();
    if let Some(data) = verified
        && at.is_some()
        && !future
        && above
    {
        sqlx::query(
            "UPDATE relay_chain SET last_rev = $3, missing_revs = '[]', last_data = $4
             WHERE relay = $1 AND did = $2",
        )
        .bind(relay)
        .bind(did)
        .bind(rev)
        .bind(data.to_string_base32())
        .execute(tx.conn())
        .await?;
        out.reset = true;
    }
    sqlx::query(
        "INSERT INTO hosting_event
             (did, kind, rev, relay, seq, event_time, received_at, verification, evidence_at,
              commit_cid, signed_rev)
         VALUES ($1, 'sync', $2, $3, $4, $5, $6, $7, $6, $8, $9)",
    )
    .bind(did)
    .bind(rev)
    .bind(relay)
    .bind(s.seq)
    .bind(s.time)
    .bind(now)
    .bind(s.class.as_str())
    .bind(s.commit_cid)
    .bind(verified.map(|_| rev))
    .execute(tx.conn())
    .await?;
    write_gap(tx.conn(), did, GapKind::Did).await?;
    tx.commit().await?;
    Ok(Some(out))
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
    if !tx.lock_tracked_unpurged(did, RowLock::Share).await? {
        tx.rollback().await?;
        return Ok(false);
    }
    tx.lock_relay_gap(did).await?;
    write_gap(tx.conn(), did, kind).await?;
    tx.commit().await?;
    Ok(true)
}

/// A relay gap: one `relay_gap` row per tracked DID, each in its own short
/// transaction. Returns how many were written. One DID's failure does not
/// keep the later ones from theirs; the gap as a whole then fails, so the
/// caller writes it again.
///
/// # Errors
///
/// A database error: some DIDs have no gap row.
pub async fn relay_gap(pool: &PgPool, relay: &str) -> Result<usize, TxError> {
    tracing::warn!(event = "relay_gap_relay_wide", relay);
    let dids: Vec<String> = sqlx::query_scalar("SELECT did FROM tracked_account ORDER BY did")
        .fetch_all(pool)
        .await?;
    let mut n = 0;
    let mut failed = None;
    for did in dids {
        match gap_alone(pool, &did, GapKind::Relay).await {
            Ok(true) => n += 1,
            Ok(false) => {}
            Err(e) => {
                if unavailable(&e) {
                    return Err(e);
                }
                tracing::warn!(event = "relay_gap_write_failed", relay, did = %did, error = %e);
                failed = Some(e);
            }
        }
    }
    failed.map_or(Ok(n), Err)
}

/// The worker's pass over missing revs: each one past its 60 s deadline is
/// removed from its relay's chain and raised as a DID gap, in one short
/// transaction (`tracked_account` `FOR SHARE`, the chain row, the gap row),
/// so it is raised once. A chain that fails is logged and left for the next
/// pass, and the later ones go on. Returns how many chains raised a gap.
///
/// # Errors
///
/// The database cannot be reached, or the due chains could not be read.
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
        match expire_missing(pool, &relay, &did).await {
            Ok(true) => raised += 1,
            Ok(false) => {}
            Err(e) if unavailable(&e) => return Err(e),
            Err(e) => {
                tracing::warn!(event = "relay_missing_rev_failed", relay = %relay, did = %did, error = %e);
            }
        }
    }
    Ok(raised)
}

/// Whether `e` means the database cannot be reached, so the rows after this
/// one would fail too.
fn unavailable(e: &TxError) -> bool {
    matches!(e, TxError::Db(e) if crate::error::unavailable_sqlstate(e).is_some())
}

/// [`expire_missing_once`] for one chain. Whether it raised a gap.
async fn expire_missing(pool: &PgPool, relay: &str, did: &str) -> Result<bool, TxError> {
    let mut tx = OrderedTx::begin(pool).await?;
    if !tx.lock_tracked_unpurged(did, RowLock::Share).await? {
        tx.rollback().await?;
        return Ok(false);
    }
    tx.lock_relay_chain(relay, did).await?;
    tx.lock_relay_gap(did).await?;
    let now = tx.db_now().await?;
    let v: serde_json::Value =
        sqlx::query_scalar("SELECT missing_revs FROM relay_chain WHERE relay = $1 AND did = $2")
            .bind(relay)
            .bind(did)
            .fetch_one(tx.conn())
            .await?;
    let mut missing: Vec<Missing> = serde_json::from_value(v).unwrap_or_default();
    let before = missing.len();
    // An entry whose time does not parse is expired (raised, not kept).
    missing.retain(|m| m.seen().is_some_and(|t| t + MISSING_DEADLINE > now));
    if missing.len() == before {
        tx.rollback().await?;
        return Ok(false);
    }
    sqlx::query("UPDATE relay_chain SET missing_revs = $3 WHERE relay = $1 AND did = $2")
        .bind(relay)
        .bind(did)
        .bind(serde_json::to_value(&missing).expect("serializable"))
        .execute(tx.conn())
        .await?;
    write_gap(tx.conn(), did, GapKind::Did).await?;
    tx.commit().await?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_genuine_current_tid_decodes_to_its_time() {
        let t = DateTime::from_timestamp_micros(Utc::now().timestamp_micros()).unwrap();
        let tid = tid_at(t);
        assert_eq!(tid.len(), 13);
        assert!(TID_FIRST.contains(&tid.as_bytes()[0]));
        assert_eq!(tid_time(&tid), Some(t));
        // A real-world TID shape; `0`, `1`, `8` and `9` are not in the
        // alphabet.
        assert!(tid_time("3kaaaaaaaaa43").is_some());
        assert_eq!(tid_time("3kaaaaaaaaa21"), None);
    }

    #[test]
    fn first_characters_c_to_z_are_not_tids() {
        let suffix = &tid_at(Utc::now())[1..];
        for c in "cdefghijklmnopqrstuvwxyz".chars() {
            let rev = format!("{c}{suffix}");
            assert_eq!(tid_time(&rev), None, "{rev}");
        }
        for c in "234567ab".chars() {
            assert!(tid_time(&format!("{c}{suffix}")).is_some(), "{c}");
        }
        // The largest TID: top bit 0, every other bit set.
        assert!(tid_time("bzzzzzzzzzzzz").is_some());
        // Wrong length or alphabet.
        for bad in [
            "3k",
            "3kaaaaaaaaa2",
            "3kaaaaaaaaa211",
            "3KAAAAAAAAA21",
            "3kaaaaaaaaa1!",
        ] {
            assert_eq!(tid_time(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_far_future_valid_tid_is_in_the_future() {
        let now = Utc::now();
        let far = tid_at(now + TimeDelta::days(3650));
        let t = tid_time(&far).unwrap();
        assert!(t > now + FUTURE_SLACK);
        // String order and time order agree across valid TIDs.
        let near = tid_at(now);
        assert!(far > near);
        assert!(tid_time("bzzzzzzzzzzzz").unwrap() > t);
    }
}
