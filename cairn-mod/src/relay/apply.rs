//! What the relay consumer writes (, "Where the
//! chain is written").
//!
//! - **A commit touching tracked URIs:** one short transaction per URI, in
//!   ascending URI order, each under the URI's lock: a `hosting_event` row
//!   per op, unique on `(did, uri, rev, op, cid)` (a unique conflict is a
//!   copy, already applied); for a create or update whose block the CAR
//!   carries, the block stored as a `relay` version (`source_asserted`,
//!   `source_relay`), CID-checked, never as live state; and a follow-up read
//!   queued when the op is new. The relay's chain step for the DID
//!   ([`chain::step`], with any gap it finds) is in the last of those
//!   transactions. New ops beside a same-rev op of another CID log
//!   `relay_conflicting_op`, below an applied rev `relay_out_of_order`.
//! - **Bounds:** a block over 2 MiB is refused (`relay_block_too_large`); at
//!   most 20 unraised versions per URI and relay are kept
//!   (`relay_version_cap`); past 10,000 ops a day per relay and DID the ops
//!   are counted, not written, and a DID gap is written (`relay_op_cap`).
//! - **A commit touching no tracked URI of a tracked DID:** the chain step
//!   alone, in a short transaction that takes the `tracked_account` row
//!   `FOR SHARE` first.
//! - **`#account` / `#identity` of a tracked DID:** one row each, in a short
//!   transaction after the `tracked_account` row `FOR SHARE`.
//!
//! Every time is the transaction's one database clock read, after its locks.
//! Nothing here writes record content outside `subject_snapshot`, and nothing
//! is logged from a value.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use proto_blue::lex_data::Cid;
use sqlx::{PgConnection, PgPool};

use super::car_index::CarIndex;
use super::chain::{self, StepInput};
use super::frame::{Action, Commit, Op};
use super::tracked::{Class, TrackedSet};
use crate::db::{OrderedTx, RowLock, TxError};
use crate::model::record::{decode_block, value_to_json};
use crate::model::snapshot::{NewVersion, Provenance, SourceKind, Stored, store_version};

/// The largest record block stored.
pub const MAX_BLOCK_BYTES: usize = 2 * 1024 * 1024;
/// The most unraised versions kept per URI and relay.
pub const MAX_UNRAISED_VERSIONS: i64 = 20;

/// What one commit wrote.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommitApplied {
    /// New `hosting_event` rows.
    pub written: usize,
    /// Ops that were copies (their row already existed).
    pub copies: usize,
    /// Blocks stored (or already held).
    pub stored: usize,
    /// Blocks dropped by the CID or shape check.
    pub dropped: usize,
    /// Whether the relay's chain row was written.
    pub chain: bool,
    /// A DID gap was written.
    pub gap: bool,
    /// Over the day's op cap: ops counted, not written.
    pub capped: bool,
    /// Some op or the DID is pending: the frame must be held.
    pub hold: bool,
}

/// Apply the tracked part of `c` from `relay`.
///
/// # Errors
///
/// A database error (the frame is not counted processed, so it is retried).
pub async fn apply_commit(
    pool: &PgPool,
    relay: &str,
    c: &Commit,
    tracked: &TrackedSet,
) -> Result<CommitApplied, TxError> {
    let did = c.repo.as_str();
    let mut out = CommitApplied::default();
    let mut by_uri: BTreeMap<String, Vec<&Op>> = BTreeMap::new();
    for op in &c.ops {
        let uri = op.uri(did);
        match tracked.uri_class(&uri) {
            Class::Tracked => by_uri.entry(uri).or_default().push(op),
            Class::Pending => out.hold = true,
            Class::Untracked => {}
        }
    }
    let did_class = tracked.did_class(did);
    out.hold |= did_class == Class::Pending;
    let counted = i32::try_from(by_uri.values().map(Vec::len).sum::<usize>()).unwrap_or(i32::MAX);
    let input = StepInput {
        relay,
        did,
        rev: &c.rev,
        since: c.since.as_deref(),
        counted,
        force_gap: false,
    };
    if by_uri.is_empty() {
        if did_class == Class::Tracked
            && let Some(step) = chain::step_alone(pool, input).await?
        {
            out.chain = true;
            out.gap = step.gap;
        }
        return Ok(out);
    }
    // Past 10,000 ops a day from this relay for this DID, its ops are
    // counted, not written, and a DID gap is written.
    if chain::ops_today(pool, relay, did)
        .await?
        .saturating_add(counted)
        > chain::OPS_PER_DAY
    {
        tracing::warn!(event = "relay_op_cap", relay, did);
        out.capped = true;
        if let Some(step) = chain::step_alone(
            pool,
            StepInput {
                force_gap: true,
                ..input
            },
        )
        .await?
        {
            out.chain = true;
            out.gap = step.gap;
        }
        return Ok(out);
    }
    let last = by_uri.len() - 1;
    // One hash-checked block index per frame.
    let mut blocks = CarIndex::new(&c.blocks);
    for (i, (uri, ops)) in by_uri.into_iter().enumerate() {
        let mut tx = OrderedTx::begin(pool).await?;
        tx.lock_uri(&uri).await?;
        if i == last {
            chain::ensure_row(tx.conn(), relay, did).await?;
            tx.lock_relay_chain(relay, did).await?;
            tx.lock_relay_gap(did).await?;
        }
        let now = tx.db_now().await?;
        let mut new_op = false;
        for op in ops {
            let new = insert_record_op(tx.conn(), relay, c, op, &uri, now).await?;
            if new {
                out.written += 1;
                new_op = true;
            } else {
                out.copies += 1;
            }
            if let Some(cid) = &op.cid
                && op.action != Action::Delete
            {
                match store_block(tx.conn(), relay, c, &mut blocks, op, &uri, cid).await? {
                    Some(Stored::Version { .. }) => out.stored += 1,
                    Some(Stored::Dropped) => out.dropped += 1,
                    None => {}
                }
            }
        }
        if new_op {
            queue_followup(tx.conn(), &uri, did, now).await?;
        }
        if i == last {
            let step = chain::step(tx.conn(), input, now).await?;
            out.gap = step.gap;
            out.chain = true;
        }
        tx.commit().await?;
    }
    Ok(out)
}

async fn insert_record_op(
    conn: &mut PgConnection,
    relay: &str,
    c: &Commit,
    op: &Op,
    uri: &str,
    now: DateTime<Utc>,
) -> Result<bool, sqlx::Error> {
    let cid = op
        .cid
        .as_ref()
        .map_or_else(String::new, Cid::to_string_base32);
    let id: Option<i64> = sqlx::query_scalar(
        "INSERT INTO hosting_event
             (did, uri, kind, op, cid, rev, relay, seq, event_time, received_at)
         VALUES ($1, $2, 'record', $3, $4, $5, $6, $7, $8, $9)
         ON CONFLICT (did, uri, rev, op, cid) WHERE kind = 'record' DO NOTHING
         RETURNING id",
    )
    .bind(&c.repo)
    .bind(uri)
    .bind(op.action.as_str())
    .bind(&cid)
    .bind(&c.rev)
    .bind(relay)
    .bind(c.seq)
    .bind(c.time)
    .bind(now)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(id) = id else {
        return Ok(false);
    };
    // A new op beside another with the same rev and a different CID (one is
    // forged, or the repo forked), or below an op already applied: written
    // all the same, and logged.
    let (newer, conflicting): (Option<bool>, Option<bool>) = sqlx::query_as(
        "SELECT bool_or(rev > $3), bool_or(rev = $3 AND op = $4 AND cid <> $5)
         FROM hosting_event
         WHERE did = $1 AND uri = $2 AND kind = 'record' AND id <> $6",
    )
    .bind(&c.repo)
    .bind(uri)
    .bind(&c.rev)
    .bind(op.action.as_str())
    .bind(&cid)
    .bind(id)
    .fetch_one(conn)
    .await?;
    if conflicting == Some(true) {
        tracing::warn!(event = "relay_conflicting_op", relay, uri);
    }
    if newer == Some(true) {
        tracing::info!(event = "relay_out_of_order", relay, uri);
    }
    Ok(true)
}

/// Store the op's block, if the CAR carries a section under its CID that
/// hashes to it (the frame's [`CarIndex`]). `None` when there is no such
/// block.
async fn store_block(
    conn: &mut PgConnection,
    relay: &str,
    c: &Commit,
    blocks: &mut CarIndex<'_>,
    op: &Op,
    uri: &str,
    cid: &Cid,
) -> Result<Option<Stored>, sqlx::Error> {
    let Some(block) = blocks.block(cid) else {
        // Sections under the CID, none hashing to it: a forged or corrupt
        // block, dropped and logged as  did.
        if blocks.carries(cid) {
            tracing::warn!(
                event = "snapshot_cid_unverified",
                uri,
                source = "relay",
                relay,
                reason = "hash_mismatch"
            );
            return Ok(Some(Stored::Dropped));
        }
        return Ok(None);
    };
    if block.len() > MAX_BLOCK_BYTES {
        tracing::warn!(event = "relay_block_too_large", relay, uri);
        return Ok(Some(Stored::Dropped));
    }
    // At most 20 versions no stronger source raised, per URI and relay; past
    // that this relay's new blocks for the URI are not stored.
    let cid_text = cid.to_string_base32();
    let (held, unraised): (bool, i64) = sqlx::query_as(
        "SELECT bool_or(cid = $3) IS TRUE,
                count(*) FILTER (WHERE source_relay = $2 AND provenance = 'source_asserted')
         FROM subject_snapshot WHERE uri = $1",
    )
    .bind(uri)
    .bind(relay)
    .bind(&cid_text)
    .fetch_one(&mut *conn)
    .await?;
    if !held && unraised >= MAX_UNRAISED_VERSIONS {
        tracing::warn!(event = "relay_version_cap", relay, uri);
        return Ok(None);
    }
    // The block must be canonical DAG-CBOR of a record of the op's
    // collection; the store recomputes its CID against the op's.
    let value = match decode_block(block) {
        Ok(v) if v.type_name() == Some(op.collection.as_str()) => v,
        _ => {
            tracing::warn!(
                event = "snapshot_cid_unverified",
                uri,
                source = "relay",
                relay,
                reason = "invalid_value"
            );
            return Ok(Some(Stored::Dropped));
        }
    };
    let json = value_to_json(&value);
    store_version(
        conn,
        NewVersion {
            uri,
            did: &c.repo,
            given_cid: Some(&cid_text),
            value: &json,
            source: SourceKind::Relay,
            provenance: Provenance::SourceAsserted,
            e5_fallback: false,
            source_relay: Some(relay),
            indexed_at: None,
            intake: false,
        },
    )
    .await
    .map(Some)
}

/// Queue a follow-up read of `uri`: one pending read per
/// URI, due at the later of now and the last read plus 5 minutes; a merge
/// never moves a due time later and resets the attempt count.
pub(crate) async fn queue_followup(
    conn: &mut PgConnection,
    uri: &str,
    did: &str,
    now: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO subject_record_state (uri, did) VALUES ($1, $2) ON CONFLICT (uri) DO NOTHING",
    )
    .bind(uri)
    .bind(did)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE subject_record_state SET
             relay_followup_due = CASE
                 WHEN relay_followup_due = '-infinity'
                     THEN greatest($2, relay_followup_last_at + interval '5 minutes')
                 ELSE least(relay_followup_due,
                            greatest($2, relay_followup_last_at + interval '5 minutes'))
                 END,
             relay_followup_attempts = 0
         WHERE uri = $1",
    )
    .bind(uri)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

/// An `#account` or `#identity` frame's row.
#[derive(Debug, Clone)]
pub struct AccountRow<'a> {
    /// `account` or `identity`.
    pub kind: &'static str,
    /// The DID.
    pub did: &'a str,
    /// `#account`: active.
    pub active: Option<bool>,
    /// `#account`: status.
    pub status: Option<&'a str>,
    /// `#identity`: the handle.
    pub handle: Option<&'a str>,
    /// The relay's sequence number.
    pub seq: i64,
    /// The frame's time.
    pub time: Option<DateTime<Utc>>,
}

/// Write an `#account` / `#identity` row for a tracked DID. Returns whether
/// it was written (the DID has a `tracked_account` row).
///
/// # Errors
///
/// A database error.
pub async fn apply_account(
    pool: &PgPool,
    relay: &str,
    row: &AccountRow<'_>,
) -> Result<bool, TxError> {
    let mut tx = OrderedTx::begin(pool).await?;
    if !tx
        .lock_tracked_account(row.did, RowLock::Share, false)
        .await?
    {
        tx.rollback().await?;
        return Ok(false);
    }
    let now = tx.db_now().await?;
    sqlx::query(
        "INSERT INTO hosting_event
             (did, kind, status, active, handle, relay, seq, event_time, received_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(row.did)
    .bind(row.kind)
    .bind(row.status)
    .bind(row.active)
    .bind(row.handle)
    .bind(relay)
    .bind(row.seq)
    .bind(row.time)
    .bind(now)
    .execute(tx.conn())
    .await?;
    tx.commit().await?;
    Ok(true)
}

/// The `service_state` key of a relay's cursor.
pub fn cursor_key(relay: &str) -> String {
    format!("relay_cursor:{relay}")
}

/// The stored cursor of `relay`.
///
/// # Errors
///
/// A database error.
pub async fn load_cursor(pool: &PgPool, relay: &str) -> Result<Option<i64>, sqlx::Error> {
    let v: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT value FROM service_state WHERE key = $1")
            .bind(cursor_key(relay))
            .fetch_optional(pool)
            .await?;
    Ok(v.and_then(|v| v.get("seq")?.as_i64()))
}

/// Forget `relay`'s cursor (the relay rejected it).
///
/// # Errors
///
/// A database error.
pub async fn clear_cursor(pool: &PgPool, relay: &str) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM service_state WHERE key = $1")
        .bind(cursor_key(relay))
        .execute(pool)
        .await?;
    Ok(())
}

/// Store `relay`'s cursor.
///
/// # Errors
///
/// A database error.
pub async fn save_cursor(pool: &PgPool, relay: &str, seq: i64) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO service_state (key, value, updated_at)
         VALUES ($1, jsonb_build_object('seq', $2::bigint), clock_timestamp())
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at",
    )
    .bind(cursor_key(relay))
    .bind(seq)
    .execute(pool)
    .await?;
    Ok(())
}
