//! What the relay consumer writes (, "Where the
//! chain is written", "Commit verification").
//!
//! - **A commit touching tracked URIs:** first the op cap (below), then the
//!   frame is checked once ([`verify`]): the keyless commit-level steps, the
//!   signature against a **current** document for the delivering relay
//!   ([`DidResolver::current_for_relay`]; the consumer never fetches), and
//!   cairn's MST lookup per tracked op. Each op gets its class: `verified`,
//!   a keyless refusal (`commit_missing`, `commit_invalid`,
//!   `frame_mismatch`, `bad_signature` for a signature that can never
//!   verify, `mst_mismatch`, `mst_incomplete`), `mst_invalid` (signature
//!   verified), or `pending` (no current document, or it does not verify
//!   the signature). Then one short transaction per URI, in ascending URI
//!   order, each under the URI's lock (and the DID's `relay_gap` step):
//!   each op's copy is written by [`outcome::write_copy`] (the hosting row,
//!   raise-only; the block stored only for a verified or stored-unverified
//!   op; a refused op's DID gap; a pending op's parked bundle), and a
//!   follow-up read is queued when an op's row is new. The relay's chain
//!   for the DID is written in the last of those transactions, decided by
//!   the frame's commit-level result: a keyless
//!   failure only counts its ops ([`chain::count_only`]; its refused ops
//!   wrote the DID gap); a verified commit steps on the signed rev with the
//!   `prevData` check and sets `last_data`; a pending one steps as in slice
//!   1 and clears `last_data` when it moves `last_rev` ([`chain::step`]).
//! - **Bounds:** a block over 2 MiB is refused (`relay_block_too_large`); at
//!   most 20 unraised versions per URI and relay are kept
//!   (`relay_version_cap`); past 10,000 ops a day per relay and DID the ops
//!   are counted, not verified and not written, and a DID gap is written
//!   (`relay_op_cap`), whatever the frame's check would have said.
//! - **A commit touching no tracked URI of a tracked DID:** the commit-level
//!   steps only, against a current document only, never deferred
//!   (`relay_commit_check` logged with `verified`, the keyless class, or
//!   `unchecked`), then the chain step alone by the same rule, in a short
//!   transaction that takes the `tracked_account` row `FOR SHARE` first; a
//!   keyless failure takes no step and writes a DID gap.
//! - **`#sync` of a tracked DID** ([`apply_sync`]): the commit-level steps on
//!   its one block, against a current document only, never deferred; the
//!   row, the gap and the reset rule are [`chain::sync_reset`]'s.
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
use super::chain::{self, Data, GapKind, StepInput};
use super::frame::{Action, Commit, Op};
use super::outcome::{self, OpCopy, Outcome, Parked, Proof, RecordBlock};
use super::tracked::{Class, TrackedSet};
use super::verify::{self, CheckedCommit, FrameKind, KeyCheck, Lookup};
use crate::clients::did::DidResolver;
use crate::db::{OrderedTx, RowLock, TxError};

/// The largest record block stored.
pub const MAX_BLOCK_BYTES: usize = 2 * 1024 * 1024;
/// The most unraised versions kept per URI and relay.
pub const MAX_UNRAISED_VERSIONS: i64 = 20;

/// A frame's commit-level result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitLevel {
    /// The keyless steps passed and the signature verified against a
    /// current document; `data` is the commit's MST root.
    Verified {
        /// The commit's `data`.
        data: Cid,
    },
    /// The keyless steps passed, but no current document verified the
    /// signature now (`pending` for a frame with tracked ops, `unchecked`
    /// for one without).
    NotVerified,
    /// A keyless commit-level failure: `commit_missing`, `commit_invalid`,
    /// `frame_mismatch`, or a signature that can never verify
    /// (`bad_signature`).
    Failed(verify::Class),
}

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
    /// Whether the relay's chain step ran (not for a commit-level keyless
    /// failure, which only counts its ops).
    pub chain: bool,
    /// A DID gap was written (by the chain step or a refused op).
    pub gap: bool,
    /// Over the day's op cap: ops counted, not verified, not written.
    pub capped: bool,
    /// Some op or the DID is pending: the frame must be held.
    pub hold: bool,
    /// Tracked ops whose own outcome was `verified`.
    pub verified: usize,
    /// Tracked ops whose own outcome was refused.
    pub refused: usize,
    /// Bundles parked (pending ops, minus the shortcuts and replays).
    pub parked: usize,
    /// Pending ops refused as `deferred_cap` (a park bound was full).
    pub deferred_cap: usize,
    /// The DID is being purged or was purged: nothing was written.
    pub purged: bool,
    /// The frame's commit-level result, when it was checked (not for a
    /// frame over the op cap, nor one of an untracked or pending DID).
    pub commit: Option<CommitLevel>,
}

/// One tracked op of a frame, checked.
struct Checked<'f> {
    op: &'f Op,
    outcome: Outcome,
    block: RecordBlock<'f>,
}

/// The record block an op names, through the frame's index.
fn record_block<'f>(index: &mut CarIndex<'f>, op: &Op) -> RecordBlock<'f> {
    match &op.cid {
        Some(cid) if op.action != Action::Delete => match index.block(cid) {
            Some(b) => RecordBlock::Good(b),
            None if index.carries(cid) => RecordBlock::Corrupt,
            None => RecordBlock::Absent,
        },
        _ => RecordBlock::Absent,
    }
}

/// The keyless commit-level steps and, when they pass, the signature
/// against a current document for `relay` (never fetched).
fn check_frame(
    index: &mut CarIndex<'_>,
    resolver: &DidResolver,
    relay: &str,
    c: &Commit,
) -> (Result<CheckedCommit, verify::Class>, Option<KeyCheck>) {
    let checked = verify::check_commit(
        index,
        FrameKind::Commit {
            commit: c.commit.as_ref(),
            repo: &c.repo,
            rev: &c.rev,
        },
    );
    let key = match &checked {
        Ok(commit) => resolver
            .current_for_relay(relay, &c.repo)
            .map(|cur| verify::verify_with_key(commit, cur.doc.verification_key("atproto"))),
        Err(_) => None,
    };
    (checked, key)
}

fn commit_level(
    checked: &Result<CheckedCommit, verify::Class>,
    key: Option<&KeyCheck>,
) -> CommitLevel {
    match (checked, key) {
        (Err(class), _) => CommitLevel::Failed(*class),
        (Ok(commit), Some(KeyCheck::Verified { .. })) => CommitLevel::Verified {
            data: commit.data.clone(),
        },
        (Ok(_), _) => CommitLevel::NotVerified,
    }
}

/// What a stepping frame's level lets its step do with `last_data`.
fn step_data<'a>(level: &'a CommitLevel, c: &'a Commit) -> Data<'a> {
    match level {
        CommitLevel::Verified { data } => Data::Verified {
            data,
            prev_data: c.prev_data.as_ref(),
        },
        CommitLevel::NotVerified | CommitLevel::Failed(_) => Data::Unverified,
    }
}

/// A commit-level keyless failure takes no chain step, so a frame
/// rev that is not a TID is logged here as the step would have.
fn log_invalid_rev(relay: &str, did: &str, rev: &str) {
    if chain::tid_time(rev).is_none() {
        tracing::warn!(event = "relay_invalid_rev", relay, did);
    }
}

/// Check one tracked op of a frame whose commit-level result is `checked`.
fn check_op<'f>(
    index: &mut CarIndex<'f>,
    lookup: &mut Lookup,
    checked: &Result<CheckedCommit, verify::Class>,
    key: Option<&KeyCheck>,
    op: &'f Op,
) -> Checked<'f> {
    let block = record_block(index, op);
    let commit = match checked {
        Err(class) => {
            return Checked {
                op,
                outcome: Outcome::Final {
                    class: *class,
                    proof: None,
                },
                block,
            };
        }
        Ok(commit) => commit,
    };
    let found = lookup.find(
        index,
        &commit.data,
        &verify::op_key(&op.collection, &op.rkey),
    );
    let class = verify::classify(op.action, op.cid.as_ref(), &found.outcome, key, false);
    let outcome = match class {
        verify::Class::Verified => {
            let nodes = outcome::visited_blocks(index, &found.visited);
            Outcome::Final {
                class,
                proof: match key {
                    Some(KeyCheck::Verified { key }) => Some(Proof {
                        key: key.clone(),
                        car: outcome::proof_car(commit, nodes),
                    }),
                    _ => None,
                },
            }
        }
        verify::Class::Pending => {
            let mut blocks = outcome::visited_blocks(index, &found.visited);
            // The record block as published, never one that would be
            // refused at settle.
            if let (RecordBlock::Good(b), Some(cid)) = (block, &op.cid)
                && b.len() <= MAX_BLOCK_BYTES
            {
                blocks.push((cid.clone(), b.to_vec()));
            }
            Outcome::Pending(Parked {
                car: outcome::proof_car(commit, blocks),
                lookup: found.as_column().unwrap_or_default(),
            })
        }
        class => Outcome::Final { class, proof: None },
    };
    Checked { op, outcome, block }
}

/// Apply the tracked part of `c` from `relay`, verifying it against
/// `resolver`'s current documents (read only, never fetched).
///
/// # Errors
///
/// A database error (the frame is not counted processed, so it is retried).
pub async fn apply_commit(
    pool: &PgPool,
    relay: &str,
    c: &Commit,
    tracked: &TrackedSet,
    resolver: &DidResolver,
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
        data: Data::Unverified,
    };
    if by_uri.is_empty() {
        if did_class == Class::Tracked {
            //: the commit-level steps only, against a current document
            // only, never deferred (nothing would be stored).
            let mut index = CarIndex::new(&c.blocks);
            let (checked, key) = check_frame(&mut index, resolver, relay, c);
            let level = commit_level(&checked, key.as_ref());
            let class = match &level {
                CommitLevel::Verified { .. } => verify::Class::Verified,
                CommitLevel::NotVerified => verify::Class::Unchecked,
                CommitLevel::Failed(class) => *class,
            };
            tracing::info!(
                event = "relay_commit_check",
                relay,
                did,
                class = class.as_str()
            );
            if let CommitLevel::Failed(class) = level {
                //: the chain untouched, a DID
                // gap.
                tracing::warn!(
                    event = "relay_verification_failed",
                    relay,
                    did,
                    class = class.as_str()
                );
                log_invalid_rev(relay, did, &c.rev);
                out.gap = chain::gap_alone(pool, did, GapKind::Did).await?;
            } else if let Some(step) = chain::step_alone(
                pool,
                StepInput {
                    data: step_data(&level, c),
                    ..input
                },
            )
            .await?
            {
                out.chain = true;
                out.gap = step.gap;
            }
            out.commit = Some(level);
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
    // The frame is checked once: one
    // hash-checked block index and one lookup cache per frame.
    let mut index = CarIndex::new(&c.blocks);
    let (checked, key) = check_frame(&mut index, resolver, relay, c);
    let level = commit_level(&checked, key.as_ref());
    let mut lookup = Lookup::new();
    let by_uri: Vec<(String, Vec<Checked<'_>>)> = by_uri
        .into_iter()
        .map(|(uri, ops)| {
            let checked_ops = ops
                .into_iter()
                .map(|op| check_op(&mut index, &mut lookup, &checked, key.as_ref(), op))
                .collect();
            (uri, checked_ops)
        })
        .collect();
    let commit_cid = c.commit.as_ref().map(Cid::to_string_base32);
    let last = by_uri.len() - 1;
    for (i, (uri, ops)) in by_uri.into_iter().enumerate() {
        let mut tx = OrderedTx::begin(pool).await?;
        tx.lock_uri(&uri).await?;
        //: nothing is written for a DID being purged or purged, the
        // chain included (it stops advancing).
        if crate::purge::marked(tx.conn(), did).await? {
            tx.rollback().await?;
            out.purged = true;
            continue;
        }
        if i == last {
            chain::ensure_row(tx.conn(), relay, did).await?;
            tx.lock_relay_chain(relay, did).await?;
        }
        // Any op may write a DID gap (a refused class).
        tx.lock_relay_gap(did).await?;
        let now = tx.db_now().await?;
        let mut new_op = false;
        let mut stored_any = false;
        for checked_op in ops {
            let op = checked_op.op;
            let class = checked_op.outcome.class();
            let copy = OpCopy {
                relay,
                did,
                uri: &uri,
                action: op.action,
                collection: &op.collection,
                cid: op.cid.as_ref(),
                rev: &c.rev,
                seq: c.seq,
                event_time: c.time,
                commit_cid: commit_cid.as_deref(),
                arrival: now,
            };
            let w =
                outcome::write_copy(tx.conn(), &copy, checked_op.outcome, checked_op.block, now)
                    .await?;
            if w.new {
                out.written += 1;
                new_op = true;
            } else {
                out.copies += 1;
            }
            out.stored += usize::from(w.stored);
            stored_any |= w.stored;
            out.dropped += usize::from(w.dropped);
            out.parked += usize::from(w.parked);
            out.gap |= w.gap;
            if class == verify::Class::Verified {
                out.verified += 1;
            } else if class.refused() || w.capped {
                out.refused += 1;
            }
            out.deferred_cap += usize::from(w.capped);
        }
        if new_op {
            queue_followup(tx.conn(), &uri, did, now).await?;
        }
        if i == last {
            if let CommitLevel::Failed(_) = level {
                //: counted, the chain untouched (each refused op wrote
                // its DID gap).
                chain::count_only(tx.conn(), relay, did, counted, now).await?;
                log_invalid_rev(relay, did, &c.rev);
            } else {
                let step = chain::step(
                    tx.conn(),
                    StepInput {
                        data: step_data(&level, c),
                        ..input
                    },
                    now,
                )
                .await?;
                out.gap |= step.gap;
                out.chain = true;
            }
        }
        // A relay version stored under a takedown joins its blobs (,
        // L45, L56); this transaction takes no chain-tip lock.
        if stored_any {
            crate::outbox::rows::join_uri(&mut tx, &uri, did).await?;
        }
        tx.commit().await?;
    }
    out.commit = Some(level);
    Ok(out)
}

/// A `#sync` frame's fields.
#[derive(Debug, Clone, Copy)]
pub struct SyncInput<'a> {
    /// The DID.
    pub did: &'a str,
    /// The frame's rev.
    pub rev: &'a str,
    /// The relay's sequence number.
    pub seq: i64,
    /// The frame's own time.
    pub time: Option<DateTime<Utc>>,
    /// The CAR holding the commit block (first root), as sent.
    pub blocks: &'a [u8],
}

/// What a `#sync` wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncApplied {
    /// The `#sync`'s class: `verified`, `unchecked` (no current document,
    /// or it does not verify the signature), or a keyless failure.
    pub class: verify::Class,
    /// The chain was reset.
    pub reset: bool,
}

/// Apply a `#sync` of a tracked DID from `relay` (relay-verification,
///): the commit-level steps on its one block ([`FrameKind::Sync`]),
/// the signature against a current document for `relay` only, never
/// fetched and never deferred; then [`chain::sync_reset`] writes the `sync`
/// row with its class and a DID gap, and resets the chain only when it
/// verified, is above `last_rev` and not in the future. Returns `None` when
/// the DID has no `tracked_account` row.
///
/// # Errors
///
/// A database error (the frame is not counted processed, so it is retried).
pub async fn apply_sync(
    pool: &PgPool,
    relay: &str,
    s: &SyncInput<'_>,
    resolver: &DidResolver,
) -> Result<Option<SyncApplied>, TxError> {
    let mut index = CarIndex::new(s.blocks);
    let commit_cid = index.first_root().map(Cid::to_string_base32);
    let checked = verify::check_commit(
        &mut index,
        FrameKind::Sync {
            did: s.did,
            rev: s.rev,
        },
    );
    let (class, data) = match &checked {
        Err(class) => (*class, None),
        Ok(commit) => match resolver
            .current_for_relay(relay, s.did)
            .map(|cur| verify::verify_with_key(commit, cur.doc.verification_key("atproto")))
        {
            Some(KeyCheck::Verified { .. }) => (verify::Class::Verified, Some(commit.data.clone())),
            _ => (verify::Class::Unchecked, None),
        },
    };
    tracing::info!(
        event = "relay_sync_check",
        relay,
        did = s.did,
        class = class.as_str()
    );
    if class.refused() {
        tracing::warn!(
            event = "relay_verification_failed",
            relay,
            did = s.did,
            class = class.as_str()
        );
    }
    let step = chain::sync_reset(
        pool,
        &chain::SyncRow {
            relay,
            did: s.did,
            rev: s.rev,
            seq: s.seq,
            time: s.time,
            class,
            commit_cid: commit_cid.as_deref(),
            data: data.as_ref(),
        },
    )
    .await?;
    Ok(step.map(|st| SyncApplied {
        class,
        reset: st.reset,
    }))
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

/// Write an `#account` / `#identity` row for a tracked DID, and start or
/// re-run the purge's confirmation check ([`crate::purge::note_frame`]).
/// Returns whether it was written: false when the DID has no
/// `tracked_account` row, or is being purged or was purged (: account
/// and identity frames then write nothing). The row is taken `FOR UPDATE`,
/// since the frame may write it.
///
/// A DID being purged (`purging_at` set, `purged_at` not) still owes the
/// re-check its frame asks for, and nothing else is written: a reactivation
/// found by that check while the purge runs clears `purging_at`, so the
/// remaining purge transactions write nothing.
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
    if !tx.lock_tracked_unpurged(row.did, RowLock::Update).await? {
        // The row, if any, is held `FOR UPDATE` here, so this read and the
        // purge's account transaction are serialized.
        let purging: Option<bool> = sqlx::query_scalar(
            "SELECT purging_at IS NOT NULL AND purged_at IS NULL FROM tracked_account
             WHERE did = $1",
        )
        .bind(row.did)
        .fetch_optional(tx.conn())
        .await?;
        if purging == Some(true) {
            let now = tx.db_now().await?;
            crate::purge::note_frame(tx.conn(), row, now).await?;
            tx.commit().await?;
        } else {
            tx.rollback().await?;
        }
        return Ok(false);
    }
    let now = tx.db_now().await?;
    crate::purge::note_frame(tx.conn(), row, now).await?;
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
