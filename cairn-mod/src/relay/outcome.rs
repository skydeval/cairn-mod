//! What a verification outcome writes.
//!
//! Every copy of a record op (a frame's own, or a parked bundle's settle) is
//! written by [`write_copy`], in the caller's transaction, which holds the
//! URI's lock and the DID's `relay_gap` step and read its clock:
//!
//! - **One hosting row per op, raise-only.** The row is unique on `(did, uri,
//!   rev, op, cid)`. `pending` is a state, not a result: a row is `pending`
//!   only while no copy reached a final class and a bundle is parked; a final
//!   outcome replaces it (a refused one only when no other bundle of the row
//!   is parked). Between final classes only a stronger class replaces
//!   (`verified` > stored-unverified > refused); within the stored-unverified
//!   tier the first writer stays and `evidence_at` becomes the earliest
//!   arrival; among refused classes the first writer stays. `relay`, `seq`
//!   and `commit_cid` follow the outcome that set the class ([`decide`]). The
//!   upsert reports new versus existing with `RETURNING (xmax = 0)`: a raised
//!   copy is still a copy (no follow-up of its own, no conflicting or
//!   out-of-order check).
//! - **`verified`:** the URI's signed-rev mark and floor are read first and
//!   the row's `signed_state` decided from them (newer or older state); the
//!   mark is raised by a rev not more than `FUTURE_SLACK` in the future; the
//!   proof row (`relay_proof`, a CARv1 of the commit block and the MST nodes
//!   visited, at most 64 KiB, else `relay_proof_too_large`) is written if
//!   absent; a create's or update's block is stored under the 20-version cap
//!   and the 2 MiB limit, the version's `commit_proof` raised to `verified`;
//!   `content_held` records whether the `(uri, cid)` is held.
//! - **Stored-unverified** (`identity_unavailable`, `no_key`,
//!   `unsupported_key`): the block is stored as before verification, `commit_proof =
//!   unverified` with the class as its reason (only where none was set).
//! - **Refused:** nothing is stored; `relay_verification_failed` is logged,
//!   and a DID gap is written where the class gaps ([`Class::gaps`]).
//! - **`pending`:** the row is written by the rules above and the proof
//!   bundle parked ([`park`]; past a park bound, [`deferral::park_bound`],
//!   the copy is `deferred_cap` instead, refused with a DID gap; a replayed
//!   bundle parks nothing and uses no bound), except for the two shortcuts: a copy of a
//!   `verified` row whose content is held parks nothing, and a copy of a
//!   `verified` content-less row with the same `commit_cid` that carries the
//!   record block stores it verified at once.
//!
//! [`settle_bundle`] is the deferral worker's settle of one parked bundle:
//! the bundle deleted with `DELETE … RETURNING` under its URI's lock, its
//! commit re-checked against the fetched document (or settled
//! `identity_unavailable`), and the outcome written by the same rules, dated
//! by the bundle's `created_at` (the frame's arrival).
//!
//! Every time written here is the transaction's database clock.

use chrono::{DateTime, Utc};
use proto_blue::lex_data::Cid;
use sqlx::{PgConnection, PgPool};

use super::apply::{MAX_BLOCK_BYTES, MAX_UNRAISED_VERSIONS};
use super::car_index::CarIndex;
use super::chain::{self, FUTURE_SLACK, GapKind};
use super::deferral;
use super::frame::{self, Action};
use super::verify::{self, Class, Found, FrameKind, KeyCheck, Lookup, LookupFail, Tier};
use crate::db::{OrderedTx, TxError};
use crate::model::record::{decode_block, value_to_json};
use crate::model::snapshot::{NewVersion, Provenance, SourceKind, Stored, store_version};

/// The largest proof CAR kept in `relay_proof`.
pub const MAX_PROOF_BYTES: usize = 64 * 1024;

/// One copy of a record op: what the frame (or the parked bundle) said.
#[derive(Debug, Clone, Copy)]
pub struct OpCopy<'a> {
    /// The delivering relay.
    pub relay: &'a str,
    /// The repo's DID.
    pub did: &'a str,
    /// The record URI.
    pub uri: &'a str,
    /// The op.
    pub action: Action,
    /// The record's collection (a stored block must be a record of it).
    pub collection: &'a str,
    /// The op's record CID (none for a delete).
    pub cid: Option<&'a Cid>,
    /// The frame's rev.
    pub rev: &'a str,
    /// The relay's sequence number.
    pub seq: i64,
    /// The frame's own time.
    pub event_time: Option<DateTime<Utc>>,
    /// The frame's commit CID (canonical base32), when it has one.
    pub commit_cid: Option<&'a str>,
    /// When the copy arrived (database clock): the frame's receipt, or the
    /// bundle's `created_at`. A row's `evidence_at`.
    pub arrival: DateTime<Utc>,
}

impl OpCopy<'_> {
    fn cid_text(&self) -> String {
        self.cid.map_or_else(String::new, Cid::to_string_base32)
    }

    fn holds_content(&self) -> bool {
        self.action != Action::Delete
    }
}

/// The record block a copy carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordBlock<'a> {
    /// A section under the op's CID that hashes to it.
    Good(&'a [u8]),
    /// Sections under the CID, none hashing to it.
    Corrupt,
    /// No section under the CID (or a delete).
    Absent,
}

/// A verified copy's proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    /// The multibase key the commit verified under.
    pub key: String,
    /// A CARv1 of the commit block and the MST nodes the lookup visited
    /// (never the record block), rooted at the commit; `None` when it is over
    /// [`MAX_PROOF_BYTES`], which is not kept.
    pub car: Option<Vec<u8>>,
}

/// A parked copy's bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parked {
    /// A CARv1 of the commit block, the visited MST nodes and, for a create
    /// or update, the record block (none over 2 MiB), rooted at the commit.
    pub car: Vec<u8>,
    /// The keyless lookup's result (`found:<cid>`, `absent`, `mst_invalid`).
    pub lookup: String,
}

/// A copy's outcome, as checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// `pending`: park the bundle.
    Pending(Parked),
    /// A final class; a `verified` one carries its proof.
    Final {
        /// The class.
        class: Class,
        /// The proof, for `verified`.
        proof: Option<Proof>,
    },
}

impl Outcome {
    /// The outcome's class (`pending` for a park).
    pub fn class(&self) -> Class {
        match self {
            Self::Pending(_) => Class::Pending,
            Self::Final { class, .. } => *class,
        }
    }
}

/// What one copy wrote.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CopyWritten {
    /// A new hosting row (else a copy of an existing one).
    pub new: bool,
    /// The row's id.
    pub id: i64,
    /// The copy's record block was stored (or was already held and carried).
    pub stored: bool,
    /// The copy's record block was dropped (corrupt, over 2 MiB, not a
    /// record of the collection).
    pub dropped: bool,
    /// A DID gap was written.
    pub gap: bool,
    /// A bundle was parked.
    pub parked: bool,
    /// The copy was pending but a park bound was full: `deferred_cap`
    /// (refused, a DID gap), nothing parked.
    pub capped: bool,
}

/// How the hosting row is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowWrite {
    /// No row yet: insert it with this outcome.
    Insert,
    /// The outcome sets the row's class, relay, seq, commit CID and
    /// evidence time.
    Replace,
    /// Same stored-unverified tier: the first writer stays; `evidence_at`
    /// becomes the earlier arrival.
    Earliest,
    /// The row is left alone.
    Keep,
}

/// The rule for an outcome `new` against the row's class `existing`
/// (with whether another bundle of the row is parked), if there is a row.
pub fn decide(existing: Option<(Class, bool)>, new: Class) -> RowWrite {
    let Some((old, parked)) = existing else {
        return RowWrite::Insert;
    };
    if new == Class::Pending {
        // A frame's pending never replaces anything (the bundle still parks).
        return RowWrite::Keep;
    }
    if old == Class::Pending {
        return if new.refused() && parked {
            RowWrite::Keep
        } else {
            RowWrite::Replace
        };
    }
    match (old.tier(), new.tier()) {
        (Some(o), Some(n)) if n > o => RowWrite::Replace,
        (Some(Tier::Unverified), Some(Tier::Unverified)) => RowWrite::Earliest,
        (None, Some(_)) => RowWrite::Replace,
        _ => RowWrite::Keep,
    }
}

/// The hosting row of a copy, as it stands.
#[derive(Debug, Clone)]
struct Row {
    class: Class,
    content_held: Option<bool>,
    commit_cid: Option<String>,
    signed_rev: Option<String>,
    parked: bool,
}

async fn load_row(conn: &mut PgConnection, copy: &OpCopy<'_>) -> Result<Option<Row>, sqlx::Error> {
    type R = (
        Option<String>,
        Option<bool>,
        Option<String>,
        Option<String>,
        bool,
    );
    let row: Option<R> = sqlx::query_as(
        "SELECT h.verification, h.content_held, h.commit_cid, h.signed_rev,
                EXISTS (SELECT 1 FROM relay_pending_verification b WHERE b.hosting_event_id = h.id)
         FROM hosting_event h
         WHERE h.kind = 'record' AND h.did = $1 AND h.uri = $2 AND h.rev = $3 AND h.op = $4
               AND h.cid = $5",
    )
    .bind(copy.did)
    .bind(copy.uri)
    .bind(copy.rev)
    .bind(copy.action.as_str())
    .bind(copy.cid_text())
    .fetch_optional(conn)
    .await?;
    Ok(
        row.map(|(v, content_held, commit_cid, signed_rev, parked)| Row {
            // A row written before verification (or by an older writer after
            // the migration) ranks as `not_checked`.
            class: v
                .as_deref()
                .and_then(Class::parse)
                .unwrap_or(Class::NotChecked),
            content_held,
            commit_cid,
            signed_rev,
            parked,
        }),
    )
}

/// The values an outcome would give the row.
#[derive(Debug, Clone, Copy)]
struct RowValues<'a> {
    class: Class,
    content_held: Option<bool>,
    signed_state: Option<&'static str>,
    signed_rev: Option<&'a str>,
}

/// Upsert the row by `how`; `raise_content` sets `content_held` true on a
/// kept verified row. Returns the id and whether it is new.
async fn write_row(
    conn: &mut PgConnection,
    copy: &OpCopy<'_>,
    v: RowValues<'_>,
    how: RowWrite,
    raise_content: bool,
) -> Result<(i64, bool), sqlx::Error> {
    let cid = copy.cid_text();
    let (id, new): (i64, bool) = sqlx::query_as(
        "INSERT INTO hosting_event
             (did, uri, kind, op, cid, rev, relay, seq, event_time, received_at,
              verification, content_held, evidence_at, commit_cid, signed_rev, signed_state)
         VALUES ($1, $2, 'record', $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
         ON CONFLICT (did, uri, rev, op, cid) WHERE kind = 'record' DO UPDATE SET
             verification = CASE WHEN $16 THEN EXCLUDED.verification
                                 ELSE hosting_event.verification END,
             relay = CASE WHEN $16 THEN EXCLUDED.relay ELSE hosting_event.relay END,
             seq = CASE WHEN $16 THEN EXCLUDED.seq ELSE hosting_event.seq END,
             commit_cid = CASE WHEN $16 THEN EXCLUDED.commit_cid
                               ELSE hosting_event.commit_cid END,
             signed_rev = CASE WHEN $16 THEN EXCLUDED.signed_rev
                               ELSE hosting_event.signed_rev END,
             signed_state = CASE WHEN $16 THEN EXCLUDED.signed_state
                                 ELSE hosting_event.signed_state END,
             content_held = CASE WHEN $16 THEN EXCLUDED.content_held
                                 WHEN $17 THEN true
                                 ELSE hosting_event.content_held END,
             evidence_at = CASE WHEN $16 THEN EXCLUDED.evidence_at
                                WHEN $18 THEN least(hosting_event.evidence_at,
                                                    EXCLUDED.evidence_at)
                                ELSE hosting_event.evidence_at END
         RETURNING id, (xmax = 0)",
    )
    .bind(copy.did)
    .bind(copy.uri)
    .bind(copy.action.as_str())
    .bind(&cid)
    .bind(copy.rev)
    .bind(copy.relay)
    .bind(copy.seq)
    .bind(copy.event_time)
    .bind(copy.arrival)
    .bind(v.class.as_str())
    .bind(v.content_held)
    .bind(copy.arrival)
    .bind(copy.commit_cid)
    .bind(v.signed_rev)
    .bind(v.signed_state)
    .bind(matches!(how, RowWrite::Insert | RowWrite::Replace))
    .bind(raise_content)
    .bind(how == RowWrite::Earliest)
    .fetch_one(&mut *conn)
    .await?;
    if new {
        // A new op beside another with the same rev and a different CID
        // (one is forged, or the repo forked), or below an op already
        // applied: written all the same, and logged.
        let (newer, conflicting): (Option<bool>, Option<bool>) = sqlx::query_as(
            "SELECT bool_or(rev > $3), bool_or(rev = $3 AND op = $4 AND cid <> $5)
             FROM hosting_event
             WHERE did = $1 AND uri = $2 AND kind = 'record' AND id <> $6",
        )
        .bind(copy.did)
        .bind(copy.uri)
        .bind(copy.rev)
        .bind(copy.action.as_str())
        .bind(&cid)
        .bind(id)
        .fetch_one(conn)
        .await?;
        if conflicting == Some(true) {
            tracing::warn!(
                event = "relay_conflicting_op",
                relay = copy.relay,
                uri = copy.uri
            );
        }
        if newer == Some(true) {
            tracing::info!(
                event = "relay_out_of_order",
                relay = copy.relay,
                uri = copy.uri
            );
        }
    }
    Ok((id, new))
}

/// How the version's `commit_proof` is raised.
#[derive(Debug, Clone, Copy)]
pub(crate) enum ProofMark<'a> {
    /// `verified`, with the proof's signed rev and commit CID.
    Verified { rev: &'a str, commit_cid: &'a str },
    /// `unverified` with this reason, where nothing is set yet.
    Unverified(Class),
}

/// Raise `(uri, cid)`'s `commit_proof` (raise-only).
pub(crate) async fn mark_commit_proof(
    conn: &mut PgConnection,
    uri: &str,
    cid: &str,
    mark: ProofMark<'_>,
) -> Result<(), sqlx::Error> {
    match mark {
        ProofMark::Verified { rev, commit_cid } => {
            sqlx::query(
                "UPDATE subject_snapshot SET commit_proof = 'verified', commit_proof_reason = NULL,
                     commit_proof_rev = $3, commit_proof_cid = $4,
                     commit_proof_at = clock_timestamp()
                 WHERE uri = $1 AND cid = $2 AND commit_proof IS DISTINCT FROM 'verified'",
            )
            .bind(uri)
            .bind(cid)
            .bind(rev)
            .bind(commit_cid)
            .execute(conn)
            .await?;
        }
        ProofMark::Unverified(reason) => {
            sqlx::query(
                "UPDATE subject_snapshot SET commit_proof = 'unverified', commit_proof_reason = $3,
                     commit_proof_at = clock_timestamp()
                 WHERE uri = $1 AND cid = $2 AND commit_proof IS NULL",
            )
            .bind(uri)
            .bind(cid)
            .bind(reason.as_str())
            .execute(conn)
            .await?;
        }
    }
    Ok(())
}

/// What became of a copy's record block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockResult {
    /// Stored now (or carried and already held).
    Stored,
    /// Dropped: corrupt, over 2 MiB, or not a record of the collection.
    Dropped,
    /// Not stored: the relay is at its version cap for the URI.
    Capped,
    /// Not carried.
    Absent,
}

/// Store the copy's record block as a `relay` version under the bounds
/// (2 MiB, 20 versions no stronger source raised per URI and relay).
/// Returns what happened and whether the `(uri, cid)` is held afterwards.
async fn store_relay_block(
    conn: &mut PgConnection,
    copy: &OpCopy<'_>,
    block: RecordBlock<'_>,
) -> Result<(BlockResult, bool), sqlx::Error> {
    let Some(cid) = copy.cid else {
        return Ok((BlockResult::Absent, false));
    };
    let cid_text = cid.to_string_base32();
    let (held, unraised): (bool, i64) = sqlx::query_as(
        "SELECT bool_or(cid = $3) IS TRUE,
                count(*) FILTER (WHERE source_relay = $2 AND provenance = 'source_asserted')
         FROM subject_snapshot WHERE uri = $1",
    )
    .bind(copy.uri)
    .bind(copy.relay)
    .bind(&cid_text)
    .fetch_one(&mut *conn)
    .await?;
    let block = match block {
        RecordBlock::Absent => return Ok((BlockResult::Absent, held)),
        RecordBlock::Corrupt => {
            // Sections under the CID, none hashing to it: a forged or
            // corrupt block, dropped and logged.
            tracing::warn!(
                event = "snapshot_cid_unverified",
                uri = copy.uri,
                source = "relay",
                relay = copy.relay,
                reason = "hash_mismatch"
            );
            return Ok((BlockResult::Dropped, held));
        }
        RecordBlock::Good(b) => b,
    };
    if block.len() > MAX_BLOCK_BYTES {
        tracing::warn!(
            event = "relay_block_too_large",
            relay = copy.relay,
            uri = copy.uri
        );
        return Ok((BlockResult::Dropped, held));
    }
    if !held && unraised >= MAX_UNRAISED_VERSIONS {
        tracing::warn!(
            event = "relay_version_cap",
            relay = copy.relay,
            uri = copy.uri
        );
        return Ok((BlockResult::Capped, held));
    }
    // The block must be canonical DAG-CBOR of a record of the op's
    // collection; the store recomputes its CID against the op's.
    let value = match decode_block(block) {
        Ok(v) if v.type_name() == Some(copy.collection) => v,
        _ => {
            tracing::warn!(
                event = "snapshot_cid_unverified",
                uri = copy.uri,
                source = "relay",
                relay = copy.relay,
                reason = "invalid_value"
            );
            return Ok((BlockResult::Dropped, held));
        }
    };
    let json = value_to_json(&value);
    let stored = store_version(
        conn,
        NewVersion {
            uri: copy.uri,
            did: copy.did,
            given_cid: Some(&cid_text),
            value: &json,
            source: SourceKind::Relay,
            provenance: Provenance::SourceAsserted,
            e5_fallback: false,
            source_relay: Some(copy.relay),
            indexed_at: None,
            intake: false,
        },
    )
    .await?;
    Ok(match stored {
        Stored::Version { .. } => (BlockResult::Stored, true),
        Stored::Dropped => (BlockResult::Dropped, held),
    })
}

/// The URI's signed-rev mark and floor, read before this op's
/// own version is stored; decide newer or older state for a verified rev
/// `rev` and raise the mark when `rev` is above it and not in the future.
async fn judge_and_mark(
    conn: &mut PgConnection,
    copy: &OpCopy<'_>,
    now: DateTime<Utc>,
) -> Result<&'static str, sqlx::Error> {
    let (mark, floor): (Option<String>, Option<DateTime<Utc>>) = sqlx::query_as(
        "SELECT (SELECT relay_signed_rev FROM subject_record_state WHERE uri = $1),
                coalesce((SELECT min(fetched_at) FROM subject_snapshot WHERE uri = $1),
                         (SELECT min(created_at) FROM moderation_event
                          WHERE subject_uri = $1
                             OR id IN (SELECT event_id FROM report_snapshot WHERE uri = $1)))
                    - interval '5 minutes'",
    )
    .bind(copy.uri)
    .fetch_one(&mut *conn)
    .await?;
    let at = verify::tid_time(copy.rev);
    let not_future = at.is_some_and(|t| t <= now + FUTURE_SLACK);
    let above = mark.as_deref().is_none_or(|m| copy.rev > m);
    let after_floor = floor.is_none_or(|f| at.is_some_and(|t| t >= f));
    if not_future && above {
        sqlx::query(
            "INSERT INTO subject_record_state (uri, did) VALUES ($1, $2) ON CONFLICT (uri) DO NOTHING",
        )
        .bind(copy.uri)
        .bind(copy.did)
        .execute(&mut *conn)
        .await?;
        sqlx::query("UPDATE subject_record_state SET relay_signed_rev = $2 WHERE uri = $1")
            .bind(copy.uri)
            .bind(copy.rev)
            .execute(&mut *conn)
            .await?;
    }
    Ok(if not_future && above && after_floor {
        "newer"
    } else {
        "older"
    })
}

/// Where a proof row's proof was read (`relay_proof.proof_source`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProofSource {
    /// A relay frame's own CAR.
    Relay,
    /// A `com.atproto.sync.getRecord` answer (the relay-proof backfill).
    PdsSyncGetRecord,
}

impl ProofSource {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Relay => "relay",
            Self::PdsSyncGetRecord => "pds_sync_get_record",
        }
    }
}

/// One `relay_proof` row.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ProofRow<'a> {
    /// The record URI.
    pub uri: &'a str,
    /// The record CID (`''` for an absence).
    pub cid: &'a str,
    /// The repo's DID.
    pub did: &'a str,
    /// The signed commit's CID.
    pub commit_cid: &'a str,
    /// The signed rev.
    pub rev: &'a str,
    /// The multibase key the commit verified under.
    pub key: &'a str,
    /// Where the proof was read.
    pub source: ProofSource,
    /// The relay or PDS URL.
    pub host: &'a str,
    /// The CARv1 of the commit block and the visited MST nodes ([`Proof::car`]).
    pub blocks: Option<&'a [u8]>,
    /// When it was written (database clock).
    pub created_at: DateTime<Utc>,
}

/// Write `row` if absent: presence per `(uri, cid)`, absence per `(uri,
/// rev)` (the first proof wins). Returns false, writing nothing, for
/// a proof over 64 KiB, which is not kept (the caller logs
/// `relay_proof_too_large`).
pub(crate) async fn insert_proof(
    conn: &mut PgConnection,
    row: &ProofRow<'_>,
) -> Result<bool, sqlx::Error> {
    let Some(blocks) = row.blocks.filter(|b| b.len() <= MAX_PROOF_BYTES) else {
        return Ok(false);
    };
    sqlx::query(
        "INSERT INTO relay_proof
             (uri, cid, did, commit_cid, rev, key, proof_source, proof_host, blocks, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         ON CONFLICT DO NOTHING",
    )
    .bind(row.uri)
    .bind(row.cid)
    .bind(row.did)
    .bind(row.commit_cid)
    .bind(row.rev)
    .bind(row.key)
    .bind(row.source.as_str())
    .bind(row.host)
    .bind(blocks)
    .bind(row.created_at)
    .execute(conn)
    .await?;
    Ok(true)
}

/// Write the copy's proof row if absent ([`insert_proof`]). A proof over
/// 64 KiB is not kept.
async fn write_proof(
    conn: &mut PgConnection,
    copy: &OpCopy<'_>,
    proof: &Proof,
    now: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    let cid = copy.cid_text();
    let kept = insert_proof(
        conn,
        &ProofRow {
            uri: copy.uri,
            cid: &cid,
            did: copy.did,
            commit_cid: copy.commit_cid.unwrap_or_default(),
            rev: copy.rev,
            key: &proof.key,
            source: ProofSource::Relay,
            host: copy.relay,
            blocks: proof.car.as_deref(),
            created_at: now,
        },
    )
    .await?;
    if !kept {
        tracing::info!(
            event = "relay_proof_too_large",
            relay = copy.relay,
            uri = copy.uri
        );
    }
    Ok(())
}

fn count_class(relay: &str, class: Class) {
    metrics::counter!(
        "cairn_relay_verification_total",
        "relay" => relay.to_owned(),
        "class" => class.as_str()
    )
    .increment(1);
}

/// Write one copy of a record op with its outcome, in the caller's
/// transaction (which holds the URI's lock and the DID's `relay_gap` step,
/// and read `now`). See the module docs.
///
/// # Errors
///
/// A database error.
pub async fn write_copy(
    conn: &mut PgConnection,
    copy: &OpCopy<'_>,
    outcome: Outcome,
    block: RecordBlock<'_>,
    now: DateTime<Utc>,
) -> Result<CopyWritten, sqlx::Error> {
    let row = load_row(conn, copy).await?;
    let written = match outcome {
        Outcome::Pending(parked) => write_pending(conn, copy, row, parked, block, now).await?,
        Outcome::Final { class, proof } => {
            count_class(copy.relay, class);
            write_final(conn, copy, row, class, proof.as_ref(), block, now).await?
        }
    };
    // A relay capture or deletion past the flag's floor clears a takedown
    // re-read's failing mark, whichever copy settled it.
    crate::model::snapshot::takedown_reread::relay_seen(conn, copy.uri).await?;
    Ok(written)
}

async fn write_pending(
    conn: &mut PgConnection,
    copy: &OpCopy<'_>,
    row: Option<Row>,
    parked: Parked,
    block: RecordBlock<'_>,
    now: DateTime<Utc>,
) -> Result<CopyWritten, sqlx::Error> {
    let mut out = CopyWritten::default();
    let values = RowValues {
        class: Class::Pending,
        content_held: None,
        signed_state: None,
        signed_rev: None,
    };
    if let Some(r) = &row
        && r.class == Class::Verified
    {
        // Shortcut 1: proved and held; its outcome could change nothing.
        if r.content_held == Some(true) {
            count_class(copy.relay, Class::Pending);
            let (id, new) = write_row(conn, copy, values, RowWrite::Keep, false).await?;
            out.id = id;
            out.new = new;
            return Ok(out);
        }
        // Shortcut 2: the same signed commit, already proved, now with the
        // block: stored verified at once, under the same bounds.
        if r.content_held == Some(false)
            && copy.commit_cid.is_some()
            && r.commit_cid.as_deref() == copy.commit_cid
            && matches!(block, RecordBlock::Good(_))
        {
            count_class(copy.relay, Class::Pending);
            let (stored, held) = store_relay_block(conn, copy, block).await?;
            if held
                && let (Some(cid), Some(rev), Some(commit_cid)) =
                    (copy.cid, r.signed_rev.as_deref(), r.commit_cid.as_deref())
            {
                mark_commit_proof(
                    conn,
                    copy.uri,
                    &cid.to_string_base32(),
                    ProofMark::Verified { rev, commit_cid },
                )
                .await?;
            }
            let (id, new) = write_row(conn, copy, values, RowWrite::Keep, held).await?;
            out.id = id;
            out.new = new;
            out.stored = stored == BlockResult::Stored;
            out.dropped = stored == BlockResult::Dropped;
            return Ok(out);
        }
    }
    let how = decide(row.as_ref().map(|r| (r.class, r.parked)), Class::Pending);
    let (id, new) = write_row(conn, copy, values, how, false).await?;
    out.id = id;
    out.new = new;
    let bundle = Bundle {
        relay: copy.relay,
        did: copy.did,
        uri: copy.uri,
        action: copy.action,
        cid: copy.cid,
        rev: copy.rev,
        seq: copy.seq,
        commit_cid: copy.commit_cid.unwrap_or_default(),
        hosting_event_id: id,
        car: &parked.car,
        lookup: &parked.lookup,
        created_at: copy.arrival,
    };
    // A frame replayed after a crash finds its bundle parked: nothing new,
    // and no bound used.
    if deferral::already_parked(conn, &bundle).await? {
        count_class(copy.relay, Class::Pending);
        return Ok(out);
    }
    // Past a park bound the op is `deferred_cap`: refused, logged, a DID
    // gap, written by the hosting-row rules (a row another parked bundle keeps
    // pending stays pending).
    if let Some(bound) = deferral::park_bound(conn, &bundle).await? {
        count_class(copy.relay, Class::DeferredCap);
        tracing::warn!(
            event = "relay_deferred_cap",
            relay = copy.relay,
            did = copy.did,
            uri = copy.uri,
            bound = bound.as_str()
        );
        let row = load_row(conn, copy).await?;
        let w = write_final(
            conn,
            copy,
            row,
            Class::DeferredCap,
            None,
            RecordBlock::Absent,
            now,
        )
        .await?;
        out.gap = w.gap;
        out.capped = true;
        return Ok(out);
    }
    count_class(copy.relay, Class::Pending);
    out.parked = park(conn, &bundle).await?;
    Ok(out)
}

async fn write_final(
    conn: &mut PgConnection,
    copy: &OpCopy<'_>,
    row: Option<Row>,
    class: Class,
    proof: Option<&Proof>,
    block: RecordBlock<'_>,
    now: DateTime<Utc>,
) -> Result<CopyWritten, sqlx::Error> {
    let mut out = CopyWritten::default();
    let mut values = RowValues {
        class,
        content_held: None,
        signed_state: None,
        signed_rev: None,
    };
    let mut stored = BlockResult::Absent;
    match class.tier() {
        Some(Tier::Verified) => {
            let state = judge_and_mark(conn, copy, now).await?;
            values.signed_state = Some(state);
            values.signed_rev = Some(copy.rev);
            if let Some(p) = proof {
                write_proof(conn, copy, p, now).await?;
            }
            if copy.holds_content() {
                let (result, held) = store_relay_block(conn, copy, block).await?;
                stored = result;
                values.content_held = Some(held);
                if held && let Some(cid) = copy.cid {
                    mark_commit_proof(
                        conn,
                        copy.uri,
                        &cid.to_string_base32(),
                        ProofMark::Verified {
                            rev: copy.rev,
                            commit_cid: copy.commit_cid.unwrap_or_default(),
                        },
                    )
                    .await?;
                }
            }
        }
        Some(Tier::Unverified) => {
            if copy.holds_content() {
                let (result, held) = store_relay_block(conn, copy, block).await?;
                stored = result;
                if held && let Some(cid) = copy.cid {
                    mark_commit_proof(
                        conn,
                        copy.uri,
                        &cid.to_string_base32(),
                        ProofMark::Unverified(class),
                    )
                    .await?;
                }
            }
        }
        Some(Tier::Refused) | None => {
            tracing::warn!(
                event = "relay_verification_failed",
                relay = copy.relay,
                did = copy.did,
                class = class.as_str()
            );
            if class.gaps() {
                chain::write_gap(conn, copy.did, GapKind::Did).await?;
                out.gap = true;
            }
        }
    }
    let how = decide(row.as_ref().map(|r| (r.class, r.parked)), class);
    let raise_content = class == Class::Verified
        && row.as_ref().is_some_and(|r| r.class == Class::Verified)
        && values.content_held == Some(true);
    let (id, new) = write_row(conn, copy, values, how, raise_content).await?;
    out.id = id;
    out.new = new;
    out.stored = stored == BlockResult::Stored;
    out.dropped = stored == BlockResult::Dropped;
    Ok(out)
}

/// A proof bundle to park.
#[derive(Debug, Clone, Copy)]
pub struct Bundle<'a> {
    /// The delivering relay.
    pub relay: &'a str,
    /// The repo's DID.
    pub did: &'a str,
    /// The record URI.
    pub uri: &'a str,
    /// The op.
    pub action: Action,
    /// The op's record CID (none for a delete).
    pub cid: Option<&'a Cid>,
    /// The frame's rev.
    pub rev: &'a str,
    /// The relay's sequence number.
    pub seq: i64,
    /// The frame's commit CID (canonical base32).
    pub commit_cid: &'a str,
    /// The op's hosting row.
    pub hosting_event_id: i64,
    /// The bundle's CAR.
    pub car: &'a [u8],
    /// The keyless lookup's result.
    pub lookup: &'a str,
    /// The frame's arrival (database clock).
    pub created_at: DateTime<Utc>,
}

/// Park a bundle, in the caller's transaction (under the URI's lock, after
/// the op's hosting row is written). Returns false when the bundle is
/// already parked (unique on `(hosting_event_id, relay, commit_cid)`: a
/// frame replayed after a crash parks nothing new).
///
/// The park bounds (per relay, DID and URI, the failing-DID pool) are not
/// checked here: the pending path checks [`deferral::park_bound`] first.
///
/// # Errors
///
/// A database error.
pub async fn park(conn: &mut PgConnection, b: &Bundle<'_>) -> Result<bool, sqlx::Error> {
    let bytes = i32::try_from(b.car.len()).unwrap_or(i32::MAX);
    let id: Option<i64> = sqlx::query_scalar(
        "INSERT INTO relay_pending_verification
             (relay, did, uri, op, cid, rev, seq, commit_cid, hosting_event_id, bundle,
              bundle_bytes, lookup, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
         ON CONFLICT (hosting_event_id, relay, commit_cid) DO NOTHING
         RETURNING id",
    )
    .bind(b.relay)
    .bind(b.did)
    .bind(b.uri)
    .bind(b.action.as_str())
    .bind(b.cid.map_or_else(String::new, Cid::to_string_base32))
    .bind(b.rev)
    .bind(b.seq)
    .bind(b.commit_cid)
    .bind(b.hosting_event_id)
    .bind(b.car)
    .bind(bytes)
    .bind(b.lookup)
    .bind(b.created_at)
    .fetch_optional(conn)
    .await?;
    Ok(id.is_some())
}

/// A CARv1 rooted at `commit` of its block and `blocks` (in order).
pub fn proof_car(commit: &verify::CheckedCommit, blocks: Vec<(Cid, Vec<u8>)>) -> Vec<u8> {
    let mut all = Vec::with_capacity(blocks.len().saturating_add(1));
    all.push((commit.cid.clone(), commit.block.clone()));
    all.extend(blocks);
    frame::car(std::slice::from_ref(&commit.cid), &all)
}

/// The CARv1 of `commit` and the `visited` nodes ([`Proof::car`]). The sizes
/// are added up first, so nothing over [`MAX_PROOF_BYTES`] is copied.
pub fn bounded_proof_car(
    index: &mut CarIndex<'_>,
    commit: &verify::CheckedCommit,
    visited: &[Cid],
) -> Option<Vec<u8>> {
    let mut total = commit.block.len();
    for c in visited {
        total = total.saturating_add(index.block(c).map_or(0, <[u8]>::len));
        if total > MAX_PROOF_BYTES {
            return None;
        }
    }
    let car = proof_car(commit, visited_blocks(index, visited));
    (car.len() <= MAX_PROOF_BYTES).then_some(car)
}

/// The visited node blocks of a lookup, from `index` (each already found).
pub fn visited_blocks(index: &mut CarIndex<'_>, visited: &[Cid]) -> Vec<(Cid, Vec<u8>)> {
    visited
        .iter()
        .filter_map(|c| index.block(c).map(|b| (c.clone(), b.to_vec())))
        .collect()
}

/// The lookup recorded in a bundle's `lookup` column.
pub fn parse_lookup(column: &str) -> Option<Result<Found, LookupFail>> {
    match column {
        "absent" => Some(Ok(Found::Absent)),
        "mst_invalid" => Some(Err(LookupFail::Invalid)),
        other => other
            .strip_prefix("found:")
            .and_then(|c| c.parse::<Cid>().ok())
            .map(|c| Ok(Found::Present(c))),
    }
}

/// The answer a settle has for a bundle's DID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettleKey<'a> {
    /// A document the worker fetched after the bundle was parked: its
    /// `#atproto` `publicKeyMultibase` (`None`: it names none).
    Fetched(Option<&'a str>),
    /// No document could be fetched within the retries or the 24-hour
    /// deadline: `identity_unavailable`.
    Unavailable,
    /// Evicted from the failing-DID pool: `deferred_cap`, refused
    /// with a DID gap, whatever the bundle holds.
    Capped,
}

/// What a settle wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settled {
    /// The bundle's class.
    pub class: Class,
    /// The bundle's relay.
    pub relay: String,
    /// The bundle's DID.
    pub did: String,
    /// The bundle's rev.
    pub rev: String,
    /// The commit's `data`, when the settle verified it.
    pub data: Option<Cid>,
    /// What the copy wrote.
    pub written: CopyWritten,
    /// The settle verified while the delivering relay's `last_rev` still
    /// equalled the bundle's rev, so it set that chain's `last_data`.
    pub chain_data: bool,
}

/// `<collection>/<rkey>` of an `at://<did>/<collection>/<rkey>` URI.
fn repo_path(uri: &str) -> &str {
    uri.strip_prefix("at://")
        .and_then(|rest| rest.split_once('/'))
        .map_or("", |(_, path)| path)
}

fn collection_of(uri: &str) -> &str {
    repo_path(uri).split_once('/').map_or("", |(c, _)| c)
}

type BundleRow = (
    String,
    String,
    String,
    String,
    String,
    String,
    i64,
    String,
    Vec<u8>,
    String,
    DateTime<Utc>,
);

/// Settle parked bundle `id` against `key`: in one short transaction
/// under the bundle's URI lock (then the delivering relay's `relay_chain`
/// row and the DID's `relay_gap` step, the consumer's order), the bundle
/// is deleted with `DELETE … RETURNING`, its commit re-checked, and the
/// outcome written as the frame's own would be, dated by the bundle's
/// `created_at`. A `verified` settle while that relay's `last_rev` still
/// equals the bundle's rev sets its `last_data` to the commit's `data`. A fetched document that verifies the signature settles the
/// recorded lookup (`verified`, or `mst_invalid`); one that does not is
/// `bad_signature` (a DID gap); no key or an unsupported key is stored
/// unverified with that reason; [`SettleKey::Unavailable`] is
/// `identity_unavailable`. Returns `None` when the bundle is gone (settled
/// or purged already): nothing is settled.
///
/// The caller (the deferral worker) decides which document a bundle may be
/// settled against (fetch-after-park), the retries and the deadline.
///
/// # Errors
///
/// A database error.
pub async fn settle_bundle(
    pool: &PgPool,
    id: i64,
    key: SettleKey<'_>,
) -> Result<Option<Settled>, TxError> {
    let found: Option<(String, String, String)> =
        sqlx::query_as("SELECT uri, did, relay FROM relay_pending_verification WHERE id = $1")
            .bind(id)
            .fetch_optional(pool)
            .await?;
    let Some((uri, did, chain_relay)) = found else {
        return Ok(None);
    };
    // The consumer's lock order: the URI, the relay's chain row, the gap.
    let mut tx = OrderedTx::begin(pool).await?;
    tx.lock_uri(&uri).await?;
    // A DID being purged or purged settles nothing (its purge
    // transaction deletes the bundle).
    if crate::purge::marked(tx.conn(), &did).await? {
        tx.rollback().await?;
        return Ok(None);
    }
    tx.lock_relay_chain(&chain_relay, &did).await?;
    tx.lock_relay_gap(&did).await?;
    let now = tx.db_now().await?;
    let row: Option<BundleRow> = sqlx::query_as(
        "DELETE FROM relay_pending_verification WHERE id = $1
         RETURNING relay, did, uri, op, cid, rev, seq, commit_cid, bundle, lookup, created_at",
    )
    .bind(id)
    .fetch_optional(tx.conn())
    .await?;
    let Some((relay, did, uri, op, cid, rev, seq, commit_cid, bundle, lookup, created_at)) = row
    else {
        tx.rollback().await?;
        return Ok(None);
    };
    let action = Action::parse(&op).unwrap_or(Action::Delete);
    let op_cid: Option<Cid> = if cid.is_empty() {
        None
    } else {
        cid.parse::<Cid>().ok()
    };
    let mut index = CarIndex::new(&bundle);
    let root = index
        .first_root()
        .filter(|r| r.to_string_base32() == commit_cid)
        .cloned();
    let checked = verify::check_commit(
        &mut index,
        FrameKind::Commit {
            commit: root.as_ref(),
            repo: &did,
            rev: &rev,
        },
    );
    let recorded = parse_lookup(&lookup).unwrap_or(Err(LookupFail::Invalid));
    let mut data = None;
    let outcome = match (&checked, key) {
        (_, SettleKey::Capped) => Outcome::Final {
            class: Class::DeferredCap,
            proof: None,
        },
        (Err(class), _) => Outcome::Final {
            class: *class,
            proof: None,
        },
        (Ok(_), SettleKey::Unavailable) => Outcome::Final {
            class: Class::IdentityUnavailable,
            proof: None,
        },
        (Ok(commit), SettleKey::Fetched(multibase)) => {
            let answer = verify::verify_with_key(commit, multibase);
            let class = verify::classify(action, op_cid.as_ref(), &recorded, Some(&answer), true);
            let proof = match (&answer, class) {
                (KeyCheck::Verified { key }, Class::Verified) => {
                    data = Some(commit.data.clone());
                    let visited = Lookup::new()
                        .find(&mut index, &commit.data, repo_path(&uri).as_bytes())
                        .visited;
                    Some(Proof {
                        key: key.clone(),
                        car: bounded_proof_car(&mut index, commit, &visited),
                    })
                }
                _ => None,
            };
            Outcome::Final { class, proof }
        }
    };
    let block = match &op_cid {
        Some(c) if action != Action::Delete => index
            .block(c)
            .map_or(RecordBlock::Absent, RecordBlock::Good),
        _ => RecordBlock::Absent,
    };
    let copy = OpCopy {
        relay: &relay,
        did: &did,
        uri: &uri,
        action,
        collection: collection_of(&uri),
        cid: op_cid.as_ref(),
        rev: &rev,
        seq,
        event_time: None,
        commit_cid: Some(&commit_cid),
        arrival: created_at,
    };
    let class = outcome.class();
    let written = write_copy(tx.conn(), &copy, outcome, block, now).await?;
    // A verified settle while the delivering relay's `last_rev` is still
    // the bundle's rev restores that chain's `last_data`, so a deferred
    // frame does not switch off the `prevData` check.
    let mut chain_data = false;
    if let Some(d) = data.as_ref().filter(|_| class == Class::Verified) {
        chain_data = sqlx::query(
            "UPDATE relay_chain SET last_data = $3 WHERE relay = $1 AND did = $2 AND last_rev = $4",
        )
        .bind(&relay)
        .bind(&did)
        .bind(d.to_string_base32())
        .bind(&rev)
        .execute(tx.conn())
        .await?
        .rows_affected()
            > 0;
    }
    // A settled block stored under a takedown joins its blobs.
    if written.stored {
        crate::outbox::rows::join_uri(&mut tx, &uri, &did).await?;
    }
    tx.commit().await?;
    Ok(Some(Settled {
        class,
        relay,
        did,
        rev,
        data,
        written,
        chain_data,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_row_rules() {
        use Class::*;
        // A new row takes any outcome.
        assert_eq!(decide(None, Pending), RowWrite::Insert);
        assert_eq!(decide(None, BadSignature), RowWrite::Insert);
        // A frame's pending never replaces anything.
        for old in [Pending, Verified, NotChecked, MstMismatch] {
            assert_eq!(decide(Some((old, false)), Pending), RowWrite::Keep);
        }
        // A final outcome replaces pending, a refused one only when no
        // other bundle is parked.
        assert_eq!(decide(Some((Pending, true)), Verified), RowWrite::Replace);
        assert_eq!(
            decide(Some((Pending, true)), IdentityUnavailable),
            RowWrite::Replace
        );
        assert_eq!(decide(Some((Pending, true)), BadSignature), RowWrite::Keep);
        assert_eq!(
            decide(Some((Pending, false)), BadSignature),
            RowWrite::Replace
        );
        // Raise-only between final classes.
        assert_eq!(
            decide(Some((MstMismatch, false)), Verified),
            RowWrite::Replace
        );
        assert_eq!(
            decide(Some((BadSignature, false)), IdentityUnavailable),
            RowWrite::Replace
        );
        assert_eq!(
            decide(Some((NotChecked, false)), Verified),
            RowWrite::Replace
        );
        assert_eq!(
            decide(Some((Verified, false)), BadSignature),
            RowWrite::Keep
        );
        assert_eq!(decide(Some((Verified, false)), NoKey), RowWrite::Keep);
        assert_eq!(
            decide(Some((NotChecked, false)), BadSignature),
            RowWrite::Keep
        );
        // Within a tier.
        assert_eq!(
            decide(Some((NoKey, false)), IdentityUnavailable),
            RowWrite::Earliest
        );
        assert_eq!(decide(Some((NotChecked, false)), NoKey), RowWrite::Earliest);
        assert_eq!(
            decide(Some((MstMismatch, false)), BadSignature),
            RowWrite::Keep
        );
        assert_eq!(decide(Some((Verified, false)), Verified), RowWrite::Keep);
    }

    #[test]
    fn lookup_columns_round_trip() {
        let (cid, _) = crate::relay::signed_repo::record("app.bsky.feed.post", 1);
        for found in [
            Ok(Found::Present(cid)),
            Ok(Found::Absent),
            Err(LookupFail::Invalid),
        ] {
            let column = verify::LookupResult {
                outcome: found.clone(),
                visited: Vec::new(),
            }
            .as_column()
            .unwrap();
            assert_eq!(parse_lookup(&column), Some(found));
        }
        assert_eq!(parse_lookup("found:"), None);
        assert_eq!(
            collection_of("at://did:plc:xzaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/a"),
            "app.bsky.feed.post"
        );
    }
}
