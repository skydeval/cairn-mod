//! Snapshots: the stored versions of a
//! record subject, their sources and provenance, the live state, the
//! current version, and the re-evaluation of report statuses.
//!
//! - [`store_version`]: one `subject_snapshot` row per `(uri, cid)`, CID
//!   recomputed (a mismatch is dropped and logged `snapshot_cid_unverified`),
//!   the first writer's source kept except a `reveal_fetch` row relabelled by
//!   intake, provenance only raised, `e5_fallback` set on every
//!   `author_pds` store of a `postPrivate` whose CID E5 has not served (on
//!   insert and on a later store) and cleared when E5
//!   serves the version. The value is never replaced, and no function here deletes a
//!   version. A `(uri, cid)` a relay frame proved (a `relay_proof` row, or
//!   a verified hosting row when the proof was too large to keep) is stored
//!   with `commit_proof = verified`, whatever the path.
//! - [`apply_live`]: `subject_record_state` live state, with the `state_at`
//!   rule and the `live_from_fallback` marker.
//! - [`current_version`], [`deletion_stands`], [`reevaluate`], and
//!   [`insert_report_row`] (a report's row, evaluated by the same rule).
//! - [`chain`]: the source chain per subject kind (reads, outside any lock)
//!   and applying a read (under the URI's lock).
//! - [`takedown_reread`]: the takedown re-read flag, its failing mark and
//!   the panel notes.
//!
//! Every function taking a connection runs inside the caller's transaction,
//! which holds the URI's per-URI lock. Times written here
//! are the database clock (`clock_timestamp()`), except E5's own `indexed_at`
//! and `live.at`, which are prism's.
//!
//! This module stores record values as published and never decodes kryphocron
//! content: nothing here calls into [`crate::decode`].

pub mod chain;
pub mod e5;
pub mod takedown_reread;

#[cfg(test)]
mod tests;

use chrono::{DateTime, Utc};
use sqlx::PgConnection;

use crate::model::record::{RecordError, check_version};

pub use crate::clients::pds::RecordSource;

/// `subject_snapshot.source`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceKind {
    /// prism's index (E5).
    PrismIndex,
    /// The author's PDS.
    Pds,
    /// A record cache.
    RecordCache,
    /// A public appview.
    Appview,
    /// A relay commit's block.
    Relay,
    /// A reveal-time fetch.
    RevealFetch,
}

impl SourceKind {
    /// The column value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PrismIndex => "prism_index",
            Self::Pds => "pds",
            Self::RecordCache => "record_cache",
            Self::Appview => "appview",
            Self::Relay => "relay",
            Self::RevealFetch => "reveal_fetch",
        }
    }
}

/// `subject_snapshot.provenance`, from the source alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provenance {
    /// Served by the author's PDS.
    AuthorPds,
    /// Served by prism through E5.
    Index,
    /// Served by a record cache, an appview or a relay commit.
    SourceAsserted,
}

impl Provenance {
    /// The column value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AuthorPds => "author_pds",
            Self::Index => "index",
            Self::SourceAsserted => "source_asserted",
        }
    }
}

/// A version to store.
#[derive(Debug, Clone, Copy)]
pub struct NewVersion<'a> {
    /// The record URI.
    pub uri: &'a str,
    /// Its author.
    pub did: &'a str,
    /// The CID the source gave, if any.
    pub given_cid: Option<&'a str>,
    /// The value, ATProto JSON (never logged).
    pub value: &'a serde_json::Value,
    /// Its source.
    pub source: SourceKind,
    /// Its provenance.
    pub provenance: Provenance,
    /// The PDS served it and E5 has not. An `author_pds`
    /// version of a `postPrivate` is flagged whatever this says, unless E5
    /// has served its CID ([`store_version`]).
    pub e5_fallback: bool,
    /// The relay, for a relay version.
    pub source_relay: Option<&'a str>,
    /// prism's `indexedAt`, for an E5 version. Kept on a row a non-E5 source
    /// stored first, too: a row with `indexed_at` (or `index` provenance) is
    /// one E5 has served.
    pub indexed_at: Option<DateTime<Utc>>,
    /// The write is intake's (it relabels a `reveal_fetch` row).
    pub intake: bool,
}

/// What [`store_version`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stored {
    /// Stored (or already held) under `cid`; `new` when this call inserted
    /// the row.
    Version {
        /// The canonical CID.
        cid: String,
        /// A new row.
        new: bool,
    },
    /// Dropped: the value does not hash to the CID given, or is not a
    /// record value.
    Dropped,
}

/// Store one version (see the module docs).
///
/// **`e5_fallback`.** An `author_pds` store of a
/// `postPrivate` flags the row unless E5 has served its CID (the row has
/// `index` provenance or an `indexed_at`), on insert and on a later store
/// alike, whatever path stores it (the ordinary "E5 has no record" read, a
/// relay follow-up read, a PDS read raising a relay capture's row). So
/// [`fallback_version_held`] covers every PDS version prism may not have
/// drained yet, and prism's late stale create cannot un-delete the post. An
/// E5 store clears the flag and records its `indexed_at` on the row. Other
/// stores keep the first store's flag.
///
/// # Errors
///
/// A database error.
pub async fn store_version(
    conn: &mut PgConnection,
    v: NewVersion<'_>,
) -> Result<Stored, sqlx::Error> {
    let checked = match check_version(v.value, v.given_cid) {
        Ok(c) => c,
        Err(e) => {
            let reason = match e {
                RecordError::CidMismatch => "cid_mismatch",
                RecordError::BadGivenCid => "bad_given_cid",
                _ => "invalid_value",
            };
            // The URI is cairn's subject, not content; the value never logs.
            // An Umbrae post's URI never logs either: its line goes at DEBUG
            // without it.
            if crate::model::subject::read_tier(v.uri) == crate::model::subject::ReadTier::Umbrae {
                tracing::debug!(
                    event = "snapshot_cid_unverified",
                    source = v.source.as_str(),
                    reason
                );
            } else {
                tracing::warn!(
                    event = "snapshot_cid_unverified",
                    uri = v.uri,
                    source = v.source.as_str(),
                    reason
                );
            }
            return Ok(Stored::Dropped);
        }
    };
    let cid = checked.cid.canonical();
    let kryphocron_pds = v.provenance == Provenance::AuthorPds
        && crate::model::subject::read_tier(v.uri) == crate::model::subject::ReadTier::Kryphocron;
    let (inserted,): (bool,) = sqlx::query_as(
        "INSERT INTO subject_snapshot
             (uri, did, cid, value_cbor, source, cid_source, provenance, e5_fallback,
              source_relay, fetched_at, indexed_at, observed_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8 OR $12, $9, clock_timestamp(), $10,
                 coalesce($10, clock_timestamp()))
         ON CONFLICT (uri, cid) DO UPDATE SET
             provenance = CASE
                 WHEN subject_snapshot.provenance = 'source_asserted'
                     THEN EXCLUDED.provenance
                 ELSE subject_snapshot.provenance END,
             e5_fallback = CASE
                 WHEN EXCLUDED.provenance = 'index' THEN false
                 WHEN $12 AND subject_snapshot.provenance <> 'index'
                      AND subject_snapshot.indexed_at IS NULL
                     THEN true
                 ELSE subject_snapshot.e5_fallback END,
             indexed_at = CASE
                 WHEN EXCLUDED.provenance = 'index'
                     THEN coalesce(subject_snapshot.indexed_at, EXCLUDED.indexed_at)
                 ELSE subject_snapshot.indexed_at END,
             source = CASE
                 WHEN subject_snapshot.source = 'reveal_fetch' AND $11
                      AND EXCLUDED.source <> 'reveal_fetch' AND EXCLUDED.source <> 'relay'
                     THEN EXCLUDED.source
                 ELSE subject_snapshot.source END
         RETURNING (xmax = 0)",
    )
    .bind(v.uri)
    .bind(v.did)
    .bind(&cid)
    .bind(&checked.block)
    .bind(v.source.as_str())
    .bind(checked.cid_source.as_str())
    .bind(v.provenance.as_str())
    .bind(v.e5_fallback)
    .bind(v.source_relay)
    .bind(v.indexed_at)
    .bind(v.intake)
    .bind(kryphocron_pds)
    .fetch_one(&mut *conn)
    .await?;
    // The version's clear-field blobs get their `subject_blob` row (declared
    // facts only) for the worker's blob check.
    if inserted {
        crate::media::facts::note_version(&mut *conn, v.did, v.uri, &checked.value).await?;
        // A reported post's thread is climbed from this version if none was.
        crate::model::opened::version_stored(&mut *conn, v.uri).await?;
    }
    // Commit verification: whatever path
    // stores a (uri, cid) a relay frame already proved takes `commit_proof =
    // verified` from its proof row or, when the proof was too large to
    // keep, from its verified hosting row. Raise-only.
    sqlx::query(
        "UPDATE subject_snapshot s SET commit_proof = 'verified', commit_proof_reason = NULL,
             commit_proof_rev = p.rev, commit_proof_cid = p.commit_cid,
             commit_proof_at = clock_timestamp()
         FROM (SELECT rev, commit_cid FROM (
                   SELECT 0 AS k, rev, commit_cid FROM relay_proof
                   WHERE uri = $1 AND cid = $2
                   UNION ALL
                   SELECT 1, signed_rev, commit_cid FROM hosting_event
                   WHERE kind = 'record' AND uri = $1 AND cid = $2 AND op IN ('create', 'update')
                         AND verification = 'verified'
               ) q ORDER BY k LIMIT 1) p
         WHERE s.uri = $1 AND s.cid = $2 AND s.commit_proof IS DISTINCT FROM 'verified'",
    )
    .bind(v.uri)
    .bind(&cid)
    .execute(conn)
    .await?;
    Ok(Stored::Version { cid, new: inserted })
}

/// A live-state fact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LiveFact {
    /// The record's current version.
    Current(String),
    /// The record was deleted (only the author's PDS reports this).
    Deleted,
}

/// Where a live-state fact came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveSource {
    /// E5's `live`, with `state_at` = `live.at` (prism's time of the fact).
    PrismIndex {
        /// `live.at`.
        at: DateTime<Utc>,
        /// The answer was `degraded`: it never clears `live_from_fallback`.
        degraded: bool,
    },
    /// The author's PDS; `state_at` is cairn's time of the answer.
    Pds,
    /// The author's PDS, with `state_at` the time cairn sent the read
    /// (database clock): the E5 re-read's PDS check, so an
    /// older answer never overwrites a reading written meanwhile.
    PdsFetchedAt(DateTime<Utc>),
}

/// What [`apply_live`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveOutcome {
    /// Written.
    Written,
    /// Ignored: older than the stored `state_at`.
    Older,
    /// Ignored: an E5 fact disagreeing with a PDS-sourced state
    /// (`live_from_fallback`); the E5 re-read settles it.
    HeldByFallback,
    /// An E5 fact agreeing with a PDS-sourced state: the marker is cleared.
    Agreed,
}

/// The stored live state of a URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveState {
    /// The current CID.
    pub current_cid: Option<String>,
    /// When the record was found deleted.
    pub deleted_at: Option<DateTime<Utc>>,
    /// The time of the stored fact.
    pub state_at: Option<DateTime<Utc>>,
    /// When a read last completed.
    pub checked_at: Option<DateTime<Utc>>,
    /// `prism_index` or `pds`.
    pub source: Option<String>,
    /// The live-state marker.
    pub live_from_fallback: bool,
}

/// Read a URI's live state.
///
/// # Errors
///
/// A database error.
pub async fn live_state(
    conn: &mut PgConnection,
    uri: &str,
) -> Result<Option<LiveState>, sqlx::Error> {
    type Row = (
        Option<String>,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
        Option<String>,
        bool,
    );
    let row: Option<Row> = sqlx::query_as(
        "SELECT current_cid, deleted_at, state_at, checked_at, source, live_from_fallback
         FROM subject_record_state WHERE uri = $1",
    )
    .bind(uri)
    .fetch_optional(conn)
    .await?;
    Ok(row.map(|r| LiveState {
        current_cid: r.0,
        deleted_at: r.1,
        state_at: r.2,
        checked_at: r.3,
        source: r.4,
        live_from_fallback: r.5,
    }))
}

/// Apply a live-state fact:
///
/// - a fact older than the stored `state_at` is ignored;
/// - while `live_from_fallback` is set, an E5 fact that disagrees with the
///   stored state is ignored, and one that agrees clears the marker;
/// - a PDS fact about a `postPrivate` sets `live_from_fallback`;
/// - a deletion sets `deleted_at` and clears `current_cid`; a current
///   version sets `current_cid` and clears `deleted_at`.
///
/// `checked_at` is stamped either way. Record caches, appviews and relays
/// never call this.
///
/// # Errors
///
/// A database error.
pub async fn apply_live(
    conn: &mut PgConnection,
    uri: &str,
    did: &str,
    fact: &LiveFact,
    source: LiveSource,
    kryphocron_post: bool,
) -> Result<LiveOutcome, sqlx::Error> {
    let now: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO subject_record_state (uri, did, checked_at) VALUES ($1, $2, clock_timestamp())
         ON CONFLICT (uri) DO UPDATE SET checked_at = EXCLUDED.checked_at
         RETURNING checked_at",
    )
    .bind(uri)
    .bind(did)
    .fetch_one(&mut *conn)
    .await?;
    let stored = live_state(conn, uri).await?.unwrap_or(LiveState {
        current_cid: None,
        deleted_at: None,
        state_at: None,
        checked_at: None,
        source: None,
        live_from_fallback: false,
    });
    let (state_at, source_col) = match source {
        LiveSource::PrismIndex { at, .. } => (at, "prism_index"),
        LiveSource::Pds => (now, "pds"),
        LiveSource::PdsFetchedAt(at) => (at, "pds"),
    };
    // While the marker is set an E5 fact is judged by agreement alone, so a
    // disagreement is held (and seen) whatever its time.
    if matches!(source, LiveSource::PrismIndex { .. }) && stored.live_from_fallback {
        let agrees = match fact {
            LiveFact::Current(cid) => {
                stored.deleted_at.is_none() && stored.current_cid.as_deref() == Some(cid)
            }
            LiveFact::Deleted => stored.deleted_at.is_some(),
        };
        let degraded = matches!(source, LiveSource::PrismIndex { degraded: true, .. });
        if !agrees || degraded {
            return Ok(LiveOutcome::HeldByFallback);
        }
        sqlx::query("UPDATE subject_record_state SET live_from_fallback = false WHERE uri = $1")
            .bind(uri)
            .execute(&mut *conn)
            .await?;
        return Ok(LiveOutcome::Agreed);
    }
    if stored.state_at.is_some_and(|s| state_at < s) {
        return Ok(LiveOutcome::Older);
    }
    let (current, deleted) = match fact {
        LiveFact::Current(cid) => (Some(cid.as_str()), None),
        LiveFact::Deleted => (None, Some(state_at)),
    };
    let marker = matches!(source, LiveSource::Pds | LiveSource::PdsFetchedAt(_)) && kryphocron_post;
    sqlx::query(
        "UPDATE subject_record_state
         SET current_cid = $2, deleted_at = $3, state_at = $4, source = $5,
             live_from_fallback = live_from_fallback OR $6
         WHERE uri = $1",
    )
    .bind(uri)
    .bind(current)
    .bind(deleted)
    .bind(state_at)
    .bind(source_col)
    .bind(marker)
    .execute(conn)
    .await?;
    Ok(LiveOutcome::Written)
}

/// Whether the URI holds a version flagged `e5_fallback` (one the PDS
/// served that E5 has not served). While one is held a `RecordNotFound`
/// agreeing with a stored deletion settles nothing: prism may not have
/// drained the create yet, and its later stale create must not bring the
/// post back.
///
/// # Errors
///
/// A database error.
pub async fn fallback_version_held(
    conn: &mut PgConnection,
    uri: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM subject_snapshot WHERE uri = $1 AND e5_fallback)",
    )
    .bind(uri)
    .fetch_one(conn)
    .await
}

/// Whether E5 has served the URI since its stored deletion was last read
/// from the author's PDS (`e5_served_since_deletion`). A `RecordNotFound`
/// agrees with a stored deletion only when this holds (and no fallback version
/// is held): a deletion cairn recorded before prism drained the create, for a
/// post cairn never captured, must not be cleared by prism's "not held".
///
/// # Errors
///
/// A database error.
pub async fn served_since_deletion(
    conn: &mut PgConnection,
    uri: &str,
) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, bool>(
        "SELECT e5_served_since_deletion FROM subject_record_state WHERE uri = $1",
    )
    .bind(uri)
    .fetch_optional(conn)
    .await?
    .unwrap_or(false))
}

/// An applied PDS reading of a deletion, the first or one repeating a
/// stored deletion: `e5_served_since_deletion` becomes whether the same
/// read's own E5 answer served the URI (`served`).
///
/// # Errors
///
/// A database error.
pub async fn note_deletion_reading(
    conn: &mut PgConnection,
    uri: &str,
    served: bool,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE subject_record_state SET e5_served_since_deletion = $2
         WHERE uri = $1 AND deleted_at IS NOT NULL",
    )
    .bind(uri)
    .bind(served)
    .execute(conn)
    .await?;
    Ok(())
}

/// A parsed E5 answer serving the URI, other than a PDS reading's own:
/// while the stored state is deleted it sets `e5_served_since_deletion`,
/// but only when its request was sent (`sent_at`, the database clock, taken
/// at or before the send) after the stored deletion's `state_at`. An answer
/// with no known send time never counts (the safe direction).
///
/// # Errors
///
/// A database error.
pub async fn note_e5_served(
    conn: &mut PgConnection,
    uri: &str,
    sent_at: Option<DateTime<Utc>>,
) -> Result<(), sqlx::Error> {
    let Some(sent_at) = sent_at else {
        return Ok(());
    };
    sqlx::query(
        "UPDATE subject_record_state SET e5_served_since_deletion = true
         WHERE uri = $1 AND deleted_at IS NOT NULL AND NOT e5_served_since_deletion
           AND state_at < $2",
    )
    .bind(uri)
    .bind(sent_at)
    .execute(conn)
    .await?;
    Ok(())
}

/// Whether the URI's stored live state is a deletion the author's PDS
/// reported (one stands against a `RecordNotFound`).
///
/// # Errors
///
/// A database error.
pub async fn deletion_stands(conn: &mut PgConnection, uri: &str) -> Result<bool, sqlx::Error> {
    Ok(live_state(conn, uri)
        .await?
        .is_some_and(|s| s.deleted_at.is_some() && s.source.as_deref() == Some("pds")))
}

/// A stored version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredVersion {
    /// The CID.
    pub cid: String,
    /// The first writer's source.
    pub source: String,
    /// The provenance.
    pub provenance: String,
    /// The fallback flag.
    pub e5_fallback: bool,
    /// The display order time.
    pub observed_at: DateTime<Utc>,
    /// The DAG-CBOR block.
    pub value_cbor: Vec<u8>,
}

/// The URI's **current version**: the stored version at
/// `current_cid` if held, else the strongest provenance, then the latest
/// `observed_at`, then CID order.
///
/// # Errors
///
/// A database error.
pub async fn current_version(
    conn: &mut PgConnection,
    uri: &str,
) -> Result<Option<StoredVersion>, sqlx::Error> {
    type Row = (String, String, String, bool, DateTime<Utc>, Vec<u8>);
    let row: Option<Row> = sqlx::query_as(
        "SELECT s.cid, s.source, s.provenance, s.e5_fallback, s.observed_at, s.value_cbor
         FROM subject_snapshot s
         LEFT JOIN subject_record_state r ON r.uri = s.uri
         WHERE s.uri = $1
         ORDER BY (r.current_cid IS NOT NULL AND s.cid = r.current_cid) DESC,
                  (s.provenance <> 'source_asserted') DESC,
                  s.observed_at DESC,
                  s.cid
         LIMIT 1",
    )
    .bind(uri)
    .fetch_optional(conn)
    .await?;
    Ok(row.map(|r| StoredVersion {
        cid: r.0,
        source: r.1,
        provenance: r.2,
        e5_fallback: r.3,
        observed_at: r.4,
        value_cbor: r.5,
    }))
}

/// Re-evaluate every non-`matched` `report_snapshot` row of the URI:
/// `matched` if a stored version has the
/// reported CID; else `not_found` if any version is stored; else `gone` if
/// the live state says deleted; else `unavailable`. Returns the rows whose
/// status changed.
///
/// # Errors
///
/// A database error.
pub async fn reevaluate(conn: &mut PgConnection, uri: &str) -> Result<u64, sqlx::Error> {
    let r = sqlx::query(&format!(
        "UPDATE report_snapshot rs SET status = n.status
         FROM (
             SELECT r.id, {} AS status
             FROM report_snapshot r
             WHERE r.uri = $1 AND r.status <> 'matched'
         ) n
         WHERE rs.id = n.id AND rs.status <> n.status",
        status_case("r.uri", "r.reported_cid")
    ))
    .bind(uri)
    .execute(conn)
    .await?;
    Ok(r.rows_affected())
}

/// The status rule as SQL, for the row naming `uri_col` and
/// `cid_col`.
fn status_case(uri_col: &str, cid_col: &str) -> String {
    format!(
        "CASE
             WHEN EXISTS (SELECT 1 FROM subject_snapshot s
                          WHERE s.uri = {uri_col} AND s.cid = {cid_col}) THEN 'matched'
             WHEN EXISTS (SELECT 1 FROM subject_snapshot s WHERE s.uri = {uri_col}) THEN 'not_found'
             WHEN EXISTS (SELECT 1 FROM subject_record_state l
                          WHERE l.uri = {uri_col} AND l.deleted_at IS NOT NULL) THEN 'gone'
             ELSE 'unavailable' END"
    )
}

/// Write a report's `report_snapshot` row, its status evaluated by the rule
/// [`reevaluate`] uses, and its first retry slot one minute after the report
/// (`reported_at`, the event's `created_at`). Returns the status.
///
/// # Errors
///
/// A database error.
pub async fn insert_report_row(
    conn: &mut PgConnection,
    event_id: i64,
    uri: &str,
    reported_cid: Option<&str>,
    reported_at: DateTime<Utc>,
) -> Result<String, sqlx::Error> {
    sqlx::query_scalar(&format!(
        "INSERT INTO report_snapshot
             (event_id, uri, reported_cid, status, next_attempt_at, labeler_id)
         SELECT $1, $2::text, $3::text, {}, $4::timestamptz + interval '1 minute',
                coalesce((SELECT labeler_id FROM moderation_event WHERE id = $1), 1)
         RETURNING status",
        status_case("$2::text", "$3::text")
    ))
    .bind(event_id)
    .bind(uri)
    .bind(reported_cid)
    .bind(reported_at)
    .fetch_one(conn)
    .await
}
