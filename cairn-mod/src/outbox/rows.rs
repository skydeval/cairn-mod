//! Outbox rows, the covered set and the blob CID rules.
//!
//! Rows are written **by target match, in every mode**. The pieces,
//! in the order an event path uses them:
//!
//! 1. **Before the event transaction** ([`resolve_target`]): with at least
//!    one `[[enforcement.pds]]` target configured, the subject DID is
//!    resolved (fresh, else cached however old, else the document stored
//!    with a snapshot) and its `#atproto_pds` endpoint, normalized, is
//!    matched against every identity of every target (`url` and
//!    `previous`). No document at all is `503 PdsResolutionUnavailable`.
//!    With no target configured nothing is resolved and every takedown is
//!    label-only. The result ([`TargetMatch::writes_rows`]) is what decides
//!    whether a takedown writes rows.
//! 2. **The caller's list** ([`caller_blob_cids`], before any read): a
//!    non-empty `subjectBlobCids` only on a record's label, takedown, mute
//!    or unmute, each entry a blob CIDv1, canonicalized; else `400
//!    InvalidRequest`.
//! 3. **In the event transaction, under the URI's lock, after the versions
//!    this request read are stored**: the [`covered_set`] from every stored
//!    version; [`check_caller_cids`] (`400 RecordNotRead`, `400
//!    BlobNotInRecord`); the event's own list ([`takedown_blob_cids`], or
//!    [`reversal_blob_cids`] for a record reversal, read before the event is
//!    written).
//! 4. **After the event is written** (so after the chain-tip lock):
//!    [`write_takedown_rows`] or [`write_reversal_rows`]. They write account
//!    and record rows first, then blob rows in ascending `(target_did, did,
//!    blob_cid)`, each through [`OrderedTx::outbox_row`], which refuses any
//!    other order.
//!
//! **Joins** ([`join_uri`]): every transaction that stores versions of a URI
//! under its lock calls it before committing; on an event path after the
//! chain-tip lock (the lock order refuses a chain-tip lock after an outbox
//! row), on a snapshot path right after storing. For each target whose
//! record row of the URI is applied, every blob the URI's stored versions
//! name that no blob row of that target lists for the URI joins: the URI is
//! added to the row (created with the record row's ref when absent), logged
//! `takedown_blob_joined` and noted for the Outbox screen. The covered set
//! of an applied record row already holds every version stored before its
//! takedown, so what joins is exactly what a version stored later names.
//!
//! **Desired state** is `applied` (for a blob row: `parents` non-empty).
//! Every change of it bumps `generation` and resets the attempt counters,
//! `dead`, `reconcile_failed` and `restore_frozen`, never the claim fields; a
//! write that leaves it unchanged (a second record covering a blob already
//! down, a reversal that leaves other pairs in `parents`, a reversal of a
//! row already lifted) bumps nothing. A blob row's ref is set when the row
//! goes to `applied = true` (created, or after a lift), by the takedown or
//! the join that did it, and kept otherwise: the ref names the push the PDS
//! holds.
//!
//! **Holders.** Several moderation labelers may take
//! one subject down at one target, which holds one takedown state, so rows
//! stay one per `(target, subject)` and record whose takedowns hold them:
//! an account or record row's `holders` (the labelers whose takedown of the
//! subject is in force and pushed there), a blob row's `parents` (pairs
//! `<labeler_id> <uri>`). `applied` is `holders ≠ ∅` (`parents ≠ ∅`), and a
//! row is pushed only when that flips: a takedown by L adds L (a push only
//! when the row was not applied), and its record takedown adds `(L, R)` to
//! every covered blob row; a join adds `(h, R)` for every holder `h` of R's
//! record row; a reversal by L removes L and `(L, R)`, and lifts only a row
//! it leaves empty. While another labeler holds a row its ref and
//! `record_cid` are those of the push the PDS holds. An applied row with no
//! holder recorded (written before the backfill) counts as the primary's.
//! `parent_uris` is neither read nor written (the contract step drops it).
//!
//! **Label-only takedowns** ([`TargetMatch::Unmatched`]) write no row,
//! whatever rows exist from earlier; they log `pds_target_unmatched` and
//! leave an [`OutboxNote`] for the Outbox screen's count. A reversal never
//! resolves: it updates the subject's existing rows at every target.
//!
//! No takedown path here writes a row of a subject whose PDS matched no
//! target.
//!
//! CIDs here are canonical CIDv1 base32 strings. A refusal never carries a
//! submitted CID: every message is fixed text. The covered-set walk
//! reads stored values as stored and never decodes `encodedContent`.

use std::collections::{BTreeSet, HashSet};
use std::future::Future;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgPool};
use url::Url;

use crate::clients::did::{DidDocument, DidResolver};
use crate::config::{PdsTarget, normalize_url};
use crate::db::txn::{OrderedTx, OutboxKey, TxError};
use crate::error::XrpcError;
use crate::model::cid::BlobCid;
use crate::model::events::EventType;
use crate::model::record::{blob_cids, decode_block};
use crate::model::subject::Enforceable;

/// The `service_state` key holding the restore epoch: a random
/// 64-bit value per `cairn admin restored`, absent (`0`) before any restore.
pub const RESTORE_EPOCH_KEY: &str = "restore_epoch";

/// The target a subject's pushes go to: its current identity, which every
/// row written for it stores.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// The target's current URL, normalized.
    pub url: String,
    /// The target's current DID.
    pub did: String,
}

/// An outbox row's `target_kind`: the kind of service its target is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetKind {
    /// An `[[enforcement.pds]]` target.
    Pds,
    /// An `[[enforcement.appview]]` target.
    Appview,
}

impl TargetKind {
    /// The stored value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pds => "pds",
            Self::Appview => "appview",
        }
    }
}

/// What the pre-chain-tip resolution found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetMatch {
    /// No `[[enforcement.pds]]` target is configured: label-only, nothing
    /// resolved, never refused for want of a DID document.
    NoTargets,
    /// The DID's `#atproto_pds` matches no target: label-only
    /// (`pds_target_unmatched`).
    Unmatched {
        /// The endpoint, normalized (`None`: the document names none).
        pds_url: Option<String>,
    },
    /// It matches this target.
    Matched(Target),
}

impl TargetMatch {
    /// Whether a takedown with this match writes outbox rows. It is stored
    /// on the event (`target_services`).
    pub fn writes_rows(&self) -> bool {
        matches!(self, Self::Matched(_))
    }
}

/// The target whose `url` or a `previous` URL equals `pds` after
/// normalization (lowercase scheme and host, default port and trailing
/// slash removed).
pub fn match_target(targets: &[PdsTarget], pds: &Url) -> Option<Target> {
    let n = normalize_url(pds.as_str()).ok()?;
    targets
        .iter()
        .find(|t| t.identities().any(|i| i.url == n))
        .map(|t| Target {
            url: t.current.url.as_str().to_owned(),
            did: t.current.did.as_str().to_owned(),
        })
}

/// DID resolution for [`resolve_target`]: a fresh resolution, else the
/// cached document however old, else the one stored with a snapshot.
pub trait TargetResolver: Send + Sync {
    /// The document, or `None` when none is available at all.
    fn resolve_for_target(
        &self,
        did: &str,
        pool: &PgPool,
    ) -> impl Future<Output = Result<Option<Arc<DidDocument>>, sqlx::Error>> + Send;
}

impl TargetResolver for DidResolver {
    async fn resolve_for_target(
        &self,
        did: &str,
        pool: &PgPool,
    ) -> Result<Option<Arc<DidDocument>>, sqlx::Error> {
        Ok(self
            .resolve_with_fallback(did, pool)
            .await?
            .map(|(doc, _)| doc))
    }
}

/// `503 PdsResolutionUnavailable` (retryable): no DID document at all.
pub fn pds_resolution_unavailable() -> XrpcError {
    XrpcError::unavailable(
        "PdsResolutionUnavailable",
        "the author's PDS could not be resolved; retry",
    )
}

/// Resolve `did`'s target before the event transaction (module docs, 1).
/// Takes no lock and runs no statement under one.
///
/// # Errors
///
/// `503 PdsResolutionUnavailable`, or `500` when reading the stored
/// document failed.
pub async fn resolve_target<R: TargetResolver>(
    targets: &[PdsTarget],
    resolver: &R,
    pool: &PgPool,
    did: &str,
) -> Result<TargetMatch, XrpcError> {
    if targets.is_empty() {
        return Ok(TargetMatch::NoTargets);
    }
    let doc = resolver
        .resolve_for_target(did, pool)
        .await
        .map_err(|e| {
            tracing::error!(event = "pds_target_resolve_failed", error = %crate::error::Error::from(e));
            XrpcError::internal()
        })?
        .ok_or_else(pds_resolution_unavailable)?;
    let Some(pds) = doc.pds_endpoint() else {
        return Ok(TargetMatch::Unmatched { pds_url: None });
    };
    Ok(match match_target(targets, &pds) {
        Some(t) => TargetMatch::Matched(t),
        None => TargetMatch::Unmatched {
            pds_url: Some(
                normalize_url(pds.as_str())
                    .map_or_else(|_| pds.as_str().to_owned(), |n| n.as_str().to_owned()),
            ),
        },
    })
}

/// A record's covered set: every blob a blob ref names in any stored
/// version, canonical, deduplicated, in canonical order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CoveredSet {
    /// How many versions of the record are stored.
    pub versions: usize,
    /// The canonical CIDs.
    pub cids: BTreeSet<String>,
}

impl CoveredSet {
    /// Whether any version is stored.
    pub fn any_version(&self) -> bool {
        self.versions > 0
    }

    /// The CIDs, in canonical order.
    pub fn list(&self) -> Vec<String> {
        self.cids.iter().cloned().collect()
    }
}

/// The covered set of `uri` from every stored version, in the caller's
/// transaction (under the URI's lock, after this request's versions are
/// stored). Logs nothing.
///
/// # Errors
///
/// A database error.
pub async fn covered_set(conn: &mut PgConnection, uri: &str) -> Result<CoveredSet, sqlx::Error> {
    let blocks: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT value_cbor FROM subject_snapshot WHERE uri = $1")
            .bind(uri)
            .fetch_all(conn)
            .await?;
    let mut out = CoveredSet {
        versions: blocks.len(),
        cids: BTreeSet::new(),
    };
    for block in &blocks {
        if let Ok(value) = decode_block(block) {
            out.cids
                .extend(blob_cids(&value).iter().map(BlobCid::canonical));
        }
    }
    Ok(out)
}

const NOT_ACCEPTED: &str =
    "subjectBlobCids is accepted only on a record's label, takedown, mute, unmute or divert event";
const NOT_A_BLOB_CID: &str = "subjectBlobCids holds an entry that is not a blob CIDv1";
const NOT_IN_RECORD: &str = "a media CID is not named by this record; take down the post instead";
const NOT_READ: &str = "this record has not been read yet; refresh it and retry";

/// The caller's `subjectBlobCids`, checked before any read: empty is
/// accepted on every event; a non-empty list
/// only on a record subject's label, takedown, mute, unmute or divert (the
/// blobs it sends), each entry a
/// raw sha2-256 CIDv1 in any multibase. Returns the canonical CIDs,
/// deduplicated, in canonical order.
///
/// # Errors
///
/// `400 InvalidRequest`, with fixed text naming no CID.
pub fn caller_blob_cids(
    kind: EventType,
    record_subject: bool,
    raw: &[String],
) -> Result<Vec<String>, XrpcError> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let allowed = matches!(
        kind,
        EventType::Label
            | EventType::Takedown
            | EventType::Mute
            | EventType::Unmute
            | EventType::Divert
    );
    if !record_subject || !allowed {
        return Err(XrpcError::invalid_request(NOT_ACCEPTED));
    }
    let mut out = BTreeSet::new();
    for text in raw {
        let cid = BlobCid::parse_canonical(text)
            .map_err(|_| XrpcError::invalid_request(NOT_A_BLOB_CID))?;
        out.insert(cid.canonical());
    }
    Ok(out.into_iter().collect())
}

/// `400 BlobNotInRecord`: also the one answer for any media CID named on a
/// post the caller may not read ([`crate::model::opened`]), whether or not
/// the post has it.
pub fn blob_not_in_record() -> XrpcError {
    XrpcError::bad_request("BlobNotInRecord", NOT_IN_RECORD)
}

/// Check the caller's canonical `cids` against the record's covered set, in
/// the event transaction before the event is written.
///
/// # Errors
///
/// `400 RecordNotRead` when a non-empty list meets a record with no stored
/// version; `400 BlobNotInRecord` when any CID is outside the set. Fixed
/// text, naming no CID.
pub fn check_caller_cids(cids: &[String], covered: &CoveredSet) -> Result<(), XrpcError> {
    if cids.is_empty() {
        return Ok(());
    }
    if !covered.any_version() {
        return Err(XrpcError::bad_request("RecordNotRead", NOT_READ));
    }
    if cids.iter().any(|c| !covered.cids.contains(c)) {
        return Err(blob_not_in_record());
    }
    Ok(())
}

/// A takedown event's own `subjectBlobCids`: the covered set when it
/// writes PDS rows, else `[]` (no PDS push; the fold keeps `blob_cids`).
/// An account takedown passes an empty set.
pub fn takedown_blob_cids(target: &TargetMatch, covered: &CoveredSet) -> Vec<String> {
    if target.writes_rows() {
        covered.list()
    } else {
        Vec::new()
    }
}

/// The two kinds of service a takedown is pushed to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Services {
    /// The subject's PDS (an `[[enforcement.pds]]` target).
    pub pds: bool,
    /// Every `[[enforcement.appview]]` target.
    pub appview: bool,
}

impl Services {
    /// The caller's `targetServices`, as Ozone's `getTakedownServices` reads
    /// it: absent or empty is both; otherwise each only when named, so a
    /// list naming neither is label-only.
    pub fn of_caller(caller: &[String]) -> Self {
        if caller.is_empty() {
            return Self {
                pds: true,
                appview: true,
            };
        }
        Self {
            pds: caller.iter().any(|s| s == "pds"),
            appview: caller.iter().any(|s| s == "appview"),
        }
    }

    /// The effective set: the caller's, `pds` only under a PDS match and
    /// `appview` only with an AppView target configured.
    pub fn effective(self, target: &TargetMatch, appview_targets: bool) -> Self {
        Self {
            pds: self.pds && target.writes_rows(),
            appview: self.appview && appview_targets,
        }
    }

    /// The stored `target_services`: `None` when PDS rows are written and,
    /// with an AppView target configured, AppView rows too (`network`);
    /// `pds` when only PDS rows are written while an AppView target is
    /// configured; [`crate::model::events::TARGET_APPVIEW`] when no PDS row
    /// is (AppView rows exactly when the set holds `appview`). So every row
    /// written before AppView targets means what it meant.
    pub fn stored(self, appview_targets: bool) -> Option<String> {
        if !self.pds {
            Some(crate::model::events::TARGET_APPVIEW.to_owned())
        } else if appview_targets && !self.appview {
            Some("pds".to_owned())
        } else {
            None
        }
    }
}

/// The AppView targets' current identities, in the config's order.
pub fn appview_targets(targets: &[PdsTarget]) -> Vec<Target> {
    targets
        .iter()
        .map(|t| Target {
            url: t.current.url.as_str().to_owned(),
            did: t.current.did.as_str().to_owned(),
        })
        .collect()
}

/// A blob row's `parents` entry for labeler `labeler_id`'s takedown of the
/// record `uri`: `<labeler_id> <uri>`.
pub fn parent_pair(labeler_id: i64, uri: &str) -> String {
    format!("{labeler_id} {uri}")
}

/// An applied account or record row's holders, with an applied row that
/// records none (written before the backfill) counted as the primary's.
fn effective_holders(applied: bool, holders: &[i64]) -> Vec<i64> {
    if applied && holders.is_empty() {
        vec![crate::model::labeler::PRIMARY]
    } else {
        holders.to_vec()
    }
}

/// A record reversal's own `subjectBlobCids`: the CIDs of the blob
/// rows, at every PDS target, that list labeler `labeler_id`'s takedown of
/// `uri`, deduplicated, in canonical order. Read in the
/// event transaction before the event is written; empty when no row lists
/// it (the event then carries no list).
///
/// # Errors
///
/// A database error.
pub async fn reversal_blob_cids(
    conn: &mut PgConnection,
    labeler_id: i64,
    did: &str,
    uri: &str,
) -> Result<Vec<String>, sqlx::Error> {
    // PDS rows only, so the list matches its takedown's.
    let cids: Vec<String> = sqlx::query_scalar(
        "SELECT blob_cid FROM enforcement_outbox
         WHERE kind = 'blob' AND did = $1 AND $2 = ANY(parents) AND target_kind = 'pds'",
    )
    .bind(did)
    .bind(parent_pair(labeler_id, uri))
    .fetch_all(conn)
    .await?;
    Ok(cids
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect())
}

/// The restore epoch, `"0"` before any restore.
///
/// # Errors
///
/// A database error.
pub async fn restore_epoch(conn: &mut PgConnection) -> Result<String, sqlx::Error> {
    let v: Option<String> =
        sqlx::query_scalar("SELECT value #>> '{}' FROM service_state WHERE key = $1")
            .bind(RESTORE_EPOCH_KEY)
            .fetch_optional(conn)
            .await?
            .flatten();
    Ok(
        v.filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            .unwrap_or_else(|| "0".to_owned()),
    )
}

/// A row's ref: `CAIRN-SUSPEND-<epoch>-<eventId>` for an account
/// suspension (a takedown with a duration), else
/// `CAIRN-TAKEDOWN-<epoch>-<eventId>`.
pub fn takedown_ref(epoch: &str, event_id: i64, suspend: bool) -> String {
    let kind = if suspend { "SUSPEND" } else { "TAKEDOWN" };
    format!("CAIRN-{kind}-{epoch}-{event_id}")
}

/// A row whose desired state a write changed (created, or `applied`
/// flipped): the generation it now asks the pusher for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Changed {
    /// The row id.
    pub id: i64,
    /// Its new generation.
    pub generation: i64,
    /// A blob row (which holds no negation); else an account or
    /// record row.
    pub blob: bool,
}

/// What a row write did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RowsWritten {
    /// Some row was written or updated (for a takedown: the target matched).
    pub wrote: bool,
    /// The rows whose desired state changed, in write order.
    pub changed: Vec<Changed>,
    /// A reversal's account or record rows that stay applied for another
    /// labeler's takedown: the reversal's own lift is not
    /// pushed, and its negation may have to wait (`other_holder`).
    pub held: Vec<i64>,
}

/// One takedown's rows.
#[derive(Debug, Clone, Copy)]
pub struct Takedown<'a> {
    /// The labeler whose takedown it is (it becomes a holder).
    pub labeler_id: i64,
    /// The subject: the account, or the record.
    pub subject: &'a Enforceable,
    /// The record row's `strongRef` cid: the takedown's subject CID.
    pub record_cid: Option<&'a str>,
    /// The takedown event.
    pub event_id: i64,
    /// An account suspension (a takedown with `durationInHours`).
    pub suspend: bool,
    /// The record's covered set (empty for an account).
    pub covered: &'a CoveredSet,
}

/// The fields of an outbox row a write reads back.
#[derive(Debug, sqlx::FromRow)]
struct Existing {
    id: i64,
    applied: bool,
    holders: Vec<i64>,
    parents: Vec<String>,
}

/// A desired-state change's resets.
const RESETS: &str = ", generation = generation + 1, attempts = 0, next_attempt_at = '-infinity',
     reconcile_attempts = 0, reconcile_next_at = '-infinity', dead = false,
     reconcile_failed = false, restore_frozen = false, unanswered_since = '-infinity'";

/// One update of a locked row.
struct Update<'a> {
    applied: bool,
    holders: Option<&'a [i64]>,
    parents: Option<&'a [String]>,
    reference: Option<&'a str>,
    record_cid: Option<&'a str>,
    target_url: Option<&'a str>,
    bump: bool,
}

async fn update(
    conn: &mut PgConnection,
    id: i64,
    u: Update<'_>,
    now: DateTime<Utc>,
) -> Result<i64, sqlx::Error> {
    let resets = if u.bump { RESETS } else { "" };
    sqlx::query_scalar(&format!(
        "UPDATE enforcement_outbox SET
             applied = $2,
             parents = coalesce($3::text[], parents),
             ref = coalesce($4::text, ref),
             record_cid = coalesce($5::text, record_cid),
             target_url = coalesce($6::text, target_url),
             updated_at = $7,
             holders = coalesce($8::bigint[], holders){resets}
         WHERE id = $1 RETURNING generation"
    ))
    .bind(id)
    .bind(u.applied)
    .bind(u.parents)
    .bind(u.reference)
    .bind(u.record_cid)
    .bind(u.target_url)
    .bind(now)
    .bind(u.holders)
    .fetch_one(conn)
    .await
}

async fn lock_by_id(conn: &mut PgConnection, id: i64) -> Result<Existing, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, applied, holders, parents FROM enforcement_outbox WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_one(conn)
    .await
}

/// Upsert the account or record row of a matched takedown by `t.labeler_id`
/// to `applied = true`, the labeler among its holders. A row
/// that was not applied gets the takedown's ref (and, for a record, its
/// `strongRef` cid) and a push; a row another labeler holds keeps the ref
/// the PDS holds and is not pushed again.
async fn upsert_subject_row(
    tx: &mut OrderedTx,
    target: &Target,
    kind: TargetKind,
    t: &Takedown<'_>,
    reference: &str,
    now: DateTime<Utc>,
) -> Result<Option<Changed>, TxError> {
    let existing = match t.subject {
        Enforceable::Account { did } => {
            let conn = tx.outbox_row(&OutboxKey::Account)?;
            let inserted: Option<(i64, i64)> = sqlx::query_as(
                "INSERT INTO enforcement_outbox
                     (kind, target_did, target_url, did, uri, record_cid, ref, applied,
                      created_at, updated_at, holders, target_kind)
                 VALUES ('account', $1, $2, $3, NULL, $4, $5, true, $6, $6, ARRAY[$7::bigint], $8)
                 ON CONFLICT (target_did, did) WHERE kind = 'account' DO NOTHING
                 RETURNING id, generation",
            )
            .bind(&target.did)
            .bind(&target.url)
            .bind(did)
            .bind(t.record_cid)
            .bind(reference)
            .bind(now)
            .bind(t.labeler_id)
            .bind(kind.as_str())
            .fetch_optional(&mut *conn)
            .await?;
            if let Some((id, generation)) = inserted {
                return Ok(Some(Changed {
                    id,
                    generation,
                    blob: false,
                }));
            }
            let existing: Existing = sqlx::query_as(
                "SELECT id, applied, holders, parents FROM enforcement_outbox
                 WHERE kind = 'account' AND target_did = $1 AND did = $2
                 FOR UPDATE",
            )
            .bind(&target.did)
            .bind(did)
            .fetch_one(&mut *conn)
            .await?;
            existing
        }
        Enforceable::Record { did, uri, .. } => {
            // The record key is a lookup, not a unique index: one row per
            // (target, URI) is kept here, under the chain-tip lock every
            // takedown holds, by a read before the insert.
            let conn = tx.outbox_row(&OutboxKey::Record)?;
            let key = crate::outbox::record_sql("", uri);
            let found: Option<Existing> = key
                .bind(
                    sqlx::query_as(&format!(
                        "SELECT id, applied, holders, parents FROM enforcement_outbox
                         WHERE target_did = $1 AND {}
                         FOR UPDATE",
                        key.render(2)
                    ))
                    .bind(&target.did),
                )
                .fetch_optional(&mut *conn)
                .await?;
            match found {
                Some(e) => e,
                None => {
                    let (id, generation): (i64, i64) = sqlx::query_as(
                        "INSERT INTO enforcement_outbox
                             (kind, target_did, target_url, did, uri, record_cid, ref, applied,
                              created_at, updated_at, holders)
                         VALUES ('record', $1, $2, $3, $4, $5, $6, true, $7, $7, ARRAY[$8::bigint])
                         RETURNING id, generation",
                    )
                    .bind(&target.did)
                    .bind(&target.url)
                    .bind(did)
                    .bind(uri)
                    .bind(t.record_cid)
                    .bind(reference)
                    .bind(now)
                    .bind(t.labeler_id)
                    .fetch_one(&mut *conn)
                    .await?;
                    return Ok(Some(Changed {
                        id,
                        generation,
                        blob: false,
                    }));
                }
            }
        }
    };
    let key = match t.subject {
        Enforceable::Account { .. } => OutboxKey::Account,
        Enforceable::Record { .. } => OutboxKey::Record,
    };
    let conn = tx.outbox_row(&key)?;
    let bump = !existing.applied;
    let mut holders = effective_holders(existing.applied, &existing.holders);
    // Held by another labeler: the PDS holds that push, whose ref stays.
    let held_by_other = !bump && holders.iter().any(|h| *h != t.labeler_id);
    if !holders.contains(&t.labeler_id) {
        holders.push(t.labeler_id);
    }
    let generation = update(
        conn,
        existing.id,
        Update {
            applied: true,
            holders: Some(&holders),
            parents: None,
            reference: (!held_by_other).then_some(reference),
            record_cid: if held_by_other { None } else { t.record_cid },
            target_url: Some(&target.url),
            bump,
        },
        now,
    )
    .await?;
    Ok(bump.then_some(Changed {
        id: existing.id,
        generation,
        blob: false,
    }))
}

/// What adding pairs to a blob row did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Added {
    /// The row already listed every pair.
    Listed,
    /// Added; the desired state was already `applied = true`.
    Joined,
    /// Added, and the row went to `applied = true` (created, or after a
    /// lift).
    Changed(Changed),
}

/// Add the `parents` pairs `pairs` ([`parent_pair`]) to the blob row
/// `(target, did, cid)`, creating it with `reference` when absent (the ref
/// is set only when the row goes to `applied = true`). One call per row, so
/// the outbox lock order holds.
#[allow(clippy::too_many_arguments)]
async fn add_parent(
    tx: &mut OrderedTx,
    target_did: &str,
    target_url: &str,
    kind: TargetKind,
    did: &str,
    cid: &str,
    pairs: &[String],
    reference: &str,
    now: DateTime<Utc>,
) -> Result<Added, TxError> {
    let conn = tx.outbox_row(&OutboxKey::Blob {
        target_did: target_did.to_owned(),
        did: did.to_owned(),
        blob_cid: cid.to_owned(),
    })?;
    let inserted: Option<(i64, i64)> = sqlx::query_as(
        "INSERT INTO enforcement_outbox
             (kind, target_did, target_url, did, blob_cid, parents, ref, applied,
              created_at, updated_at, target_kind)
         VALUES ('blob', $1, $2, $3, $4, $5::text[], $6, true, $7, $7, $8)
         ON CONFLICT (target_did, did, blob_cid) WHERE kind = 'blob' DO NOTHING
         RETURNING id, generation",
    )
    .bind(target_did)
    .bind(target_url)
    .bind(did)
    .bind(cid)
    .bind(pairs)
    .bind(reference)
    .bind(now)
    .bind(kind.as_str())
    .fetch_optional(&mut *conn)
    .await?;
    if let Some((id, generation)) = inserted {
        return Ok(Added::Changed(Changed {
            id,
            generation,
            blob: true,
        }));
    }
    let existing: Existing = sqlx::query_as(
        "SELECT id, applied, holders, parents FROM enforcement_outbox
         WHERE kind = 'blob' AND target_did = $1 AND did = $2 AND blob_cid = $3
         FOR UPDATE",
    )
    .bind(target_did)
    .bind(did)
    .bind(cid)
    .fetch_one(&mut *conn)
    .await?;
    let missing: Vec<&String> = pairs
        .iter()
        .filter(|p| !existing.parents.contains(p))
        .collect();
    if missing.is_empty() {
        return Ok(Added::Listed);
    }
    let mut parents = existing.parents.clone();
    parents.extend(missing.into_iter().cloned());
    let bump = !existing.applied;
    let generation = update(
        conn,
        existing.id,
        Update {
            applied: true,
            holders: None,
            parents: Some(&parents),
            reference: bump.then_some(reference),
            record_cid: None,
            target_url: Some(target_url),
            bump,
        },
        now,
    )
    .await?;
    Ok(if bump {
        Added::Changed(Changed {
            id: existing.id,
            generation,
            blob: true,
        })
    } else {
        Added::Joined
    })
}

/// The Outbox screen's notes that are not rows (`outbox_note`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoteKind {
    /// A label-only takedown: the author's PDS matched no target.
    PdsTargetUnmatched,
    /// A blob that joined a takedown from a version stored later.
    TakedownBlobJoined,
}

impl NoteKind {
    /// The column value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PdsTargetUnmatched => "pds_target_unmatched",
            Self::TakedownBlobJoined => "takedown_blob_joined",
        }
    }
}

/// One `outbox_note` row.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct OutboxNote {
    /// The row id.
    pub id: i64,
    /// The subject DID.
    pub did: String,
    /// The record URI (an unmatched account takedown has none).
    pub uri: Option<String>,
    /// The takedown event (unmatched).
    pub event_id: Option<i64>,
    /// The author's `#atproto_pds`, normalized (unmatched).
    pub pds_url: Option<String>,
    /// The blob row's target (joined).
    pub target_did: Option<String>,
    /// The joined blob, canonical (joined).
    pub blob_cid: Option<String>,
    /// When (database clock).
    pub created_at: DateTime<Utc>,
}

/// The count of `kind` notes and the latest `limit` of them, newest first:
/// the Outbox screen's "count with the latest few".
///
/// # Errors
///
/// A database error.
pub async fn notes(
    conn: &mut PgConnection,
    kind: NoteKind,
    limit: i64,
) -> Result<(i64, Vec<OutboxNote>), sqlx::Error> {
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM outbox_note WHERE kind = $1")
        .bind(kind.as_str())
        .fetch_one(&mut *conn)
        .await?;
    let latest = sqlx::query_as(
        "SELECT id, did, uri, event_id, pds_url, target_did, blob_cid, created_at
         FROM outbox_note WHERE kind = $1 ORDER BY id DESC LIMIT $2",
    )
    .bind(kind.as_str())
    .bind(limit)
    .fetch_all(conn)
    .await?;
    Ok((count, latest))
}

/// Write a takedown's rows (module docs, 4), in its event transaction after
/// the event is written, split by target kind.
///
/// - **PDS rows**, by `target`: `Matched`, the account row, or the record
///   row and one blob row per covered CID; `Unmatched`, no PDS row
///   (`pds_target_unmatched` is logged and noted); `NoTargets` (no PDS
///   target, or the caller's `targetServices` names no `pds`), none.
/// - **AppView rows**, for every target of `appview` (the configured
///   `[[enforcement.appview]]` targets the caller's set allows), whatever
///   the PDS match: an account's account row, or one blob row per CID of a
///   record's blob set (its covered set); never a record row.
///
/// One pass writes every account and record row of both kinds, then the
/// blob rows of both kinds in one ascending `(target_did, did, blob_cid)`
/// sequence, the order [`OrderedTx::outbox_row`] keeps.
/// [`RowsWritten::wrote`] counts PDS rows only (a takedown re-read is for
/// a PDS cairn enforces at).
///
/// # Errors
///
/// A lock-order refusal (the chain-tip lock is not held, or an outbox row
/// came earlier out of order) or a database error.
pub async fn write_takedown_rows(
    tx: &mut OrderedTx,
    target: &TargetMatch,
    appview: &[Target],
    t: &Takedown<'_>,
) -> Result<RowsWritten, TxError> {
    let mut out = RowsWritten::default();
    let pds = match target {
        TargetMatch::NoTargets => None,
        TargetMatch::Unmatched { pds_url } => {
            let now = tx.db_now().await?;
            tracing::info!(
                event = "pds_target_unmatched",
                did = t.subject.did(),
                uri = t.subject.uri().unwrap_or_default(),
                event_id = t.event_id
            );
            sqlx::query(
                "INSERT INTO outbox_note (kind, did, uri, event_id, pds_url, created_at)
                 VALUES ('pds_target_unmatched', $1, $2, $3, $4, $5)",
            )
            .bind(t.subject.did())
            .bind(t.subject.uri())
            .bind(t.event_id)
            .bind(pds_url)
            .bind(now)
            .execute(tx.after_chain_tip()?)
            .await?;
            None
        }
        TargetMatch::Matched(target) => Some(target),
    };
    if pds.is_none() && appview.is_empty() {
        return Ok(out);
    }
    // An outbox row is never written before the chain-tip lock.
    tx.after_chain_tip()?;
    let now = tx.db_now().await?;
    let epoch = restore_epoch(tx.conn()).await?;
    let suspend = t.suspend && matches!(t.subject, Enforceable::Account { .. });
    let reference = takedown_ref(&epoch, t.event_id, suspend);
    // The account and record rows of both kinds.
    if let Some(p) = pds {
        out.wrote = true;
        out.changed
            .extend(upsert_subject_row(tx, p, TargetKind::Pds, t, &reference, now).await?);
    }
    if let Enforceable::Account { .. } = t.subject {
        for a in appview {
            out.changed
                .extend(upsert_subject_row(tx, a, TargetKind::Appview, t, &reference, now).await?);
        }
    }
    if let Enforceable::Record { did, uri, .. } = t.subject {
        // Each labeler's post takedown covers the post's blobs on its own,
        // whether or not its record row push ran; the blob rows of both
        // kinds in one ascending sequence.
        let mut blob_targets: Vec<(&Target, TargetKind)> = pds
            .map(|p| (p, TargetKind::Pds))
            .into_iter()
            .chain(appview.iter().map(|a| (a, TargetKind::Appview)))
            .collect();
        blob_targets.sort_by(|a, b| a.0.did.cmp(&b.0.did));
        let pair = [parent_pair(t.labeler_id, uri)];
        for (target, kind) in blob_targets {
            for cid in &t.covered.cids {
                let added = add_parent(
                    tx,
                    &target.did,
                    &target.url,
                    kind,
                    did,
                    cid,
                    &pair,
                    &reference,
                    now,
                )
                .await?;
                if let Added::Changed(c) = added {
                    out.changed.push(c);
                }
            }
        }
    }
    Ok(out)
}

/// Write labeler `labeler_id`'s reversal's rows (any mode), in its event
/// transaction after the event is written: the labeler
/// leaves the holders of the subject's account rows (`uri` `None`) or
/// record rows at every target, and a row it leaves with no holder goes to
/// `applied = false`; one another labeler still holds changes no desired
/// state and is listed in [`RowsWritten::held`] (so is an applied row the
/// labeler never held: its own takedown there was label-only). For a
/// record, the labeler's pair is removed from every blob row listing it, in
/// ascending order, and a row left with no pair goes to `applied = false`.
/// A row already lifted, or a blob row other pairs still hold, changes no
/// desired state.
///
/// # Errors
///
/// A lock-order refusal or a database error.
pub async fn write_reversal_rows(
    tx: &mut OrderedTx,
    labeler_id: i64,
    subject: &Enforceable,
) -> Result<RowsWritten, TxError> {
    let did = subject.did();
    let uri = subject.uri();
    tx.after_chain_tip()?;
    let now = tx.db_now().await?;
    let mut out = RowsWritten::default();
    let mut subject_rows: Vec<(String, i64)> = match uri {
        None => {
            sqlx::query_as(
                "SELECT target_did, id FROM enforcement_outbox
                 WHERE kind = 'account' AND did = $1",
            )
            .bind(did)
            .fetch_all(tx.conn())
            .await?
        }
        Some(u) => {
            let key = crate::outbox::record_sql("", u);
            key.bind(sqlx::query_as(&format!(
                "SELECT target_did, id FROM enforcement_outbox WHERE {}",
                key.render(1)
            )))
            .fetch_all(tx.conn())
            .await?
        }
    };
    subject_rows.sort();
    let key = if uri.is_some() {
        OutboxKey::Record
    } else {
        OutboxKey::Account
    };
    for (_, id) in subject_rows {
        let conn = tx.outbox_row(&key)?;
        let existing = lock_by_id(conn, id).await?;
        out.wrote = true;
        if !existing.applied {
            continue;
        }
        let holders = effective_holders(existing.applied, &existing.holders);
        let left: Vec<i64> = holders
            .iter()
            .copied()
            .filter(|h| *h != labeler_id)
            .collect();
        if !left.is_empty() {
            // Another labeler's takedown still holds it: no push, and the
            // ref stays the one the PDS holds.
            if left.len() != holders.len() {
                update(
                    conn,
                    id,
                    Update {
                        applied: true,
                        holders: Some(&left),
                        parents: None,
                        reference: None,
                        record_cid: None,
                        target_url: None,
                        bump: false,
                    },
                    now,
                )
                .await?;
            }
            out.held.push(id);
            continue;
        }
        let generation = update(
            conn,
            id,
            Update {
                applied: false,
                holders: Some(&[]),
                parents: None,
                reference: None,
                record_cid: None,
                target_url: None,
                bump: true,
            },
            now,
        )
        .await?;
        out.changed.push(Changed {
            id,
            generation,
            blob: false,
        });
    }
    let Some(uri) = uri else {
        return Ok(out);
    };
    let pair = parent_pair(labeler_id, uri);
    let mut blobs: Vec<(String, String, i64)> = sqlx::query_as(
        "SELECT target_did, blob_cid, id FROM enforcement_outbox
         WHERE kind = 'blob' AND did = $1 AND $2 = ANY(parents)",
    )
    .bind(did)
    .bind(&pair)
    .fetch_all(tx.conn())
    .await?;
    blobs.sort();
    for (target_did, cid, id) in blobs {
        let conn = tx.outbox_row(&OutboxKey::Blob {
            target_did,
            did: did.to_owned(),
            blob_cid: cid,
        })?;
        let existing = lock_by_id(conn, id).await?;
        if !existing.parents.contains(&pair) {
            continue;
        }
        let parents: Vec<String> = existing
            .parents
            .into_iter()
            .filter(|p| *p != pair)
            .collect();
        let applied = existing.applied && !parents.is_empty();
        let bump = applied != existing.applied;
        out.wrote = true;
        let generation = update(
            conn,
            id,
            Update {
                applied,
                holders: None,
                parents: Some(&parents),
                reference: None,
                record_cid: None,
                target_url: None,
                bump,
            },
            now,
        )
        .await?;
        if bump {
            out.changed.push(Changed {
                id,
                generation,
                blob: true,
            });
        }
    }
    Ok(out)
}

/// Join the blobs the stored versions of `uri` (by `did`) name to every
/// applied record row of the URI (module docs, "Joins"). Call it under the
/// URI's lock in every transaction that stores versions, before commit; on
/// an event path after the chain-tip lock. Returns how many `(target, CID)`
/// pairs joined.
///
/// # Errors
///
/// A lock-order refusal (an out-of-order outbox row) or a database error.
pub async fn join_uri(tx: &mut OrderedTx, uri: &str, did: &str) -> Result<usize, TxError> {
    let key = crate::outbox::record_sql("", uri);
    let mut records: Vec<(String, String, String, Vec<i64>)> = key
        .bind(sqlx::query_as(&format!(
            "SELECT target_did, target_url, ref, holders FROM enforcement_outbox
             WHERE {} AND applied",
            key.render(1)
        )))
        .fetch_all(tx.conn())
        .await?;
    if records.is_empty() {
        return Ok(0);
    }
    records.sort();
    let covered = covered_set(tx.conn(), uri).await?;
    if covered.cids.is_empty() {
        return Ok(0);
    }
    let cids: Vec<String> = covered.list();
    let listed: HashSet<(String, String, String)> =
        sqlx::query_as::<_, (String, String, Vec<String>)>(
            "SELECT target_did, blob_cid, parents FROM enforcement_outbox
         WHERE kind = 'blob' AND did = $1 AND blob_cid = ANY($2)",
        )
        .bind(did)
        .bind(&cids)
        .fetch_all(tx.conn())
        .await?
        .into_iter()
        .flat_map(|(t, c, ps)| ps.into_iter().map(move |p| (t.clone(), c.clone(), p)))
        .collect();
    // The blob joins for **every** holder of the record row.
    let mut todo: Vec<(&str, &str, &str, &str, Vec<String>)> = Vec::new();
    for (target_did, target_url, reference, holders) in &records {
        let pairs: Vec<String> = effective_holders(true, holders)
            .into_iter()
            .map(|h| parent_pair(h, uri))
            .collect();
        for cid in &covered.cids {
            let missing: Vec<String> = pairs
                .iter()
                .filter(|p| !listed.contains(&(target_did.clone(), cid.clone(), (*p).clone())))
                .cloned()
                .collect();
            if !missing.is_empty() {
                todo.push((
                    target_did.as_str(),
                    cid.as_str(),
                    target_url,
                    reference,
                    missing,
                ));
            }
        }
    }
    if todo.is_empty() {
        return Ok(0);
    }
    todo.sort_unstable();
    let now = tx.db_now().await?;
    let mut joined = 0;
    for (target_did, cid, target_url, reference, pairs) in todo {
        // A record row is a PDS target's: so is the blob row it joins.
        let added = add_parent(
            tx,
            target_did,
            target_url,
            TargetKind::Pds,
            did,
            cid,
            &pairs,
            reference,
            now,
        )
        .await?;
        if added == Added::Listed {
            continue;
        }
        joined += 1;
        tracing::info!(event = "takedown_blob_joined", uri, cid, target_did);
        sqlx::query(
            "INSERT INTO outbox_note (kind, did, uri, target_did, blob_cid, created_at)
             VALUES ('takedown_blob_joined', $1, $2, $3, $4, $5)",
        )
        .bind(did)
        .bind(uri)
        .bind(target_did)
        .bind(cid)
        .bind(now)
        .execute(tx.conn())
        .await?;
    }
    Ok(joined)
}

#[cfg(test)]
mod tests;
