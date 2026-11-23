//! Renamed targets: the startup rewrite and merge (a target's `previous` entries).
//!
//! `cairn serve` runs [`rewrite`] once at startup, after it holds the
//! instance lock and before it serves or the pusher runs, in one
//! transaction:
//!
//! - **Rewrite.** Every outbox row whose stored URL or `target_did` matches
//!   **any** identity of a configured target (`url`, `did`, `previous`)
//!   but whose stored (URL, DID) pair is not the target's current one (a
//!   `previous` identity, or a URL-only change that kept the DID) gets the
//!   current `url` and `did`.
//! - **Merge.** Rows that would land on one key are folded into one
//!   **before** the update, so the unique indexes always hold: the union of
//!   their `holders` (a blob row's: of their `parents` pairs), and desired
//!   state `applied` derived from it; the ref and
//!   `record_cid` of the latest takedown still in force among them; the
//!   **kept row** is the one already under the current identity, else the
//!   one whose takedown is latest. When every folded row is confirmed at the
//!   merged state nothing is re-pushed; otherwise the generation is set above
//!   every folded row's and bumped, with the kept row's push confirmation,
//!   the latest `uncertain_until` and the latest `pushed_confirmed_at`.
//!   Pending negations are re-pointed at the kept row with its new
//!   generation, one per reversal. The others are deleted;
//!   `outbox_target_merged` is logged.
//! - **Failure flags** (every rewritten or merged row): `dead` is cleared
//!   with its attempt counter; `reconcile_failed` with desired `applied =
//!   true` is cleared with its counter and the row made reconcile-due, and
//!   with `applied = false` is **kept** (a reconcile could lift a takedown a
//!   restore lost).
//! - **Freeze.** A merged row is `restore_frozen` if any folded row was and
//!   the merged desired state is `applied = false`.
//! - The old identities' `enforcement_target` rows merge into the current
//!   DID's with the latest `rate_limited_until`.
//! - Rows whose stored target matches no configured identity of either list
//!   (`[[enforcement.pds]]`, `[[enforcement.appview]]`) are counted and
//!   logged `outbox_target_unconfigured`; they keep their stored target and
//!   are still pushed there. Each target's rewrite reads the rows of its own
//!   kind only.
//! - **A target moved between the lists** refuses the start before anything
//!   changes (`outbox_target_kind_moved`, exit 78): rows of one kind whose
//!   stored URL or DID is an identity of the other list.
//!
//! The rewrite is idempotent: on a later start no row differs from its
//! target's current pair. The stamps a merge once kept are gone: those
//! columns were removed with the restore-state check (migration 0007).

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgPool};

use crate::config::PdsTarget;

/// What the startup rewrite did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RewriteReport {
    /// Rows moved to their target's current identity (merged rows count
    /// once, as their kept row).
    pub rewritten: usize,
    /// Merges (keys on which several rows were folded into one).
    pub merged: usize,
    /// Rows deleted by merges.
    pub folded_away: usize,
    /// Rows whose stored target matches no configured identity.
    pub unconfigured: i64,
}

/// A row's unique key within one target: `(kind, did, uri, blob_cid)`.
type RowKey = (String, String, Option<String>, Option<String>);

#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct Row {
    pub(crate) id: i64,
    pub(crate) kind: String,
    pub(crate) target_did: String,
    pub(crate) target_url: String,
    pub(crate) did: String,
    pub(crate) uri: Option<String>,
    pub(crate) blob_cid: Option<String>,
    pub(crate) record_cid: Option<String>,
    pub(crate) holders: Vec<i64>,
    pub(crate) parents: Vec<String>,
    pub(crate) reference: String,
    pub(crate) applied: bool,
    pub(crate) generation: i64,
    pub(crate) pushed_generation: i64,
    pub(crate) pushed_applied: bool,
    /// `None`: `-infinity`.
    pub(crate) pushed_confirmed_at: Option<DateTime<Utc>>,
    /// `None`: `-infinity`.
    pub(crate) uncertain_until: Option<DateTime<Utc>>,
    pub(crate) reconcile_attempts: i32,
    pub(crate) reconcile_failed: bool,
    pub(crate) restore_frozen: bool,
}

impl Row {
    /// The takedown event the ref names (`CAIRN-…-<epoch>-<eventId>`).
    pub(crate) fn ref_event(&self) -> i64 {
        self.reference
            .rsplit('-')
            .next()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0)
    }
}

/// The merged row's values.
pub(crate) struct Merged {
    pub(crate) applied: bool,
    pub(crate) holders: Vec<i64>,
    pub(crate) parents: Vec<String>,
    pub(crate) reference: String,
    pub(crate) record_cid: Option<String>,
    pub(crate) generation: i64,
    pub(crate) pushed_generation: i64,
    pub(crate) pushed_applied: bool,
    pub(crate) pushed_confirmed_at: Option<DateTime<Utc>>,
    pub(crate) uncertain_until: Option<DateTime<Utc>>,
    pub(crate) reconcile_failed: bool,
    pub(crate) reconcile_attempts: i32,
    pub(crate) restore_frozen: bool,
    /// Made reconcile-due (`uncertain_until = now`).
    pub(crate) reconcile_due: bool,
}

/// Fold `rows` (one key, all of one target) into the kept row's values.
pub(crate) fn merge(rows: &[Row], kept: &Row) -> Merged {
    // The union of the holders and of the blob pairs, and
    // the desired state derived from it (an applied row that records no
    // holder counts as the primary's).
    let mut holders: Vec<i64> = rows
        .iter()
        .flat_map(|r| {
            if r.applied && r.holders.is_empty() && r.kind != "blob" {
                vec![crate::model::labeler::PRIMARY]
            } else {
                r.holders.clone()
            }
        })
        .collect();
    holders.sort_unstable();
    holders.dedup();
    let mut parents: Vec<String> = rows
        .iter()
        .flat_map(|r| r.parents.iter().cloned())
        .collect();
    parents.sort();
    parents.dedup();
    let applied = if kept.kind == "blob" {
        !parents.is_empty()
    } else {
        !holders.is_empty()
    };
    // The latest takedown still in force (else the kept row's).
    let latest = rows
        .iter()
        .filter(|r| r.applied)
        .max_by_key(|r| (r.ref_event(), r.id))
        .unwrap_or(kept);
    let confirmed = rows.iter().all(|r| {
        r.pushed_generation == r.generation
            && r.pushed_applied == applied
            && r.uncertain_until.is_none()
    });
    let any_failed = rows.iter().any(|r| r.reconcile_failed);
    let keep_failed = any_failed && !applied;
    let (generation, pushed_confirmed_at, uncertain_until) = if confirmed {
        (
            kept.generation,
            kept.pushed_confirmed_at,
            kept.uncertain_until,
        )
    } else {
        (
            rows.iter().map(|r| r.generation).max().unwrap_or(1) + 1,
            rows.iter().filter_map(|r| r.pushed_confirmed_at).max(),
            rows.iter().filter_map(|r| r.uncertain_until).max(),
        )
    };
    Merged {
        applied,
        holders,
        parents,
        reference: latest.reference.clone(),
        record_cid: latest.record_cid.clone(),
        generation,
        pushed_generation: kept.pushed_generation,
        pushed_applied: kept.pushed_applied,
        pushed_confirmed_at,
        uncertain_until,
        reconcile_failed: keep_failed,
        reconcile_attempts: if keep_failed {
            rows.iter().map(|r| r.reconcile_attempts).max().unwrap_or(0)
        } else {
            0
        },
        restore_frozen: !applied && rows.iter().any(|r| r.restore_frozen),
        reconcile_due: any_failed && applied,
    }
}

/// Why the startup rewrite refused the start.
#[derive(Debug, thiserror::Error)]
pub enum RewriteError {
    /// A database error; nothing is changed.
    #[error(transparent)]
    Db(#[from] sqlx::Error),
    /// A row of one target kind has a stored URL or DID that is an identity
    /// of the other list: the target was moved between
    /// `[[enforcement.pds]]` and `[[enforcement.appview]]`. A service is a
    /// PDS or an AppView; the remedy is to put it back in its list.
    #[error(
        "outbox rows of {identity} were written for an {stored} target, and it is now an {configured} target; put it back in its list"
    )]
    KindMoved {
        /// The identity.
        identity: String,
        /// The rows' kind.
        stored: &'static str,
        /// The list it is in now.
        configured: &'static str,
    },
}

/// Every URL and DID of `targets`, current and `previous`.
fn identities(targets: &[PdsTarget]) -> (Vec<String>, Vec<String>) {
    let urls = targets
        .iter()
        .flat_map(PdsTarget::identities)
        .map(|i| i.url.as_str().to_owned())
        .collect();
    let dids = targets
        .iter()
        .flat_map(PdsTarget::identities)
        .map(|i| i.did.as_str().to_owned())
        .collect();
    (urls, dids)
}

/// The startup rewrite and merge (module docs), in one transaction, over
/// both target lists: every target's rows of its own kind, and as
/// unconfigured only the rows no identity of either list names. Before it
/// changes anything it refuses a target moved between the lists
/// ([`RewriteError::KindMoved`]): its rows would otherwise meet the new
/// kind's on keys that hold no kind.
///
/// # Errors
///
/// [`RewriteError`]; nothing is changed.
pub async fn rewrite(
    pool: &PgPool,
    pds: &[PdsTarget],
    appview: &[PdsTarget],
) -> Result<RewriteReport, RewriteError> {
    let mut tx = pool.begin().await?;
    let mut report = RewriteReport::default();
    for (list, kind, other) in [(pds, "pds", "appview"), (appview, "appview", "pds")] {
        let (urls, dids) = identities(list);
        let moved: Option<String> = sqlx::query_scalar(
            "SELECT CASE WHEN target_url = ANY($1) THEN target_url ELSE target_did END
             FROM enforcement_outbox
             WHERE target_kind = $3 AND (target_url = ANY($1) OR target_did = ANY($2))
             LIMIT 1",
        )
        .bind(&urls)
        .bind(&dids)
        .bind(other)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(identity) = moved {
            let (stored, configured) = if kind == "pds" {
                ("appview", "pds")
            } else {
                ("pds", "appview")
            };
            tracing::error!(
                event = "outbox_target_kind_moved",
                identity = %identity,
                stored,
                configured
            );
            return Err(RewriteError::KindMoved {
                identity,
                stored,
                configured,
            });
        }
    }
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut *tx)
        .await?;
    for t in pds {
        rewrite_target(&mut tx, t, "pds", now, &mut report).await?;
    }
    for t in appview {
        rewrite_target(&mut tx, t, "appview", now, &mut report).await?;
    }
    let (mut urls, mut dids) = identities(pds);
    let (u, d) = identities(appview);
    urls.extend(u);
    dids.extend(d);
    report.unconfigured = sqlx::query_scalar(
        "SELECT count(*) FROM enforcement_outbox
         WHERE NOT (target_url = ANY($1) OR target_did = ANY($2))",
    )
    .bind(&urls)
    .bind(&dids)
    .fetch_one(&mut *tx)
    .await?;
    if report.unconfigured > 0 {
        tracing::warn!(
            event = "outbox_target_unconfigured",
            count = report.unconfigured
        );
    }
    tx.commit().await?;
    Ok(report)
}

/// One target's rows (of its `kind`) and its rate-limit row.
async fn rewrite_target(
    conn: &mut PgConnection,
    t: &PdsTarget,
    kind: &str,
    now: DateTime<Utc>,
    report: &mut RewriteReport,
) -> Result<(), sqlx::Error> {
    let (url, did) = (t.current.url.as_str(), t.current.did.as_str());
    let urls: Vec<String> = t.identities().map(|i| i.url.as_str().to_owned()).collect();
    let dids: Vec<String> = t.identities().map(|i| i.did.as_str().to_owned()).collect();
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, kind, target_did, target_url, did, uri, blob_cid, record_cid, holders,
                parents, ref AS reference, applied, generation, pushed_generation, pushed_applied,
                CASE WHEN isfinite(pushed_confirmed_at) THEN pushed_confirmed_at END
                    AS pushed_confirmed_at,
                CASE WHEN isfinite(uncertain_until) THEN uncertain_until END
                    AS uncertain_until,
                reconcile_attempts, reconcile_failed, restore_frozen
         FROM enforcement_outbox
         WHERE (target_url = ANY($1) OR target_did = ANY($2)) AND target_kind = $3
         ORDER BY id FOR UPDATE",
    )
    .bind(&urls)
    .bind(&dids)
    .bind(kind)
    .fetch_all(&mut *conn)
    .await?;
    let mut groups: BTreeMap<RowKey, Vec<Row>> = BTreeMap::new();
    for r in rows {
        groups
            .entry((
                r.kind.clone(),
                r.did.clone(),
                r.uri.clone(),
                r.blob_cid.clone(),
            ))
            .or_default()
            .push(r);
    }
    let current = |r: &Row| r.target_url == url && r.target_did == did;
    for rows in groups.values() {
        if rows.iter().all(current) {
            continue;
        }
        report.rewritten += 1;
        let kept = rows
            .iter()
            .find(|r| current(r))
            .or_else(|| rows.iter().max_by_key(|r| (r.ref_event(), r.id)))
            .expect("a group has a row");
        let m = if rows.len() == 1 {
            // A single row keeps its state; only the failure flags change.
            let r = kept;
            Merged {
                applied: r.applied,
                holders: r.holders.clone(),
                parents: r.parents.clone(),
                reference: r.reference.clone(),
                record_cid: r.record_cid.clone(),
                generation: r.generation,
                pushed_generation: r.pushed_generation,
                pushed_applied: r.pushed_applied,
                pushed_confirmed_at: r.pushed_confirmed_at,
                uncertain_until: r.uncertain_until,
                reconcile_failed: r.reconcile_failed && !r.applied,
                reconcile_attempts: if r.reconcile_failed && !r.applied {
                    r.reconcile_attempts
                } else {
                    0
                },
                restore_frozen: r.restore_frozen,
                reconcile_due: r.reconcile_failed && r.applied,
            }
        } else {
            merge(rows, kept)
        };
        let others: Vec<i64> = rows
            .iter()
            .map(|r| r.id)
            .filter(|id| *id != kept.id)
            .collect();
        if !others.is_empty() {
            sqlx::query("DELETE FROM enforcement_outbox WHERE id = ANY($1)")
                .bind(&others)
                .execute(&mut *conn)
                .await?;
            report.merged += 1;
            report.folded_away += others.len();
        }
        sqlx::query(
            "UPDATE enforcement_outbox SET
                 target_url = $2, target_did = $3, applied = $4, parents = $5, ref = $6,
                 record_cid = $7, generation = $8, pushed_generation = $9, pushed_applied = $10,
                 pushed_confirmed_at = coalesce($11, '-infinity'::timestamptz),
                 uncertain_until = CASE WHEN $16 THEN $17
                                        ELSE coalesce($12, '-infinity'::timestamptz) END,
                 dead = false, attempts = 0, next_attempt_at = '-infinity',
                 reconcile_failed = $13, reconcile_attempts = $14,
                 reconcile_next_at = '-infinity', restore_frozen = $15,
                 claim_token = NULL, claimed_until = '-infinity', updated_at = $17,
                 holders = $18
             WHERE id = $1",
        )
        .bind(kept.id)
        .bind(url)
        .bind(did)
        .bind(m.applied)
        .bind(&m.parents)
        .bind(&m.reference)
        .bind(&m.record_cid)
        .bind(m.generation)
        .bind(m.pushed_generation)
        .bind(m.pushed_applied)
        .bind(m.pushed_confirmed_at)
        .bind(m.uncertain_until)
        .bind(m.reconcile_failed)
        .bind(m.reconcile_attempts)
        .bind(m.restore_frozen)
        .bind(m.reconcile_due)
        .bind(now)
        .bind(&m.holders)
        .execute(&mut *conn)
        .await?;
        if !others.is_empty() {
            let all: Vec<i64> = rows.iter().map(|r| r.id).collect();
            // Pending negations: re-pointed at the kept row with its new
            // generation, one per reversal.
            sqlx::query(
                "UPDATE label_negation_pending SET outbox_row_id = $1,
                     generation_at_reversal = CASE WHEN kind = 'own' THEN $3 END
                 WHERE outbox_row_id = ANY($2)",
            )
            .bind(kept.id)
            .bind(&all)
            .bind(m.generation)
            .execute(&mut *conn)
            .await?;
            sqlx::query(
                "DELETE FROM label_negation_pending p
                 WHERE p.outbox_row_id = $1
                   AND EXISTS (SELECT 1 FROM label_negation_pending q
                               WHERE q.outbox_row_id = p.outbox_row_id
                                 AND q.reversal_event_id = p.reversal_event_id
                                 AND q.kind = p.kind AND q.id < p.id)",
            )
            .bind(kept.id)
            .execute(&mut *conn)
            .await?;
            tracing::info!(
                event = "outbox_target_merged",
                kept = kept.id,
                folded = ?others,
                target = did
            );
        }
    }
    // The rate limit: the old identities' rows merge into the current DID's.
    let old: Vec<String> = dids.iter().filter(|d| *d != did).cloned().collect();
    let until: Option<DateTime<Utc>> = sqlx::query_scalar::<_, Option<DateTime<Utc>>>(
        "DELETE FROM enforcement_target WHERE target_did = ANY($1)
         RETURNING CASE WHEN isfinite(rate_limited_until) THEN rate_limited_until END",
    )
    .bind(&old)
    .fetch_all(&mut *conn)
    .await?
    .into_iter()
    .flatten()
    .max();
    if let Some(until) = until {
        sqlx::query(
            "INSERT INTO enforcement_target (target_did, rate_limited_until) VALUES ($1, $2)
             ON CONFLICT (target_did) DO UPDATE SET rate_limited_until =
                 GREATEST(enforcement_target.rate_limited_until, EXCLUDED.rate_limited_until)",
        )
        .bind(did)
        .bind(until)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
