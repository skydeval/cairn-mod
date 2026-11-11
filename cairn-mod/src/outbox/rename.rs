//! Renamed targets: the startup rewrite and merge ( "Renamed
//! targets", `previous`; –).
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
//! - Rows whose stored target matches no configured identity are counted and
//!   logged `outbox_target_unconfigured`; they keep their stored target and
//!   are still pushed there.
//!
//! The rewrite is idempotent: on a later start no row differs from its
//! target's current pair. Terminal-9 nits N841/N847 (the stamps a merge
//! keeps) no longer apply: those columns were removed with the
//! restore-state check (migration 0007).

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
struct Row {
    id: i64,
    kind: String,
    target_did: String,
    target_url: String,
    did: String,
    uri: Option<String>,
    blob_cid: Option<String>,
    record_cid: Option<String>,
    holders: Vec<i64>,
    parents: Vec<String>,
    reference: String,
    applied: bool,
    generation: i64,
    pushed_generation: i64,
    pushed_applied: bool,
    /// `None`: `-infinity`.
    pushed_confirmed_at: Option<DateTime<Utc>>,
    /// `None`: `-infinity`.
    uncertain_until: Option<DateTime<Utc>>,
    reconcile_attempts: i32,
    reconcile_failed: bool,
    restore_frozen: bool,
}

impl Row {
    /// The takedown event the ref names (`CAIRN-…-<epoch>-<eventId>`).
    fn ref_event(&self) -> i64 {
        self.reference
            .rsplit('-')
            .next()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0)
    }
}

/// The merged row's values.
struct Merged {
    applied: bool,
    holders: Vec<i64>,
    parents: Vec<String>,
    reference: String,
    record_cid: Option<String>,
    generation: i64,
    pushed_generation: i64,
    pushed_applied: bool,
    pushed_confirmed_at: Option<DateTime<Utc>>,
    uncertain_until: Option<DateTime<Utc>>,
    reconcile_failed: bool,
    reconcile_attempts: i32,
    restore_frozen: bool,
    /// Made reconcile-due (`uncertain_until = now`).
    reconcile_due: bool,
}

/// Fold `rows` (one key, all of one target) into the kept row's values.
fn merge(rows: &[Row], kept: &Row) -> Merged {
    // : the union of the holders and of the blob pairs, and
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

/// The startup rewrite and merge (module docs), in one transaction.
///
/// # Errors
///
/// A database error; nothing is changed.
pub async fn rewrite(pool: &PgPool, targets: &[PdsTarget]) -> Result<RewriteReport, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let mut report = RewriteReport::default();
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut *tx)
        .await?;
    for t in targets {
        rewrite_target(&mut tx, t, now, &mut report).await?;
    }
    let urls: Vec<String> = targets
        .iter()
        .flat_map(PdsTarget::identities)
        .map(|i| i.url.as_str().to_owned())
        .collect();
    let dids: Vec<String> = targets
        .iter()
        .flat_map(PdsTarget::identities)
        .map(|i| i.did.as_str().to_owned())
        .collect();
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

/// One target's rows and its rate-limit row.
async fn rewrite_target(
    conn: &mut PgConnection,
    t: &PdsTarget,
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
         WHERE target_url = ANY($1) OR target_did = ANY($2)
         ORDER BY id FOR UPDATE",
    )
    .bind(&urls)
    .bind(&dids)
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
