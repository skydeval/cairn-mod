//! The strike-expiry worker (ported from
//! Ozone's strike-expiry processor), in every mode.
//!
//! Hourly, at the hour (a process timer; only `T` and `N` are database
//! clock reads), unless the restore's timed hold is set
//! ([`super::reverser::timed_hold`]):
//!
//! 1. one short transaction takes the chain-tip lock, reads the cursor
//!    `service_state.strike_expiry_cursor` and `T`, and selects the
//!    distinct DIDs with a strike row (`strike_count <> 0`) expiring at or
//!    before `T` and, with a cursor, at or after it. `T` is read under the
//!    chain-tip lock, and every event transaction reads its clock after
//!    taking it, so a strike event not yet committed reads its clock
//!    after `T` and its own recompute counts every strike due by `T`;
//! 2. per DID one transaction: the chain-tip lock, one clock read `N`,
//!    standing at `N`, the `account_strike` recompute at `N`, standing at
//!    `N` again, and one `standingChanged` on a change, `source_key`
//!    `strike-expiry:<did>:<T in ms>`. No per-URI or `tracked_account` lock;
//! 3. the cursor is set to `T`. A DID whose transaction failed is logged,
//!    keeps no other from its own, and is kept in
//!    `service_state.strike_expiry_retry` for the next run, which takes it
//!    whatever the cursor says. Only a database that cannot be reached ends
//!    the run, before the cursor moves.
//!
//! Strikes and standing are per labeler: step 1
//! selects distinct `(labeler, DID)` pairs, and step 2 recomputes and judges
//! standing in that labeler's case space. The primary's notification keeps
//! its `source_key`; another labeler's is `strike-expiry:<labeler>:<did>:<T
//! in ms>`, so two labelers' changes at one `T` are two notifications.

use std::time::Duration;

use chrono::{DateTime, Utc};
use serde_json::json;
use sqlx::PgPool;

use crate::db::{OrderedTx, TxError};
use crate::model::inbox::producer::STANDING_REF;
use crate::model::inbox::standing::standing;
use crate::model::inbox::store::{NewNotification, insert_notification};
use crate::model::strikes::recompute;
use crate::xrpc::inbox::seen::Section;

/// The `service_state` key of the cursor (the last run's `T`).
pub const CURSOR_KEY: &str = "strike_expiry_cursor";

/// The `service_state` key of the `(labeler, DID)` pairs the last run failed
/// for, as an array of two-element arrays.
pub const RETRY_KEY: &str = "strike_expiry_retry";

/// What one run did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StrikeExpiryReport {
    /// The timed hold was set: nothing ran.
    pub held: bool,
    /// DIDs recomputed.
    pub dids: usize,
    /// `standingChanged` notifications written.
    pub notified: usize,
    /// DIDs that failed, kept for the next run.
    pub failed: usize,
}

/// The worker.
#[derive(Debug, Clone)]
pub struct StrikeExpiry {
    /// The database.
    pub pool: PgPool,
}

impl StrikeExpiry {
    /// One run (module docs).
    ///
    /// # Errors
    ///
    /// The due DIDs could not be read, or the database cannot be reached:
    /// the cursor does not move, so the next run takes them again.
    pub async fn pass(&self) -> Result<StrikeExpiryReport, TxError> {
        let mut report = StrikeExpiryReport::default();
        if super::reverser::timed_hold(&self.pool).await? {
            report.held = true;
            return Ok(report);
        }
        let mut tx = OrderedTx::begin(&self.pool).await?;
        tx.lock_chain_tip().await?;
        let t = tx.db_now().await?;
        let cursor: Option<DateTime<Utc>> = sqlx::query_scalar(
            "SELECT (value #>> '{}')::timestamptz FROM service_state
             WHERE key = $1 AND jsonb_typeof(value) = 'string'",
        )
        .bind(CURSOR_KEY)
        .fetch_optional(tx.conn())
        .await?
        .flatten();
        let retry: Option<serde_json::Value> =
            sqlx::query_scalar("SELECT value FROM service_state WHERE key = $1")
                .bind(RETRY_KEY)
                .fetch_optional(tx.conn())
                .await?;
        let mut dids: Vec<(i64, String)> = sqlx::query_as(
            "SELECT DISTINCT labeler_id, subject_did FROM moderation_event
             WHERE strike_expires_at <= $1 AND strike_count <> 0
               AND ($2::timestamptz IS NULL OR strike_expires_at >= $2)
             ORDER BY labeler_id, subject_did",
        )
        .bind(t)
        .bind(cursor)
        .fetch_all(tx.conn())
        .await?;
        tx.commit().await?;
        let retry: Vec<(i64, String)> = retry
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        dids.extend(retry);
        dids.sort_unstable();
        dids.dedup();
        let mut failed: Vec<&(i64, String)> = Vec::new();
        for pair in &dids {
            let (labeler_id, did) = pair;
            match self.one(*labeler_id, did, t).await {
                Ok(notified) => {
                    report.notified += usize::from(notified);
                    report.dids += 1;
                }
                Err(TxError::Db(e)) if crate::error::unavailable_sqlstate(&e).is_some() => {
                    return Err(e.into());
                }
                Err(e) => {
                    tracing::warn!(event = "strike_expiry_failed", labeler_id, did = %did, error = %e);
                    failed.push(pair);
                }
            }
        }
        report.failed = failed.len();
        // Together, so a failed DID is never past the cursor and forgotten.
        sqlx::query(
            "INSERT INTO service_state (key, value, updated_at)
             VALUES ($1, to_jsonb($2::timestamptz::text), $2), ($3, $4, $2)
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at",
        )
        .bind(CURSOR_KEY)
        .bind(t)
        .bind(RETRY_KEY)
        .bind(json!(failed))
        .execute(&self.pool)
        .await?;
        Ok(report)
    }

    async fn one(&self, labeler_id: i64, did: &str, t: DateTime<Utc>) -> Result<bool, TxError> {
        let mut tx = OrderedTx::begin(&self.pool).await?;
        tx.lock_chain_tip().await?;
        let n = tx.db_now().await?;
        let conn = tx.conn();
        let before = standing(&mut *conn, labeler_id, did, n).await?;
        recompute(&mut *conn, labeler_id, did, n).await?;
        let after = standing(&mut *conn, labeler_id, did, n).await?;
        let source_key = if labeler_id == crate::model::labeler::PRIMARY {
            format!("strike-expiry:{did}:{}", t.timestamp_millis())
        } else {
            format!("strike-expiry:{labeler_id}:{did}:{}", t.timestamp_millis())
        };
        let mut wrote = false;
        if after != before {
            wrote = insert_notification(
                &mut *conn,
                &NewNotification {
                    labeler_id,
                    recipient: did,
                    reason: "standingChanged",
                    section: Section::AccountStatus,
                    target: json!({
                        "$type": STANDING_REF,
                        "standing": after.as_str(),
                        "previousStanding": before.as_str(),
                    }),
                    source_key,
                    created_at: n,
                },
            )
            .await?;
        }
        tx.commit().await?;
        Ok(wrote)
    }

    /// Run [`StrikeExpiry::pass`] at every hour, forever.
    pub async fn run(self) {
        loop {
            let secs = 3600 - (Utc::now().timestamp().rem_euclid(3600));
            tokio::time::sleep(Duration::from_secs(u64::try_from(secs).unwrap_or(3600))).await;
            match self.pass().await {
                Ok(r) if r.dids > 0 => tracing::info!(
                    event = "strike_expiry_pass",
                    dids = r.dids,
                    notified = r.notified,
                    failed = r.failed
                ),
                Ok(_) => {}
                Err(e) => tracing::warn!(event = "strike_expiry_pass_failed", error = %e),
            }
        }
    }
}

#[cfg(test)]
mod tests;
