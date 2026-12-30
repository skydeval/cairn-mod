//! The restore holds and the runbook's commands.
//!
//! - [`restored`]: before `cairn serve` starts on a restored database. Sets
//!   `labels_held_after_restore` and `timed_reversals_held_after_restore`, a
//!   new random `restore_epoch` (a plain JSON number), `restore_at` (a JSON
//!   RFC 3339 string, the database clock) and `restore_targets` (a JSON
//!   array of `{url, did}`, normalized: the targets configured now); clears
//!   the connection list; marks every outbox row whose desired state is
//!   `applied = true` reconcile-due (`uncertain_until = now`, `dead`,
//!   `reconcile_failed` and both counters cleared); freezes every row whose
//!   desired state is `applied = false` and whose reversal was not
//!   confirmed. It refuses while a timed hold is set, unless `again`.
//! - [`release_labels`]: clears the label hold for both labelers.
//! - [`restore_done`]: clears the timed hold; refuses while the label hold
//!   is set; a no-op when no timed hold is set.
//! - [`unfreeze`]: one row (and, for a record row, the frozen blob rows of
//!   its target that its latest reversal named), clearing `dead` and the
//!   counters.
//! - [`labels_held`]: the check every label-writing path makes before any
//!   source read or lock (`503 LabelsHeldAfterRestore`, [`held_error`]).
//!
//! Each is callable in process (the scripted replay), not only
//! from the CLI. `prism_reindex_check` rows are not touched.

use std::hash::{BuildHasher, Hasher};

use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool};

use crate::config::PdsTarget;
use crate::error::XrpcError;
use crate::model::labels::sequencer::{CONNECTIONS_KEY, HOLD_KEY};
use crate::outbox::own_takedown::{RESTORE_AT_KEY, RESTORE_TARGETS_KEY};
use crate::outbox::rows::RESTORE_EPOCH_KEY;
use crate::workers::reverser::TIMED_HOLD_KEY;

/// The XRPC error name while labels are held.
pub const HELD_ERROR: &str = "LabelsHeldAfterRestore";

/// The `503 LabelsHeldAfterRestore` answer.
pub fn held_error() -> XrpcError {
    XrpcError::new(
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        HELD_ERROR,
        Some(
            "labels are held after a database restore; the operator releases them with cairn \
             admin release-labels",
        ),
    )
}

/// Whether `key` holds JSON `true`.
async fn flag(conn: &mut PgConnection, key: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM service_state WHERE key = $1 AND value = 'true'::jsonb)",
    )
    .bind(key)
    .fetch_one(conn)
    .await
}

/// Whether label writes are held (`labels_held_after_restore`).
///
/// # Errors
///
/// A database error.
pub async fn labels_held(conn: &mut PgConnection) -> Result<bool, sqlx::Error> {
    flag(conn, HOLD_KEY).await
}

async fn set(conn: &mut PgConnection, key: &str, value: Value) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO service_state (key, value, updated_at) VALUES ($1, $2, clock_timestamp())
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at",
    )
    .bind(key)
    .bind(value)
    .execute(conn)
    .await?;
    Ok(())
}

async fn clear(conn: &mut PgConnection, key: &str) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query("DELETE FROM service_state WHERE key = $1")
        .bind(key)
        .execute(conn)
        .await?
        .rows_affected()
        > 0)
}

/// A new random 64-bit restore epoch (std's OS-seeded hasher keys; it only
/// has to differ from every earlier one, also for a second restore of the
/// same backup). Never 0, the value before any restore.
fn new_epoch() -> u64 {
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos()),
    );
    h.finish().max(1)
}

/// What [`restored`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Restored {
    /// A timed hold is already set (a backup taken during a runbook, or a
    /// second restore of one): nothing changed; pass `again`.
    Refused,
    /// Done.
    Done {
        /// The new epoch.
        epoch: u64,
        /// Rows made reconcile-due.
        marked: u64,
        /// Rows frozen.
        frozen: u64,
    },
}

/// `cairn admin restored [--again]` (module docs), in one transaction.
///
/// # Errors
///
/// A database error; nothing is changed.
pub async fn restored(
    pool: &PgPool,
    targets: &[PdsTarget],
    again: bool,
) -> Result<Restored, sqlx::Error> {
    let mut tx = crate::db::begin(pool).await?;
    if !again && flag(&mut tx, TIMED_HOLD_KEY).await? {
        return Ok(Restored::Refused);
    }
    let epoch = new_epoch();
    set(&mut tx, HOLD_KEY, json!(true)).await?;
    set(&mut tx, TIMED_HOLD_KEY, json!(true)).await?;
    set(&mut tx, RESTORE_EPOCH_KEY, json!(epoch)).await?;
    sqlx::query(
        "INSERT INTO service_state (key, value, updated_at)
         VALUES ($1, to_jsonb(to_char(clock_timestamp() AT TIME ZONE 'UTC',
                                      'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')), clock_timestamp())
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at",
    )
    .bind(RESTORE_AT_KEY)
    .execute(&mut *tx)
    .await?;
    let stored: Vec<Value> = targets
        .iter()
        .map(|t| json!({"url": t.current.url.as_str(), "did": t.current.did.as_str()}))
        .collect();
    set(&mut tx, RESTORE_TARGETS_KEY, Value::Array(stored)).await?;
    clear(&mut tx, CONNECTIONS_KEY).await?;
    let marked = sqlx::query(
        "UPDATE enforcement_outbox
         SET uncertain_until = clock_timestamp(), dead = false, reconcile_failed = false,
             attempts = 0, next_attempt_at = '-infinity', unanswered_since = '-infinity',
             reconcile_attempts = 0, reconcile_next_at = '-infinity',
             updated_at = clock_timestamp()
         WHERE applied",
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let frozen = sqlx::query(
        "UPDATE enforcement_outbox SET restore_frozen = true, updated_at = clock_timestamp()
         WHERE NOT applied AND NOT restore_frozen
           AND (pushed_generation < generation OR uncertain_until <> '-infinity')",
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    tx.commit().await?;
    tracing::warn!(event = "restore_marked", epoch, marked, frozen, again);
    Ok(Restored::Done {
        epoch,
        marked,
        frozen,
    })
}

/// `cairn admin release-labels`: releases both labelers. Returns whether a
/// hold was set.
///
/// # Errors
///
/// A database error.
pub async fn release_labels(pool: &PgPool) -> Result<bool, sqlx::Error> {
    let mut c = pool.acquire().await?;
    let was = clear(&mut c, HOLD_KEY).await?;
    if was {
        tracing::warn!(event = "labels_released_after_restore");
    }
    Ok(was)
}

/// Where the runbook stands, for the scripted replay of step 6: it
/// runs only between `release-labels` and `restore-done`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayGate {
    /// `restored` has run and `restore-done` has not (the timed hold).
    pub timed_held: bool,
    /// Label writes are still held (`release-labels` has not run).
    pub labels_held: bool,
    /// The database clock, the replay's one "now".
    pub now: chrono::DateTime<chrono::Utc>,
}

/// Read [`ReplayGate`].
///
/// # Errors
///
/// A database error.
pub async fn replay_gate(pool: &PgPool) -> Result<ReplayGate, sqlx::Error> {
    let mut c = pool.acquire().await?;
    let timed_held = flag(&mut c, TIMED_HOLD_KEY).await?;
    let labels_held = flag(&mut c, HOLD_KEY).await?;
    let now = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut *c)
        .await?;
    Ok(ReplayGate {
        timed_held,
        labels_held,
        now,
    })
}

/// What [`restore_done`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreDone {
    /// The label hold is still set: nothing changed (exit 65).
    LabelsHeld,
    /// No timed hold was set: nothing to do.
    NoOp,
    /// The timed hold is cleared; due reversals run on the next tick.
    Released,
}

/// `cairn admin restore-done`.
///
/// # Errors
///
/// A database error.
pub async fn restore_done(pool: &PgPool) -> Result<RestoreDone, sqlx::Error> {
    let mut tx = crate::db::begin(pool).await?;
    if labels_held(&mut tx).await? {
        return Ok(RestoreDone::LabelsHeld);
    }
    let was = flag(&mut tx, TIMED_HOLD_KEY).await?;
    clear(&mut tx, TIMED_HOLD_KEY).await?;
    tx.commit().await?;
    if !was {
        return Ok(RestoreDone::NoOp);
    }
    tracing::warn!(event = "timed_reversals_released_after_restore");
    Ok(RestoreDone::Released)
}

/// What [`unfreeze`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unfreeze {
    /// No such row.
    NotFound,
    /// Done: whether the row itself was frozen, and how many blob rows
    /// listed under it were unfrozen.
    Done {
        /// The row was frozen.
        row: bool,
        /// Blob rows unfrozen with it.
        blobs: u64,
    },
}

/// The SQL clearing a row's freeze, `dead` and counters.
const THAW: &str = "restore_frozen = false, dead = false, attempts = 0,
     next_attempt_at = '-infinity', unanswered_since = '-infinity',
     updated_at = clock_timestamp()";

/// `cairn admin unfreeze <row>`: the row and, for a record row, the frozen
/// blob rows of the same target whose CID its URI's latest reversal named
/// in `subjectBlobCids`.
///
/// # Errors
///
/// A database error; nothing is changed.
pub async fn unfreeze(pool: &PgPool, id: i64) -> Result<Unfreeze, sqlx::Error> {
    let mut tx = crate::db::begin(pool).await?;
    let row: Option<(String, String, Option<String>, bool)> = sqlx::query_as(
        "SELECT kind, target_did, uri, restore_frozen FROM enforcement_outbox
         WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((kind, target, uri, frozen)) = row else {
        return Ok(Unfreeze::NotFound);
    };
    if frozen {
        sqlx::query(&format!(
            "UPDATE enforcement_outbox SET {THAW} WHERE id = $1"
        ))
        .bind(id)
        .execute(&mut *tx)
        .await?;
    }
    let mut blobs = 0;
    if kind == "record" {
        blobs = sqlx::query(&format!(
            "UPDATE enforcement_outbox SET {THAW}
             WHERE kind = 'blob' AND restore_frozen AND target_did = $1
               AND blob_cid = ANY (coalesce((
                   SELECT subject_blob_cids FROM moderation_event
                   WHERE action = 'modEventReverseTakedown' AND subject_uri = $2
                   ORDER BY id DESC LIMIT 1), '{{}}'))"
        ))
        .bind(&target)
        .bind(&uri)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    }
    tx.commit().await?;
    tracing::warn!(event = "outbox_row_unfrozen", id, row = frozen, blobs);
    Ok(Unfreeze::Done { row: frozen, blobs })
}

/// A frozen row as `status` lists it: id, kind, target DID, URI, blob CID.
type FrozenRow = (i64, String, String, Option<String>, Option<String>);

/// `cairn admin status`'s text: the holds (the timed hold covers timed
/// reversals and scheduled takedowns), the restore epoch and
/// window start, frozen rows (each blob row under the record row whose
/// latest reversal named it, and alone), the `subscribeLabels` connections
/// recorded since the restore (each with its labeler), and per configured
/// `previous` entry the tracked DIDs whose stored document still names its
/// URL (a floor only). One `key: value` per line for scripts.
///
/// # Errors
///
/// A database error.
pub async fn status_text(pool: &PgPool, targets: &[PdsTarget]) -> Result<String, sqlx::Error> {
    use std::fmt::Write as _;
    let mut c = pool.acquire().await?;
    let mut out = String::new();
    let labels = labels_held(&mut c).await?;
    let timed = flag(&mut c, TIMED_HOLD_KEY).await?;
    let get = |k: &'static str| {
        sqlx::query_scalar::<_, String>("SELECT value::text FROM service_state WHERE key = $1")
            .bind(k)
    };
    let epoch = get(RESTORE_EPOCH_KEY).fetch_optional(&mut *c).await?;
    let at = get(RESTORE_AT_KEY).fetch_optional(&mut *c).await?;
    let mode = get(crate::model::scope::OBSERVED_KEY)
        .fetch_optional(&mut *c)
        .await?;
    let _ = writeln!(out, "labels_held_after_restore: {labels}");
    let _ = writeln!(
        out,
        "timed_reversals_held_after_restore: {timed} (timed reversals and scheduled takedowns)"
    );
    let _ = writeln!(out, "restore_epoch: {}", epoch.as_deref().unwrap_or("0"));
    let _ = writeln!(out, "restore_at: {}", at.as_deref().unwrap_or("none"));
    let _ = writeln!(out, "observed_scope: {}", mode.as_deref().unwrap_or("none"));
    let frozen: Vec<FrozenRow> = sqlx::query_as(
        "SELECT id, kind, target_did, uri, blob_cid FROM enforcement_outbox
         WHERE restore_frozen ORDER BY id",
    )
    .fetch_all(&mut *c)
    .await?;
    let _ = writeln!(out, "frozen_rows: {}", frozen.len());
    for (id, kind, target, uri, cid) in &frozen {
        let subject = uri.as_deref().or(cid.as_deref()).unwrap_or("account");
        let _ = writeln!(out, "frozen: {id} {kind} {target} {subject}");
        if kind == "record" {
            let under: Vec<i64> = sqlx::query_scalar(
                "SELECT b.id FROM enforcement_outbox b
                 WHERE b.kind = 'blob' AND b.restore_frozen AND b.target_did = $1
                   AND b.blob_cid = ANY (coalesce((
                       SELECT subject_blob_cids FROM moderation_event
                       WHERE action = 'modEventReverseTakedown' AND subject_uri = $2
                       ORDER BY id DESC LIMIT 1), '{}'))
                 ORDER BY b.id",
            )
            .bind(target)
            .bind(uri)
            .fetch_all(&mut *c)
            .await?;
            for b in under {
                let _ = writeln!(out, "frozen_blob_under: {id} {b}");
            }
        }
    }
    let conns: Option<Value> = sqlx::query_scalar("SELECT value FROM service_state WHERE key = $1")
        .bind(CONNECTIONS_KEY)
        .fetch_optional(&mut *c)
        .await?;
    let list = conns
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default();
    let _ = writeln!(out, "subscribe_connections_since_restore: {}", list.len());
    for conn in list {
        let _ = writeln!(out, "connection: {conn}");
    }
    for t in targets {
        for p in &t.previous {
            let n: i64 = sqlx::query_scalar(
                "SELECT count(DISTINCT d.did) FROM stored_did_document d
                 JOIN tracked_account a ON a.did = d.did
                 WHERE d.document::text LIKE '%' || $1 || '%'",
            )
            .bind(p.url.as_str())
            .fetch_one(&mut *c)
            .await?;
            let _ = writeln!(
                out,
                "previous: {} {} tracked_dids_naming_it: {n}",
                t.current.did, p.url
            );
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
