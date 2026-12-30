//! `outside_call_intent`: one row per outside call that cannot be undone,
//! written in its own transaction immediately before the call and settled
//! with what happened.
//!
//! - **Insert** ([`insert`]): after every check, immediately before the
//!   call, on its own pooled connection, holding no other lock. The row
//!   holds no content (no mail body, no blob bytes), only what an
//!   `*_unrecorded` log line would name. Its owner is the serve that wrote
//!   it ([`super::Stop::serve_id`]).
//! - **Settle** ([`settle_in`], [`settle`]): one statement on the row's id,
//!   [`SETTLE_SQL`]. It admits an open row and one a later serve marked
//!   `unknown`, never a row already settled with a real outcome, so a late
//!   settlement replaces a later serve's `unknown` with what happened and
//!   repeating one changes nothing. `recorded` is written in the recording
//!   transaction itself, with the event's id; every other outcome in its
//!   own transaction.
//! - **Recover** ([`recover`]): at the next start, before the listener is
//!   bound, every open row of another serve is marked `unknown` and logged
//!   once as `outside_call_unsettled`. `unknown` means "the call may or may
//!   not have been made": a kill after the insert and before the call also
//!   leaves an open row.

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgPool};

/// What kind of call a row records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A blob divert's uploads.
    Divert,
    /// A credential revocation at the PDS.
    Revocation,
    /// An email's send.
    Email,
}

impl Kind {
    /// The stored `kind`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Divert => "divert",
            Self::Revocation => "revocation",
            Self::Email => "email",
        }
    }
}

/// A settlement's outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The event that records the call was written (its id beside).
    Recorded,
    /// The call wrote no event and definitely had no effect.
    NotSent,
    /// The call had its effect and no event records it.
    Unrecorded,
    /// The call may or may not have had its effect.
    Unknown,
}

impl Outcome {
    /// The stored `outcome`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Recorded => "recorded",
            Self::NotSent => "not_sent",
            Self::Unrecorded => "unrecorded",
            Self::Unknown => "unknown",
        }
    }
}

/// A row to insert.
#[derive(Debug, Clone)]
pub struct NewIntent<'a> {
    /// The call's kind.
    pub kind: Kind,
    /// The labeler acting.
    pub labeler_id: i64,
    /// The subject's DID.
    pub subject_did: &'a str,
    /// The subject's URI, for a record.
    pub subject_uri: Option<&'a str>,
    /// The host called; an email's is filled when its send resolves it.
    pub host: Option<&'a str>,
    /// The member (or the row's creator, for the scheduler) acting.
    pub created_by: &'a str,
}

/// Insert `row` for the serve `serve_id`, committed on its own; its id.
///
/// # Errors
///
/// A database error: the call is then not made.
pub async fn insert(
    pool: &PgPool,
    serve_id: &str,
    row: &NewIntent<'_>,
) -> Result<i64, sqlx::Error> {
    insert_in(&mut *pool.acquire().await?, serve_id, row).await
}

/// [`insert`] in the caller's transaction, which commits before the call.
///
/// # Errors
///
/// A database error: the call is then not made.
pub async fn insert_in(
    conn: &mut PgConnection,
    serve_id: &str,
    row: &NewIntent<'_>,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO outside_call_intent
             (kind, labeler_id, subject_did, subject_uri, host, serve_id, created_by, created_at)
         VALUES ($1, $2, $3, $4, $5, $6::uuid, $7, clock_timestamp())
         RETURNING id",
    )
    .bind(row.kind.as_str())
    .bind(row.labeler_id)
    .bind(row.subject_did)
    .bind(row.subject_uri)
    .bind(row.host)
    .bind(serve_id)
    .bind(row.created_by)
    .fetch_one(conn)
    .await
}

/// What a settlement writes.
#[derive(Debug, Clone, PartialEq)]
pub struct Settlement {
    /// The outcome.
    pub outcome: Outcome,
    /// The recording event, for [`Outcome::Recorded`] only.
    pub event_id: Option<i64>,
    /// The host, when the call learned it (an email's PDS).
    pub host: Option<String>,
    /// The error's name, counts and the like; never content.
    pub detail: serde_json::Value,
}

impl Settlement {
    /// A settlement with no event and no host.
    pub fn of(outcome: Outcome, detail: serde_json::Value) -> Self {
        Self {
            outcome,
            event_id: None,
            host: None,
            detail,
        }
    }
}

/// The one settlement statement: `$1` the id, `$2` the outcome, `$3` the
/// event, `$4` a host (kept when NULL), `$5` the detail.
pub const SETTLE_SQL: &str = "UPDATE outside_call_intent
     SET settled_at = clock_timestamp(), outcome = $2, event_id = $3,
         host = coalesce($4, host), detail = $5
     WHERE id = $1 AND (settled_at IS NULL OR outcome = 'unknown')";

/// Settle row `id` on `conn` (the recording transaction's connection, for
/// `recorded`); whether it updated the row.
///
/// # Errors
///
/// A database error.
pub async fn settle_in(
    conn: &mut PgConnection,
    id: i64,
    s: &Settlement,
) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(SETTLE_SQL)
        .bind(id)
        .bind(s.outcome.as_str())
        .bind(s.event_id)
        .bind(s.host.as_deref())
        .bind(&s.detail)
        .execute(conn)
        .await?;
    Ok(done.rows_affected() == 1)
}

/// What an own-transaction settlement found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Settled {
    /// The row took the settlement.
    Updated,
    /// The row was already settled: its outcome and event. The only such
    /// row a task can meet is its own recording's `recorded`.
    Missed {
        /// The outcome found.
        outcome: Option<String>,
        /// Its event.
        event_id: Option<i64>,
    },
    /// The settlement failed; the row stays open and the next start
    /// reports it.
    Failed,
}

/// Settle row `id` in its own transaction, logging
/// `outside_call_settle_missed` when it updates nothing and
/// `outside_call_settle_failed` when it fails.
pub async fn settle(pool: &PgPool, id: i64, s: &Settlement) -> Settled {
    let r = async {
        let mut c = pool.acquire().await?;
        if settle_in(&mut c, id, s).await? {
            return Ok(Settled::Updated);
        }
        let (outcome, event_id): (Option<String>, Option<i64>) =
            sqlx::query_as("SELECT outcome, event_id FROM outside_call_intent WHERE id = $1")
                .bind(id)
                .fetch_optional(&mut *c)
                .await?
                .unwrap_or_default();
        Ok::<_, sqlx::Error>(Settled::Missed { outcome, event_id })
    }
    .await;
    match r {
        Ok(Settled::Missed { outcome, event_id }) => {
            tracing::warn!(
                event = "outside_call_settle_missed",
                intent_id = id,
                outcome = s.outcome.as_str(),
                found = outcome.as_deref().unwrap_or(""),
            );
            Settled::Missed { outcome, event_id }
        }
        Ok(other) => other,
        Err(e) => {
            tracing::error!(
                event = "outside_call_settle_failed",
                intent_id = id,
                outcome = s.outcome.as_str(),
                error = %crate::error::Error::from(e),
            );
            Settled::Failed
        }
    }
}

/// This serve's id, drawn by the database.
///
/// # Errors
///
/// A database error.
pub async fn draw_serve_id(pool: &PgPool) -> Result<String, sqlx::Error> {
    sqlx::query_scalar("SELECT gen_random_uuid()::text")
        .fetch_one(pool)
        .await
}

/// One row [`recover`] marked.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct Unsettled {
    /// The row's id.
    pub id: i64,
    /// Its kind.
    pub kind: String,
    /// The subject's DID.
    pub subject_did: String,
    /// The subject's URI, when it has one.
    pub subject_uri: Option<String>,
    /// The host, when known.
    pub host: Option<String>,
    /// When it was written.
    pub created_at: DateTime<Utc>,
}

/// Mark every open row of another serve than `own` `unknown`, in one
/// statement, logging each once as `outside_call_unsettled`.
///
/// # Errors
///
/// A database error.
pub async fn recover(pool: &PgPool, own: &str) -> Result<Vec<Unsettled>, sqlx::Error> {
    let rows: Vec<Unsettled> = sqlx::query_as(
        "UPDATE outside_call_intent
         SET settled_at = clock_timestamp(), outcome = 'unknown'
         WHERE settled_at IS NULL AND serve_id <> $1::uuid
         RETURNING id, kind, subject_did, subject_uri, host, created_at",
    )
    .bind(own)
    .fetch_all(pool)
    .await?;
    for r in &rows {
        tracing::error!(
            event = "outside_call_unsettled",
            intent_id = r.id,
            kind = %r.kind,
            did = %r.subject_did,
            uri = r.subject_uri.as_deref().unwrap_or(""),
            host = r.host.as_deref().unwrap_or(""),
            created_at = %r.created_at,
            "an outside call may or may not have been made, and no event records it"
        );
    }
    Ok(rows)
}

#[cfg(test)]
mod tests;
