//! `tools.ozone.safelink.syncSource` (,; Q4, Q8;
//! U2–U5), ported from .
//!
//! Before any transaction, in Ozone's order: every rule's `pattern`,
//! `action` and `reason` must be known (the handler maps them before the
//! service runs), then cairn's own checks (each URL's 2,000-byte bound,
//! U+0000 in any string), then no `(url, pattern)` may appear twice (`400
//! InvalidRequest` "Duplicate URL rule in source snapshot"). One bad rule
//! refuses the whole snapshot, and nothing is written.
//!
//! Then one [`SafelinkTx`] (the lock, one clock read) runs three steps, whose
//! events take ids in that order:
//!
//! 1. **update**: this source's rules whose key is in the input and whose
//!    action or reason differs take the input's values, `createdBy` = the
//!    caller and `updatedAt` = now; the comment is kept. An unchanged rule
//!    writes nothing;
//! 2. **add**: input keys that no rule holds are inserted under this source
//!    with no comment. A key another source holds is skipped and counted
//!    nowhere;
//! 3. **remove**: this source's rules whose key is not in the input are
//!    deleted, each event keeping the rule's action, reason and comment. An
//!    empty `rules` removes every rule of the source.
//!
//! The rules go to Postgres as four typed `text[]` parameters (`UNNEST`),
//! never as one JSON document converted in SQL, and no step relies on
//! a constraint error: the add step skips held keys with `NOT EXISTS`.
//!
//! After commit: one `safelink_rule_changed` line per event in id order
//! ([`super::write::log_events`]), then one `safelink_source_synced` line
//! with the three counts and the caller's DID.

#[cfg(test)]
mod tests;

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use sqlx::PgPool;

use super::write::{EVENT_COLUMNS, Verb, lexicon_bounds, log_events, require_moderator};
use super::{Action, EventRow, Pattern, Reason, check_source, check_url};
use crate::auth::roles::Grants;
use crate::db::SafelinkTx;
use crate::error::{Error, XrpcError};

/// One rule of a snapshot (`lex/safelink/syncSource.json#sourceRule`).
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SourceRule {
    /// The URL or domain.
    pub url: String,
    /// `domain` or `url`.
    pub pattern: String,
    /// The action.
    pub action: String,
    /// The reason.
    pub reason: String,
}

/// A `syncSource` body.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SyncInput {
    /// The source whose rules are replaced.
    pub source: String,
    /// The complete snapshot.
    pub rules: Vec<SourceRule>,
}

impl SyncInput {
    /// The lexicon's bound on `source` (`maxLength` 128).
    ///
    /// # Errors
    ///
    /// `400 InvalidRequest`.
    pub fn lexicon(&self) -> Result<(), XrpcError> {
        lexicon_bounds(Some(&self.source), None)
    }
}

/// The `syncSource` answer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct SyncResult {
    /// Rules added.
    pub added: i64,
    /// Rules updated.
    pub updated: i64,
    /// Rules removed.
    pub removed: i64,
    /// Their sum.
    pub events: i64,
}

/// The snapshot as four typed arrays.
#[derive(Debug, Default)]
struct Columns {
    urls: Vec<String>,
    patterns: Vec<String>,
    actions: Vec<String>,
    reasons: Vec<String>,
}

fn check(input: &SyncInput) -> Result<Columns, XrpcError> {
    let mut c = Columns::default();
    for r in &input.rules {
        c.patterns
            .push(Pattern::parse(&r.pattern)?.as_str().to_owned());
        c.actions
            .push(Action::parse(&r.action)?.as_str().to_owned());
        c.reasons
            .push(Reason::parse(&r.reason)?.as_str().to_owned());
    }
    check_source(&input.source)?;
    for r in &input.rules {
        check_url(&r.url)?;
    }
    let mut keys = HashSet::with_capacity(input.rules.len());
    for (r, p) in input.rules.iter().zip(&c.patterns) {
        if !keys.insert((r.url.as_str(), p.as_str())) {
            return Err(XrpcError::invalid_request(
                "Duplicate URL rule in source snapshot",
            ));
        }
    }
    c.urls = input.rules.iter().map(|r| r.url.clone()).collect();
    Ok(c)
}

const INCOMING: &str = "incoming AS (
    SELECT * FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[])
        AS i(url, pattern, action, reason))";

/// Replace `input.source`'s rules of labeler `labeler_id`
/// with `input.rules`, by `caller` with `role`.
///
/// # Errors
///
/// `401`, the checks' `400`, or a database error; nothing is written.
pub async fn sync_source(
    pool: &PgPool,
    labeler_id: i64,
    caller: &str,
    role: Option<Grants>,
    input: &SyncInput,
) -> Result<SyncResult, Error> {
    require_moderator(role, Verb::Sync)?;
    let c = check(input)?;
    let source = input.source.as_str();
    let mut tx = SafelinkTx::begin(pool).await?;
    let now = tx.db_now().await?;

    let updated: Vec<EventRow> = sqlx::query_as(&format!(
        "WITH {INCOMING},
         changed AS (
             UPDATE safelink_rule AS cur
             SET action = incoming.action, reason = incoming.reason,
                 created_by = $5, updated_at = $6
             FROM incoming
             WHERE cur.url = incoming.url AND cur.pattern = incoming.pattern
               AND cur.source = $7 AND cur.labeler_id = $8
               AND (cur.action IS DISTINCT FROM incoming.action
                    OR cur.reason IS DISTINCT FROM incoming.reason)
             RETURNING cur.*)
         INSERT INTO safelink_event
             (event_type, url, pattern, action, reason, source, created_by, created_at, comment,
              labeler_id)
         SELECT 'updateRule', url, pattern, action, reason, source, created_by, $6, comment,
                labeler_id
         FROM changed
         RETURNING {EVENT_COLUMNS}"
    ))
    .bind(&c.urls)
    .bind(&c.patterns)
    .bind(&c.actions)
    .bind(&c.reasons)
    .bind(caller)
    .bind(now)
    .bind(source)
    .bind(labeler_id)
    .fetch_all(tx.conn())
    .await?;

    let added: Vec<EventRow> = sqlx::query_as(&format!(
        "WITH {INCOMING},
         inserted AS (
             INSERT INTO safelink_rule
                 (url, pattern, action, reason, source, created_by, created_at, updated_at,
                  comment, labeler_id)
             SELECT url, pattern, action, reason, $5, $6, $7, $7, NULL, $8
             FROM incoming
             WHERE NOT EXISTS (
                 SELECT 1 FROM safelink_rule AS r
                 WHERE r.url = incoming.url AND r.pattern = incoming.pattern
                   AND r.labeler_id = $8)
             RETURNING *)
         INSERT INTO safelink_event
             (event_type, url, pattern, action, reason, source, created_by, created_at, comment,
              labeler_id)
         SELECT 'addRule', url, pattern, action, reason, source, created_by, $7, comment,
                labeler_id
         FROM inserted
         RETURNING {EVENT_COLUMNS}"
    ))
    .bind(&c.urls)
    .bind(&c.patterns)
    .bind(&c.actions)
    .bind(&c.reasons)
    .bind(source)
    .bind(caller)
    .bind(now)
    .bind(labeler_id)
    .fetch_all(tx.conn())
    .await?;

    let removed: Vec<EventRow> = sqlx::query_as(&format!(
        "WITH {INCOMING},
         deleted AS (
             DELETE FROM safelink_rule AS old
             WHERE old.source = $5 AND old.labeler_id = $8
               AND NOT EXISTS (
                   SELECT 1 FROM incoming
                   WHERE incoming.url = old.url AND incoming.pattern = old.pattern)
             RETURNING old.*)
         INSERT INTO safelink_event
             (event_type, url, pattern, action, reason, source, created_by, created_at, comment,
              labeler_id)
         SELECT 'removeRule', url, pattern, action, reason, source, $6, $7, comment, labeler_id
         FROM deleted
         RETURNING {EVENT_COLUMNS}"
    ))
    .bind(&c.urls)
    .bind(&c.patterns)
    .bind(&c.actions)
    .bind(&c.reasons)
    .bind(source)
    .bind(caller)
    .bind(now)
    .bind(labeler_id)
    .fetch_all(tx.conn())
    .await?;

    tx.commit().await?;

    let count = |v: &[EventRow]| i64::try_from(v.len()).unwrap_or(i64::MAX);
    let result = SyncResult {
        added: count(&added),
        updated: count(&updated),
        removed: count(&removed),
        events: count(&added) + count(&updated) + count(&removed),
    };
    let mut events: Vec<EventRow> = updated.into_iter().chain(added).chain(removed).collect();
    events.sort_by_key(|e| e.id);
    log_events(&events, caller);
    tracing::info!(
        event = "safelink_source_synced",
        added = result.added,
        updated = result.updated,
        removed = result.removed,
        did = %caller,
    );
    Ok(result)
}
