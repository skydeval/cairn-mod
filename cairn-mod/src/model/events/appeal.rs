//! Report-based appeals and the
//! `acknowledgeAccountSubjects` cascade.
//!
//! **The checks, in order**, each refusing with no row written:
//!
//! 1. the reporter is the subject's DID (the account, or the record's
//!    author), else `403 Forbidden` ([`check_reporter`]);
//! 2. the reason is listed (the caller's list check);
//! 3. no appeal is pending: neither the subject's row nor, for a record, its
//!    author's **account** row has `appealed = true`, else `403
//!    AlreadyAppealed` ([`check_not_pending`]). It runs inside the report's
//!    event transaction after the chain-tip lock, so two concurrent appeals
//!    on one subject cannot both pass. Blocking is one-way: an account
//!    appeal blocks the author's record appeals; a record appeal does not
//!    block an account appeal (an account appeal reads only the account
//!    row). [`appeal_pending`] is the predicate, on a connection that holds
//!    the chain-tip lock or, lock-free, on a pool.
//!
//! A moderator's `modEventReport` with an appeal reason folds the same and
//! runs none of these checks.
//!
//! **The cascade** ([`acknowledge_account_subjects`]): after an account
//! acknowledge or takedown carrying `acknowledgeAccountSubjects`, in the same
//! transaction, every record status row of the DID that is open or
//! escalated gets a `modEventResolveAppeal` (when its appeal is pending) and
//! then a `modEventAcknowledge`, each by the same moderator with the comment
//! [`AUTO_RESOLVE_COMMENT`] and the triggering event's id. They are written
//! on the internal path: no labels, outbox rows or notifications. The caller
//! runs it (the `emitEvent` handler), never the common event path.

use axum::http::StatusCode;
use sqlx::PgConnection;

use super::{Event, EventError, EventType, Written, write_event};
use crate::db::OrderedTx;
use crate::error::XrpcError;
use crate::model::subject::Subject;

/// The comment of the cascade's events.
pub const AUTO_RESOLVE_COMMENT: &str = "[AUTO_RESOLVE_ON_ACCOUNT_ACTION]";

/// `403 Forbidden`: an appeal by someone other than the subject's DID.
pub fn not_the_author() -> XrpcError {
    XrpcError::new(
        StatusCode::FORBIDDEN,
        "Forbidden",
        Some("only the subject's author may appeal"),
    )
}

/// `403 AlreadyAppealed`.
pub fn already_appealed() -> XrpcError {
    XrpcError::new(
        StatusCode::FORBIDDEN,
        "AlreadyAppealed",
        Some("an appeal of this subject is already pending"),
    )
}

/// Check 1: the reporter is the subject's DID.
///
/// # Errors
///
/// `403 Forbidden`.
pub fn check_reporter(reporter: &str, subject: &Subject) -> Result<(), XrpcError> {
    if reporter == subject.did() {
        Ok(())
    } else {
        Err(not_the_author())
    }
}

const PENDING: &str = "SELECT EXISTS (
     SELECT 1 FROM moderation_subject_status
     WHERE did = $1 AND appealed IS TRUE AND (record_path = '' OR record_path = $2)
       AND labeler_id = $3)";

/// Check 3's predicate in labeler `labeler_id`'s case space:
/// an appeal is pending on `subject`'s row or, for a record, on its
/// author's account row. Read it on the event transaction's connection
/// after the chain-tip lock ([`check_not_pending`]).
///
/// # Errors
///
/// A database error.
pub async fn appeal_pending(
    conn: &mut PgConnection,
    labeler_id: i64,
    subject: &Subject,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(PENDING)
        .bind(subject.did())
        .bind(subject.status_path())
        .bind(labeler_id)
        .fetch_one(conn)
        .await
}

/// [`appeal_pending`] without a lock, in labeler `labeler_id`'s case space
/// (what a page offers; the event's own check decides).
///
/// # Errors
///
/// A database error.
pub async fn appeal_pending_now(
    pool: &sqlx::PgPool,
    labeler_id: i64,
    subject: &Subject,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(PENDING)
        .bind(subject.did())
        .bind(subject.status_path())
        .bind(labeler_id)
        .fetch_one(pool)
        .await
}

/// Check 3 in `tx`, which holds the chain-tip lock
/// ([`super::lock_for_event`]), in labeler `labeler_id`'s case space.
///
/// # Errors
///
/// [`EventError::Refused`] with `403 AlreadyAppealed`; the chain-tip lock
/// not held; a database error.
pub async fn check_not_pending(
    tx: &mut OrderedTx,
    labeler_id: i64,
    subject: &Subject,
) -> Result<(), EventError> {
    let conn = tx.after_chain_tip()?;
    if appeal_pending(conn, labeler_id, subject).await? {
        return Err(already_appealed().into());
    }
    Ok(())
}

/// The cascade after `trigger` (an account acknowledge or takedown with
/// `acknowledgeAccountSubjects`, written in `tx` as event `trigger_id`):
/// see the module docs. Rows are taken in record-path order. Returns the
/// events written.
///
/// # Errors
///
/// A refused event or a database error; the caller rolls back.
pub async fn acknowledge_account_subjects(
    tx: &mut OrderedTx,
    trigger: &Event,
    trigger_id: i64,
) -> Result<Vec<Written>, EventError> {
    let did = trigger.subject.did();
    let conn = tx.after_chain_tip()?;
    let rows: Vec<(String, Option<bool>)> = sqlx::query_as(
        "SELECT record_path, appealed FROM moderation_subject_status
         WHERE did = $1 AND record_path <> '' AND review_state IN ('open', 'escalated')
           AND labeler_id = $2
         ORDER BY record_path",
    )
    .bind(did)
    .bind(trigger.labeler_id)
    .fetch_all(conn)
    .await?;
    let mut written = Vec::new();
    for (path, appealed) in rows {
        let subject = match Subject::record(&format!("at://{did}/{path}")) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(event = "cascade_subject_skipped", did, error = %e);
                continue;
            }
        };
        let kinds: &[EventType] = if appealed == Some(true) {
            &[EventType::ResolveAppeal, EventType::Acknowledge]
        } else {
            &[EventType::Acknowledge]
        };
        for kind in kinds {
            let mut ev = Event::new(*kind, subject.clone(), &trigger.created_by);
            ev.comment = Some(AUTO_RESOLVE_COMMENT.to_owned());
            ev.trigger_event_id = Some(trigger_id);
            ev.labeler_id = trigger.labeler_id;
            written.push(write_event(tx, &ev).await?);
        }
    }
    Ok(written)
}

#[cfg(test)]
mod tests;
