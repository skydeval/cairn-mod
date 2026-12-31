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
//! transaction, every status row of the DID but the account's (records,
//! messages and conversations) that is open or escalated gets a `modEventResolveAppeal` (when its appeal is pending) and
//! then a `modEventAcknowledge`, each by the same moderator with the comment
//! [`AUTO_RESOLVE_COMMENT`] and the triggering event's id. They are written
//! on the internal path: no labels, outbox rows or notifications. The caller
//! runs it (the `emitEvent` handler, a scheduled takedown's fire), never the
//! common event path. The account's reports close before it, in the
//! report-row step ([`crate::model::reports::action::apply_step`]).

use axum::http::StatusCode;
use sqlx::PgConnection;

use super::{Event, EventError, EventType, Written, write_event};
use crate::db::OrderedTx;
use crate::error::XrpcError;
use crate::model::subject::keys::STATUS_KEY_COLUMNS;
use crate::model::subject::{Pred, StatusKey, Subject, sql};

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

/// The pending-appeal read: the subject's own status row or its DID's
/// account row, by their full keys. Binds the labeler as `$1`, the DID as
/// `$2`, then the subject key's parameters.
fn pending(subject: &Subject) -> (String, Pred) {
    let key = subject.status_key().pred("");
    let text = format!(
        "SELECT EXISTS (
             SELECT 1 FROM moderation_subject_status
             WHERE labeler_id = $1 AND did = $2 AND appealed IS TRUE
               AND (({}) OR ({})))",
        sql::account_status_sql(""),
        key.render(3)
    );
    (text, key)
}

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
    let (text, key) = pending(subject);
    key.bind(
        sqlx::query_scalar(&text)
            .bind(labeler_id)
            .bind(subject.did()),
    )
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
    let (text, key) = pending(subject);
    key.bind(
        sqlx::query_scalar(&text)
            .bind(labeler_id)
            .bind(subject.did()),
    )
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

#[derive(sqlx::FromRow)]
struct CascadeRow {
    #[sqlx(flatten)]
    key: StatusKey,
    appealed: Option<bool>,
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
    tracing::debug!(event = "account_subjects_started");
    // Every open or escalated status of the DID but the account's:
    // records, messages and conversations, each rebuilt from its full key
    // without a live check.
    let rows: Vec<CascadeRow> = sqlx::query_as(&format!(
        "SELECT {STATUS_KEY_COLUMNS}, appealed FROM moderation_subject_status
         WHERE did = $1 AND {} AND review_state IN ('open', 'escalated')
           AND labeler_id = $2
         ORDER BY record_path, convo_id",
        sql::non_account_status_sql("")
    ))
    .bind(did)
    .bind(trigger.labeler_id)
    .fetch_all(conn)
    .await?;
    let mut written = Vec::new();
    for CascadeRow { key, appealed } in rows {
        let subject = key.to_subject();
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
    tracing::debug!(event = "account_subjects_written", events = written.len());
    Ok(written)
}

#[cfg(test)]
mod tests;
