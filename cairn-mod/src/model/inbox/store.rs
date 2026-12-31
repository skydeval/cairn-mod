//! The notification log's one writer.
//!
//! [`insert_notifications`] runs in the transaction of the event or activity
//! that causes it, after that path's rows, `ON CONFLICT (source_key) DO
//! NOTHING`. An insert error is returned, never swallowed: the caller's
//! transaction fails with it (a deliberate divergence from Ozone's savepoint).
//!
//! **Failure injection**: a test, or a `stubs` build
//! with `CAIRN_STUB_FAIL_NOTIFICATIONS_FOR` set, can make the insert fail for
//! one recipient DID (`fail_for`), so a check can prove the whole
//! transaction rolls back. Keyed by DID so parallel tests never see another
//! test's failure.

use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::PgConnection;

use crate::xrpc::inbox::seen::Section;

/// A notification to write.
#[derive(Debug, Clone, PartialEq)]
pub struct NewNotification<'a> {
    /// The labeler whose case space caused it (each
    /// notification carries its labeler).
    pub labeler_id: i64,
    /// The recipient.
    pub recipient: &'a str,
    /// The reason.
    pub reason: &'static str,
    /// Its section.
    pub section: Section,
    /// The target, as served (`$type` included).
    pub target: Value,
    /// The unique source key.
    pub source_key: String,
    /// Its event's or activity's time.
    pub created_at: DateTime<Utc>,
}

#[cfg(test)]
static FAIL_FOR: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// Make every insert for `recipient` fail (tests only).
#[cfg(test)]
pub fn fail_for(recipient: &str) {
    FAIL_FOR.lock().unwrap().push(recipient.to_owned());
}

fn injected(recipient: &str) -> bool {
    #[cfg(test)]
    if FAIL_FOR.lock().unwrap().iter().any(|d| d == recipient) {
        return true;
    }
    #[cfg(feature = "stubs")]
    if std::env::var("CAIRN_STUB_FAIL_NOTIFICATIONS_FOR").is_ok_and(|d| d == recipient) {
        return true;
    }
    let _ = recipient;
    false
}

/// Insert `n`; `Ok(false)` when its source key was already written.
///
/// # Errors
///
/// As [`insert_notifications`].
pub async fn insert_notification(
    conn: &mut PgConnection,
    n: &NewNotification<'_>,
) -> Result<bool, sqlx::Error> {
    Ok(insert_notifications(conn, std::slice::from_ref(n)).await? == 1)
}

/// Insert `ns` in order, in one statement; one whose source key was already
/// written is left out. Returns how many were written.
///
/// # Errors
///
/// A database error (or an injected one), which fails the caller's
/// transaction.
pub async fn insert_notifications(
    conn: &mut PgConnection,
    ns: &[NewNotification<'_>],
) -> Result<usize, sqlx::Error> {
    if ns.is_empty() {
        return Ok(0);
    }
    if ns.iter().any(|n| injected(n.recipient)) {
        return Err(sqlx::Error::Protocol(
            "injected inbox_notification failure".into(),
        ));
    }
    let done = sqlx::query(
        "INSERT INTO inbox_notification
             (recipient_did, reason, section, target, source_key, created_at, labeler_id)
         SELECT u.recipient, u.reason, u.section, u.target, u.source_key, u.created_at, u.labeler
         FROM unnest($1::text[], $2::text[], $3::text[], $4::jsonb[], $5::text[],
                     $6::timestamptz[], $7::bigint[]) WITH ORDINALITY
              AS u(recipient, reason, section, target, source_key, created_at, labeler, n)
         ORDER BY u.n
         ON CONFLICT (source_key) DO NOTHING",
    )
    .bind(ns.iter().map(|n| n.recipient).collect::<Vec<_>>())
    .bind(ns.iter().map(|n| n.reason).collect::<Vec<_>>())
    .bind(ns.iter().map(|n| n.section.as_str()).collect::<Vec<_>>())
    .bind(ns.iter().map(|n| n.target.clone()).collect::<Vec<Value>>())
    .bind(ns.iter().map(|n| n.source_key.as_str()).collect::<Vec<_>>())
    .bind(ns.iter().map(|n| n.created_at).collect::<Vec<_>>())
    .bind(ns.iter().map(|n| n.labeler_id).collect::<Vec<_>>())
    .execute(conn)
    .await?;
    Ok(usize::try_from(done.rows_affected()).unwrap_or(usize::MAX))
}
