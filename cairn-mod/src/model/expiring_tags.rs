//! Expiring tags (Ozone's).
//!
//! - [`apply`]: in every tag event's transaction, after the fold: the
//!   subject's `expiring_tag` rows for tags in `add` or `remove` are deleted,
//!   and with a non-zero duration one row per added tag not removed is
//!   inserted, expiring at the event's `created_at` plus the hours;
//! - [`expire_group`]: the timed reverser's tag-expiry pass, one group
//!   `(labeler_id, did, record_path, convo_id, created_by)` per event
//!   transaction.
//!
//! Rows are per labeler: a tag event's rows belong to its
//! labeler, and expiry removes the tags from that labeler's status row,
//! written as that labeler's event.

#![deny(clippy::wildcard_enum_match_arm)]

use chrono::{DateTime, TimeDelta, Utc};
use sqlx::{PgConnection, PgPool};

use crate::db::OrderedTx;
use crate::model::events::{
    Event, EventError, EventType, lock_for_event, read_status, write_event,
};
use crate::model::subject::{StatusKey, SubjectKind};

/// The tag-expiry reversal's comment (Ozone's).
pub const COMMENT: &str = "[SCHEDULED_REVERSAL] Reverting temporary tags as originally scheduled";

/// The most due rows one pass reads.
pub const BATCH: i64 = 1000;

/// The expiring-tag step of tag event `ev` (written as `event_id` at
/// `created_at`), inside its transaction.
///
/// # Errors
///
/// A database error, which fails the event transaction.
pub async fn apply(
    conn: &mut PgConnection,
    ev: &Event,
    event_id: i64,
    created_at: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    if ev.kind != EventType::Tag {
        return Ok(());
    }
    let touched: Vec<String> = ev.add_tags.iter().chain(&ev.remove_tags).cloned().collect();
    if !touched.is_empty() {
        // The subject's rows by its full status key: the tag key holds the
        // DID and the path, and the convo id tells a conversation's rows
        // from the account's.
        let key = ev.subject.status_key().pred("");
        key.bind(
            sqlx::query(&format!(
                "DELETE FROM expiring_tag
                 WHERE labeler_id = $1 AND tag = ANY($2) AND {}",
                key.render(3)
            ))
            .bind(ev.labeler_id)
            .bind(&touched),
        )
        .execute(&mut *conn)
        .await?;
    }
    let Some(hours) = ev.duration_in_hours.filter(|h| *h != 0) else {
        return Ok(());
    };
    let expires = created_at + TimeDelta::hours(i64::from(hours));
    let key = ev.subject.status_key();
    let [did, path, convo] = key.columns();
    let mut seen = Vec::new();
    for tag in ev.add_tags.iter().filter(|t| !ev.remove_tags.contains(t)) {
        if seen.contains(&tag) {
            continue;
        }
        seen.push(tag);
        sqlx::query(
            "INSERT INTO expiring_tag (event_id, did, record_path, convo_id, tag, expires_at,
                                       created_by, labeler_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(event_id)
        .bind(did)
        .bind(path)
        .bind(convo)
        .bind(tag)
        .bind(expires)
        .bind(&ev.created_by)
        .bind(ev.labeler_id)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// One group of due rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    /// The labeler whose tags these are.
    pub labeler_id: i64,
    /// The subject's status key.
    pub key: StatusKey,
    /// The original tagger.
    pub created_by: String,
    /// The rows selected.
    pub ids: Vec<i64>,
}

#[derive(sqlx::FromRow)]
struct DueRow {
    id: i64,
    labeler_id: i64,
    #[sqlx(flatten)]
    key: StatusKey,
    created_by: String,
    expires_at: DateTime<Utc>,
}

/// A due row's place in the order they are taken: its expiry and id.
pub type Cursor = (DateTime<Utc>, i64);

/// Tag expiry's selection: up to [`BATCH`] rows due on the database clock, by
/// `expires_at`, grouped by `(labeler_id, did, record_path, convo_id,
/// created_by)`; with `after`, those past it. The second value is where the
/// next rows start, or `None` when these were the last.
///
/// # Errors
///
/// A database error.
pub async fn due_groups(
    pool: &PgPool,
    after: Option<&Cursor>,
) -> Result<(Vec<Group>, Option<Cursor>), sqlx::Error> {
    let rows: Vec<DueRow> = sqlx::query_as(
        "SELECT id, labeler_id, did, record_path, convo_id, created_by, expires_at
         FROM expiring_tag
         WHERE expires_at <= clock_timestamp()
           AND (expires_at, id) > (coalesce($2, '-infinity'::timestamptz), $3)
         ORDER BY expires_at, id LIMIT $1",
    )
    .bind(BATCH)
    .bind(after.map(|c| c.0))
    .bind(after.map_or(0, |c| c.1))
    .fetch_all(pool)
    .await?;
    let next = rows
        .last()
        .filter(|_| i64::try_from(rows.len()).unwrap_or(i64::MAX) >= BATCH)
        .map(|r| (r.expires_at, r.id));
    let mut groups: Vec<Group> = Vec::new();
    for DueRow {
        id,
        labeler_id,
        key,
        created_by,
        ..
    } in rows
    {
        match groups
            .iter_mut()
            .find(|g| g.labeler_id == labeler_id && g.key == key && g.created_by == created_by)
        {
            Some(g) => g.ids.push(id),
            None => groups.push(Group {
                labeler_id,
                key,
                created_by,
                ids: vec![id],
            }),
        }
    }
    Ok((groups, next))
}

/// Tag expiry for one group: in the event log's lock order (per-URI,
/// `tracked_account`, chain-tip), then the one clock read, the re-read of
/// the selected rows still due, their deletion, and the removal of the tags
/// still on the subject as one `modEventTag` by the original tagger. No
/// role, protected-tag or scope check. Returns the event id, if one was
/// written.
///
/// # Errors
///
/// A refused or failed write; the transaction is rolled back.
pub async fn expire_group(pool: &PgPool, g: &Group) -> Result<Option<i64>, EventError> {
    // The subject from the stored key, without a live check: a stored
    // subject's tags expire as any other's.
    let subject = g.key.to_subject();
    let mut tx = OrderedTx::begin(pool).await.map_err(EventError::from)?;
    if let SubjectKind::Record(r) = subject.kind() {
        tx.lock_uri(&format!("at://{}/{}", subject.did(), r.path()))
            .await?;
    }
    lock_for_event(&mut tx, g.key.did()).await?;
    let now = tx.db_now().await?;
    let conn = tx.after_chain_tip()?;
    let due: Vec<(i64, String)> =
        sqlx::query_as("SELECT id, tag FROM expiring_tag WHERE id = ANY($1) AND expires_at <= $2")
            .bind(&g.ids)
            .bind(now)
            .fetch_all(&mut *conn)
            .await?;
    if due.is_empty() {
        tx.rollback().await?;
        return Ok(None);
    }
    // The group's labeler's status row.
    let status = read_status(conn, g.labeler_id, &subject).await?;
    let mut kept: Vec<String> = Vec::new();
    for (_, tag) in &due {
        if status.as_ref().is_some_and(|s| s.tags.contains(tag)) && !kept.contains(tag) {
            kept.push(tag.clone());
        }
    }
    let ids: Vec<i64> = due.iter().map(|(id, _)| *id).collect();
    sqlx::query("DELETE FROM expiring_tag WHERE id = ANY($1)")
        .bind(&ids)
        .execute(&mut *conn)
        .await?;
    let mut written = None;
    if !kept.is_empty() {
        let mut ev = Event::new(EventType::Tag, subject.clone(), &g.created_by);
        ev.labeler_id = g.labeler_id;
        ev.subject_cid = status.as_ref().and_then(|s| s.record_cid.clone());
        ev.remove_tags = kept;
        ev.comment = Some(COMMENT.to_owned());
        written = Some(write_event(&mut tx, &ev).await?.event_id);
    }
    tx.commit().await?;
    if let Some(id) = written {
        tracing::info!(
            event = "tag_expired",
            subject = %g.key.to_param(),
            event_id = id
        );
    }
    Ok(written)
}
