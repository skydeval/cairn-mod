//! Disabling, re-enabling and deleting a labeler (,
//!).
//!
//! - **Disable** is retirement ([`disable`]): `state = 'retired'`.
//!   Its host keeps serving its DID document, its labels and its streams,
//!   so the labels it signed stay verifiable; its intake answers `400
//!   LabelerRetired` ([`crate::xrpc::Surfaces::build`]); nobody acts as it
//!   (no grants on it, it is out of the switcher, and a UI session on it
//!   falls back to the primary); its records are not drift. Unpublishing
//!   its records is a separate step, signed in as the labeler account
//!   ([`crate::ui::publish`]).
//! - **Re-enable** ([`enable`]) undoes it: back to `active` (or `draft`, if
//!   it was never activated). Publishing again is a separate step.
//! - **Delete a draft** ([`delete_draft`]) that has published nothing and
//!   signed nothing: its key files and sidecars go first
//!   ([`keys::delete_orphan`], [`KeyDir::remove_identity`]), then its
//!   identity, key and read-back rows and its role assignments. The
//!   labeler row stays as `deleted`, so every `config_change` row naming it
//!   keeps verifying; its slug is freed.
//! - **Delete a used labeler** ([`hide`]): it must be disabled and its
//!   records unpublished; it is then hidden from every list. Its DIDs stay
//!   reserved and its host keeps serving.
//!
//! The primary cannot be disabled or deleted. Each step is one transaction
//! under the chain-tip lock with its `config_change` row and the registry's
//! notification ([`super::setup`]'s convention); the caller checks
//! `instance.labelers` first.

use serde_json::json;
use sqlx::PgPool;

use super::keys::{self, KeyDir, KeyError};
use super::setup::{SetupError, begin, finish, refused, used};

/// Why the primary's buttons are not offered.
pub const PRIMARY_FIXED: &str = "The primary labeler cannot be disabled or deleted: it is this \
     instance's own moderation service.";

/// The `config_change` kinds.
pub const DISABLED: &str = "labeler_retired";
/// Re-enabled.
pub const ENABLED: &str = "labeler_unretired";
/// A used labeler deleted (hidden).
pub const HIDDEN: &str = "labeler_hidden";
/// A draft deleted.
pub const DELETED: &str = "labeler_deleted";

/// The row a lifecycle step reads under its lock.
struct Row {
    state: String,
    is_primary: bool,
    hidden: bool,
    activated: bool,
}

async fn lock(conn: &mut sqlx::PgConnection, id: i64) -> Result<Option<Row>, sqlx::Error> {
    let row: Option<(String, bool, bool, bool)> = sqlx::query_as(
        "SELECT state, is_primary, hidden_at IS NOT NULL, activated_at IS NOT NULL
         FROM labeler WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(conn)
    .await?;
    Ok(row.map(|(state, is_primary, hidden, activated)| Row {
        state,
        is_primary,
        hidden,
        activated,
    }))
}

/// Disable labeler `id`. A draft can be disabled
/// too. Every UI
/// session on it moves to the primary.
///
/// # Errors
///
/// [`SetupError::Refused`]: no such labeler, the primary, or already
/// disabled or deleted.
pub async fn disable(pool: &PgPool, actor: &str, id: i64) -> Result<(), SetupError> {
    let (mut tx, at) = begin(pool).await?;
    let conn = tx.after_chain_tip()?;
    let from = match lock(conn, id).await? {
        None => Err("No such labeler."),
        Some(r) if r.is_primary => Err(PRIMARY_FIXED),
        Some(r) if r.state == "retired" => Err("This labeler is already disabled."),
        Some(r) if r.state == "deleted" => Err("No such labeler."),
        Some(r) => Ok(r.state),
    };
    let from = match from {
        Ok(f) => f,
        Err(m) => {
            tx.rollback().await?;
            return Err(refused(m));
        }
    };
    sqlx::query("UPDATE labeler SET state = 'retired', retired_at = $2 WHERE id = $1")
        .bind(id)
        .bind(at)
        .execute(&mut *conn)
        .await?;
    let moved = sqlx::query("UPDATE ui_session SET labeler_id = 1 WHERE labeler_id = $1")
        .bind(id)
        .execute(&mut *conn)
        .await?
        .rows_affected();
    finish(
        tx,
        id,
        actor,
        DISABLED,
        json!({"from": from, "sessionsMoved": moved}),
    )
    .await
}

/// Re-enable the disabled labeler `id`: `active` again, or `draft` if it
/// was never activated. Its records are published again separately.
///
/// # Errors
///
/// [`SetupError::Refused`]: no such labeler, not disabled, or deleted.
pub async fn enable(pool: &PgPool, actor: &str, id: i64) -> Result<(), SetupError> {
    let (mut tx, _) = begin(pool).await?;
    let conn = tx.after_chain_tip()?;
    let to = match lock(conn, id).await? {
        Some(r) if r.state == "retired" && !r.hidden => {
            if r.activated {
                "active"
            } else {
                "draft"
            }
        }
        Some(r) if r.state == "retired" => {
            tx.rollback().await?;
            return Err(refused("A deleted labeler cannot be re-enabled."));
        }
        Some(r) if r.state != "deleted" => {
            tx.rollback().await?;
            return Err(refused("This labeler is not disabled."));
        }
        _ => {
            tx.rollback().await?;
            return Err(refused("No such labeler."));
        }
    };
    sqlx::query("UPDATE labeler SET state = $2, retired_at = NULL WHERE id = $1")
        .bind(id)
        .bind(to)
        .execute(&mut *conn)
        .await?;
    finish(tx, id, actor, ENABLED, json!({"to": to})).await
}

/// The records of labeler `id` whose last read-back found them published:
/// `(DID, collection)`.
///
/// # Errors
///
/// A database error.
pub async fn still_published(pool: &PgPool, id: i64) -> Result<Vec<(String, String)>, sqlx::Error> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT i.did, p.record_kind FROM labeler_publish p
         JOIN labeler_identity i ON i.id = p.identity_id
         WHERE i.labeler_id = $1 AND p.read_state = 'ok'
         ORDER BY i.id, p.record_kind",
    )
    .bind(id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(did, kind)| {
            let collection = match kind.as_str() {
                "reason_set" => super::publish::RecordKind::ReasonSet.collection(),
                _ => super::publish::RecordKind::Service.collection(),
            };
            (did, collection.to_owned())
        })
        .collect())
}

/// Delete the disabled labeler `id`, which has been used: hide it from
/// every list. Refused while a record is still published (unpublish
/// first), so no app keeps offering a labeler nobody can find.
///
/// # Errors
///
/// [`SetupError::Refused`]: no such labeler, the primary, not disabled,
/// already deleted, or a record still published.
pub async fn hide(pool: &PgPool, actor: &str, id: i64) -> Result<(), SetupError> {
    let published = still_published(pool, id).await?;
    let (mut tx, at) = begin(pool).await?;
    let conn = tx.after_chain_tip()?;
    let why = match lock(conn, id).await? {
        None => Some("No such labeler.".to_owned()),
        Some(r) if r.is_primary => Some(PRIMARY_FIXED.to_owned()),
        Some(r) if r.state == "deleted" || r.hidden => {
            Some("This labeler is already deleted.".to_owned())
        }
        Some(r) if r.state != "retired" => Some("Disable this labeler first.".to_owned()),
        Some(_) if !published.is_empty() => Some(format!(
            "Unpublish its records first: {} {} still published.",
            published
                .iter()
                .map(|(_, c)| c.as_str())
                .collect::<Vec<_>>()
                .join(", "),
            if published.len() == 1 { "is" } else { "are" }
        )),
        Some(_) => None,
    };
    if let Some(m) = why {
        tx.rollback().await?;
        return Err(refused(m));
    }
    sqlx::query("UPDATE labeler SET hidden_at = $2 WHERE id = $1")
        .bind(id)
        .bind(at)
        .execute(&mut *conn)
        .await?;
    finish(tx, id, actor, HIDDEN, json!({})).await
}

/// Why draft `id` cannot be deleted outright, if it cannot: it is
/// not a draft, or an identity has published, signed a label or been
/// activated, or a PLC operation was submitted for it.
///
/// # Errors
///
/// A database error.
pub async fn draft_delete_refusal(pool: &PgPool, id: i64) -> Result<Option<String>, sqlx::Error> {
    let mut conn = pool.acquire().await?;
    let row: Option<(String, bool)> =
        sqlx::query_as("SELECT state, is_primary FROM labeler WHERE id = $1")
            .bind(id)
            .fetch_optional(&mut *conn)
            .await?;
    let Some((state, is_primary)) = row else {
        return Ok(Some("No such labeler.".into()));
    };
    if is_primary {
        return Ok(Some(PRIMARY_FIXED.into()));
    }
    if state != "draft" {
        return Ok(Some("Only a draft is deleted outright.".into()));
    }
    let ids: Vec<(i64, String)> =
        sqlx::query_as("SELECT id, did FROM labeler_identity WHERE labeler_id = $1")
            .bind(id)
            .fetch_all(&mut *conn)
            .await?;
    for (identity, did) in &ids {
        if used(&mut conn, *identity, did).await? {
            return Ok(Some(format!(
                "{did} has published a record or signed a label, so its DID is fixed; disable this labeler instead."
            )));
        }
    }
    let plc: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM config_change
                        WHERE labeler_id = $1 AND kind = 'plc_operation_submitted')",
    )
    .bind(id)
    .fetch_one(&mut *conn)
    .await?;
    if plc {
        return Ok(Some(
            "A DID-document change was published for it, so its DID is fixed; disable this labeler instead."
                .into(),
        ));
    }
    Ok(None)
}

/// Delete draft `id` outright (module docs). Its key files and sidecars
/// are removed first, so a key file never outlives its row; a failure
/// there leaves the draft as it was, and the delete can be retried.
///
/// # Errors
///
/// [`SetupError::Refused`] with [`draft_delete_refusal`]'s reason, or a
/// key directory cairn cannot write while the draft has keys or
/// identities in it; a key or database error.
pub async fn delete_draft(
    pool: &PgPool,
    dir: &KeyDir,
    actor: &str,
    id: i64,
) -> Result<(), SetupError> {
    if let Some(why) = draft_delete_refusal(pool, id).await? {
        return Err(refused(why));
    }
    let identities: Vec<(i64, String, String)> = sqlx::query_as(
        "SELECT id, uuid::text, did FROM labeler_identity WHERE labeler_id = $1 ORDER BY id",
    )
    .bind(id)
    .fetch_all(pool)
    .await?;
    let identity_ids: Vec<i64> = identities.iter().map(|i| i.0).collect();
    // Key files and sidecars first: only when `key_dir` is set can
    // there be any.
    if dir.path().is_some() && !identities.is_empty() {
        if !dir.writable() {
            return Err(SetupError::Key(KeyError::DirUnusable(
                "the key directory is not writable, so cairn cannot remove this draft's key \
                 files and sidecars"
                    .into(),
            )));
        }
        let orphans: Vec<i64> = sqlx::query_scalar(
            "SELECT id FROM labeler_key WHERE identity_id = ANY($1) AND state = 'generating'",
        )
        .bind(&identity_ids)
        .fetch_all(pool)
        .await?;
        for k in orphans {
            keys::delete_orphan(pool, dir, k).await?;
        }
        for (_, uuid, _) in &identities {
            dir.remove_identity(uuid).map_err(KeyError::from)?;
        }
    }
    let (mut tx, at) = begin(pool).await?;
    let conn = tx.after_chain_tip()?;
    let state: Option<String> =
        sqlx::query_scalar("SELECT state FROM labeler WHERE id = $1 FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut *conn)
            .await?;
    if state.as_deref() != Some("draft") {
        tx.rollback().await?;
        return Err(refused("Only a draft is deleted outright."));
    }
    sqlx::query("DELETE FROM labeler_publish WHERE identity_id = ANY($1)")
        .bind(&identity_ids)
        .execute(&mut *conn)
        .await?;
    sqlx::query("DELETE FROM labeler_key WHERE identity_id = ANY($1)")
        .bind(&identity_ids)
        .execute(&mut *conn)
        .await?;
    sqlx::query("DELETE FROM labeler_identity WHERE labeler_id = $1")
        .bind(id)
        .execute(&mut *conn)
        .await?;
    let roles = sqlx::query("DELETE FROM member_role WHERE labeler_id = $1")
        .bind(id)
        .execute(&mut *conn)
        .await?
        .rows_affected();
    sqlx::query("UPDATE ui_session SET labeler_id = 1 WHERE labeler_id = $1")
        .bind(id)
        .execute(&mut *conn)
        .await?;
    sqlx::query(
        "UPDATE labeler SET state = 'deleted', deleted_at = $2,
                slug = 'deleted-' || id || '-' || slug
         WHERE id = $1",
    )
    .bind(id)
    .bind(at)
    .execute(&mut *conn)
    .await?;
    finish(
        tx,
        id,
        actor,
        DELETED,
        json!({"identities": identities.iter().map(|i| i.2.clone()).collect::<Vec<_>>(),
               "rolesRemoved": roles}),
    )
    .await
}

#[cfg(test)]
#[path = "lifecycle_tests.rs"]
mod tests;
