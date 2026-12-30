//! Disabling, re-enabling and deleting a labeler.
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
//! - **Delete** ([`delete`]) removes the labeler for good, used or
//!   not: every row that names it, in one transaction, leaving no record of
//!   it in cairn's database. A draft is deleted as it is; any other labeler
//!   must be disabled first; and its records must be unpublished, so nothing
//!   is left behind on its PDS ([`delete_plan`] says why not). Its key files
//!   and sidecars go last before the commit ([`KeyDir::remove_identity`]):
//!   a refused delete leaves them, and a key file never outlives its row.
//!   Its DIDs and hosts are free again, and its
//!   DID document stops being served once the registry drops it (the
//!   change notification). Its audit chain goes with it (no other
//!   labeler's chain links to it), so the delete itself writes no audit row;
//!   the server log records it (`labeler_deleted`). Its accounts are asked
//!   to be deleted at their PDS by the outbox of [`super::account_delete`]
//!   (Locus's `deleteLabelerAccount`), the one thing left until it is
//!   delivered. Only an account cairn created through the trust link is
//!   deleted that way; any other stays, and the UI says so.
//!
//! The primary cannot be disabled or deleted. Disable and re-enable are one
//! transaction each under the chain-tip lock with its `config_change` row
//! and the registry's notification ([`super::setup`]'s convention); the
//! caller checks `instance.labelers` first.

use serde_json::json;
use sqlx::{PgConnection, PgPool};

use super::keys::{KeyDir, KeyError};
use super::notify;
use super::setup::{SetupError, begin, finish, refused};

/// Why the primary's buttons are not offered.
pub const PRIMARY_FIXED: &str = "The primary labeler cannot be disabled or deleted: it is this \
     instance's own moderation service.";

/// The `config_change` kinds.
pub const DISABLED: &str = "labeler_retired";
/// Re-enabled.
pub const ENABLED: &str = "labeler_unretired";

/// The row a lifecycle step reads under its lock.
struct Row {
    state: String,
    is_primary: bool,
    hidden: bool,
    activated: bool,
}

async fn lock(conn: &mut PgConnection, id: i64) -> Result<Option<Row>, sqlx::Error> {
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

/// Disable labeler `id` (retirement). A draft can be disabled
/// too. Every UI session on it moves to the primary.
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
    let mut conn = pool.acquire().await?;
    published_on(&mut conn, id).await
}

async fn published_on(
    conn: &mut PgConnection,
    id: i64,
) -> Result<Vec<(String, String)>, sqlx::Error> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT i.did, p.record_kind FROM labeler_publish p
         JOIN labeler_identity i ON i.id = p.identity_id
         WHERE i.labeler_id = $1 AND p.read_state = 'ok'
         ORDER BY i.id, p.record_kind",
    )
    .bind(id)
    .fetch_all(conn)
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

/// A labeler account at a PDS: its DID and the PDS URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountAt {
    /// The account's DID (an identity's).
    pub did: String,
    /// The PDS.
    pub pds: String,
}

/// What deleting a labeler does ([`delete_plan`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletePlan {
    /// The labeler.
    pub id: i64,
    /// Its slug.
    pub slug: String,
    /// Its display name.
    pub name: String,
    /// Its identities' DIDs (public first).
    pub dids: Vec<String>,
    /// Accounts cairn created through the Locus trust link: deleted there
    /// too (`deleteLabelerAccount`).
    pub locus: Vec<AccountAt>,
    /// Accounts cairn did not create through the trust link (another PDS,
    /// or the invite path): cairn asks their PDS too, but they will most
    /// likely stay, to be deleted there.
    pub elsewhere: Vec<AccountAt>,
    /// Why it cannot be deleted now, or `None`.
    pub refusal: Option<String>,
}

/// What deleting labeler `id` would do, and why it cannot be deleted now
/// if it cannot: the primary; an active labeler (disable it first); a record
/// still published (unpublish it first, so nothing is left on its PDS); a
/// takedown of it still in force at a PDS (reverse it first). `None` when
/// there is no such labeler.
///
/// # Errors
///
/// A database error.
pub async fn delete_plan(pool: &PgPool, id: i64) -> Result<Option<DeletePlan>, sqlx::Error> {
    let mut conn = pool.acquire().await?;
    plan_on(&mut conn, id).await
}

async fn plan_on(conn: &mut PgConnection, id: i64) -> Result<Option<DeletePlan>, sqlx::Error> {
    let row: Option<(String, String, String, bool)> =
        sqlx::query_as("SELECT slug, display_name, state, is_primary FROM labeler WHERE id = $1")
            .bind(id)
            .fetch_optional(&mut *conn)
            .await?;
    let Some((slug, name, state, is_primary)) = row else {
        return Ok(None);
    };
    let identities: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT did, pds_url FROM labeler_identity WHERE labeler_id = $1
         ORDER BY side = 'kryphocron', id",
    )
    .bind(id)
    .fetch_all(&mut *conn)
    .await?;
    // What cairn asked the trust link for (`labeler_account_requested`,
    // recorded before the call), latest first.
    let requested: Vec<(Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT body->>'did', body->>'pdsUrl' FROM config_change
         WHERE labeler_id = $1 AND kind = $2 ORDER BY chain_seq DESC",
    )
    .bind(id)
    .bind(super::setup::ACCOUNT_REQUESTED)
    .fetch_all(&mut *conn)
    .await?;
    let (mut locus, mut elsewhere) = (Vec::new(), Vec::new());
    for (did, pds_url) in &identities {
        let trusted = requested
            .iter()
            .find_map(|(d, p)| (d.as_deref() == Some(did.as_str())).then_some(p.clone()))
            .flatten();
        match (trusted, pds_url) {
            (Some(pds), _) => locus.push(AccountAt {
                did: did.clone(),
                pds,
            }),
            (None, Some(pds)) => elsewhere.push(AccountAt {
                did: did.clone(),
                pds: pds.clone(),
            }),
            (None, None) => {}
        }
    }
    let refusal = if is_primary {
        Some(PRIMARY_FIXED.to_owned())
    } else if state == "active" {
        Some("Disable this labeler first.".to_owned())
    } else {
        let published = published_on(&mut *conn, id).await?;
        let held: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM enforcement_outbox
             WHERE $1 = ANY(holders)
                OR EXISTS (SELECT 1 FROM unnest(parents) p WHERE split_part(p, ' ', 1) = $1::text)",
        )
        .bind(id)
        .fetch_one(&mut *conn)
        .await?;
        // Its Umbrae twin names it: that goes first.
        let twin: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM labeler WHERE umbrae_twin_of = $1 AND state <> 'deleted')",
        )
        .bind(id)
        .fetch_one(&mut *conn)
        .await?;
        if twin {
            Some(
                "Its Umbrae layer is still there: disable and delete the Umbrae layer first."
                    .to_owned(),
            )
        } else if !published.is_empty() {
            Some(format!(
                "Unpublish its records first: {} {} still published.",
                published
                    .iter()
                    .map(|(_, c)| c.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
                if published.len() == 1 { "is" } else { "are" }
            ))
        } else if held > 0 {
            Some(format!(
                "Its takedowns are still in force at a PDS ({held} outbox row(s)). Re-enable it, \
                 reverse them, and disable it again before deleting it, so no takedown is left \
                 without a labeler."
            ))
        } else {
            None
        }
    };
    Ok(Some(DeletePlan {
        id,
        slug,
        name,
        dids: identities.into_iter().map(|(d, _)| d).collect(),
        locus,
        elsewhere,
        refusal,
    }))
}

/// What [`delete`] removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deleted {
    /// The plan it carried out.
    pub plan: DeletePlan,
    /// Rows deleted.
    pub rows: u64,
}

/// The tables with a `labeler_id` column, in the current schema (views
/// left out): the generic part of the delete, so a table added later is
/// covered too.
async fn labeler_tables(conn: &mut PgConnection) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT c.table_name::text FROM information_schema.columns c
         JOIN information_schema.tables t
           ON t.table_schema = c.table_schema AND t.table_name = c.table_name
         WHERE c.table_schema = current_schema() AND c.column_name = 'labeler_id'
           AND t.table_type = 'BASE TABLE'
         ORDER BY c.table_name",
    )
    .fetch_all(conn)
    .await
}

async fn run(conn: &mut PgConnection, sql: &str, id: i64) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query(sql)
        .bind(id)
        .execute(conn)
        .await?
        .rows_affected())
}

/// Delete labeler `id` for good (module docs): every row naming
/// it, in one transaction under the chain-tip lock, and its key files and
/// sidecars once every row is deleted, before the commit. Its UI sessions
/// move to the primary. The Locus accounts of [`DeletePlan::locus`] are
/// queued for `deleteLabelerAccount`.
///
/// # Errors
///
/// [`SetupError::Refused`] with [`delete_plan`]'s reason (nothing is
/// changed), or a key directory cairn cannot write while the labeler has
/// identities; a key or database error (the transaction is rolled back; the
/// key files stay unless removing them or the commit is what failed).
pub async fn delete(
    pool: &PgPool,
    dir: &KeyDir,
    actor: &str,
    id: i64,
) -> Result<Deleted, SetupError> {
    let Some(plan) = delete_plan(pool, id).await? else {
        return Err(refused("No such labeler."));
    };
    if let Some(why) = plan.refusal {
        return Err(refused(why));
    }
    let (mut tx, at) = begin(pool).await?;
    let conn = tx.after_chain_tip()?;
    lock(&mut *conn, id).await?;
    // Read again under the lock.
    let plan = match plan_on(&mut *conn, id).await? {
        Some(p) if p.refusal.is_none() => p,
        Some(p) => {
            tx.rollback().await?;
            return Err(refused(p.refusal.unwrap_or_default()));
        }
        None => {
            tx.rollback().await?;
            return Err(refused("No such labeler."));
        }
    };
    let uuids: Vec<String> =
        sqlx::query_scalar("SELECT uuid::text FROM labeler_identity WHERE labeler_id = $1")
            .bind(id)
            .fetch_all(&mut *conn)
            .await?;
    // Only when `key_dir` is set can there be key files or sidecars.
    let has_files = dir.path().is_some() && !uuids.is_empty();
    if has_files && !dir.writable() {
        tx.rollback().await?;
        return Err(SetupError::Key(KeyError::DirUnusable(
            "the key directory is not writable, so cairn cannot remove this labeler's key \
             files and sidecars"
                .into(),
        )));
    }
    let (identities, dids): (Vec<i64>, Vec<String>) = sqlx::query_as::<_, (i64, String)>(
        "SELECT id, did FROM labeler_identity WHERE labeler_id = $1",
    )
    .bind(id)
    .fetch_all(&mut *conn)
    .await?
    .into_iter()
    .unzip();
    let keys: Vec<i64> =
        sqlx::query_scalar("SELECT id FROM labeler_key WHERE identity_id = ANY($1)")
            .bind(&identities)
            .fetch_all(&mut *conn)
            .await?;
    let mut rows = 0_u64;
    // Its UI sessions fall back to the primary, as on disable.
    sqlx::query("UPDATE ui_session SET labeler_id = 1 WHERE labeler_id = $1")
        .bind(id)
        .execute(&mut *conn)
        .await?;
    // The labels it signed (its label streams), their replaced signatures,
    // and the re-index checks that wait on one of them or ask as it.
    rows += sqlx::query(
        "DELETE FROM label_sig_history
         WHERE key_id = ANY($1) OR label_id IN (SELECT id FROM label WHERE src = ANY($2))",
    )
    .bind(&keys)
    .bind(&dids)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    rows += sqlx::query(
        "DELETE FROM prism_reindex_check
         WHERE negation_label_id IN (SELECT id FROM label WHERE src = ANY($1))",
    )
    .bind(&dids)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    sqlx::query(
        "UPDATE prism_reindex_check
         SET ask_as = ARRAY(SELECT a FROM unnest(ask_as) a WHERE a <> ALL($1))
         WHERE ask_as && $1",
    )
    .bind(&identities)
    .execute(&mut *conn)
    .await?;
    rows += sqlx::query("DELETE FROM label WHERE src = ANY($1) OR signed_by_key = ANY($2)")
        .bind(&dids)
        .bind(&keys)
        .execute(&mut *conn)
        .await?
        .rows_affected();
    // The Umbrae tables, for any labeler, before its events (the generic
    // step below deletes `moderation_event` before them in name order): an
    // Umbrae post's evidence on one of its events; a flag it raised, a flag
    // to it, and a flag whose report is one of its events (the Umbrae case's
    // escalate event stays, and loses its "Flagged to" link); its records
    // and images.
    for sql in [
        "DELETE FROM umbrae_evidence
         WHERE event_id IN (SELECT id FROM moderation_event WHERE labeler_id = $1)",
        "DELETE FROM umbrae_flag
         WHERE labeler_id = $1 OR target_id = $1
            OR report_event IN (SELECT id FROM moderation_event WHERE labeler_id = $1)",
        "DELETE FROM umbrae_record WHERE labeler_id = $1",
        "DELETE FROM umbrae_image WHERE labeler_id = $1",
        "DELETE FROM umbrae_space_label WHERE labeler_id = $1",
    ] {
        rows += run(&mut *conn, sql, id).await?;
    }
    // Rows another table of it references, children first: its reports
    // (and any on one of its events), their activities and claims; its set
    // values, request posts and rule matches.
    let reports: Vec<i64> = sqlx::query_scalar(
        "SELECT id FROM report WHERE labeler_id = $1
            OR event_id IN (SELECT id FROM moderation_event WHERE labeler_id = $1)",
    )
    .bind(id)
    .fetch_all(&mut *conn)
    .await?;
    for sql in [
        "DELETE FROM report_activity WHERE labeler_id = $1 OR report_id = ANY($2)",
        "DELETE FROM moderator_assignment WHERE labeler_id = $1 OR report_id = ANY($2)",
        "DELETE FROM report WHERE labeler_id = $1 OR id = ANY($2)",
    ] {
        rows += sqlx::query(sql)
            .bind(id)
            .bind(&reports)
            .execute(&mut *conn)
            .await?
            .rows_affected();
    }
    // Rows that name one of its events, before the events: outside-call
    // intents (a recorded one names its event), age-assurance details and
    // CDN invalidations.
    for sql in [
        "DELETE FROM outside_call_intent
         WHERE labeler_id = $1
            OR event_id IN (SELECT id FROM moderation_event WHERE labeler_id = $1)",
        "DELETE FROM age_assurance_detail
         WHERE labeler_id = $1
            OR event_id IN (SELECT id FROM moderation_event WHERE labeler_id = $1)",
        "DELETE FROM cdn_invalidation
         WHERE labeler_id = $1
            OR event_id IN (SELECT id FROM moderation_event WHERE labeler_id = $1)",
    ] {
        rows += run(&mut *conn, sql, id).await?;
    }
    // A verification is the instance's and outlives the labeler that acted.
    sqlx::query("UPDATE verification SET acted_via = NULL WHERE acted_via = $1")
        .bind(id)
        .execute(&mut *conn)
        .await?;
    for sql in [
        "DELETE FROM set_value
         WHERE labeler_id = $1 OR set_id IN (SELECT id FROM set_detail WHERE labeler_id = $1)",
        "DELETE FROM label_request_post WHERE labeler_id = $1",
        "DELETE FROM label_rule_match
         WHERE rule_id IN (SELECT id FROM label_rule WHERE labeler_id = $1)",
    ] {
        rows += run(&mut *conn, sql, id).await?;
    }
    // Its identities' keys and read-backs, then every table with its
    // `labeler_id` (its identities, events, statuses, queues, inbox,
    // settings, definitions, reasons, roles, audit chain …).
    for sql in [
        "DELETE FROM labeler_publish WHERE identity_id = ANY($1)",
        "DELETE FROM labeler_key WHERE identity_id = ANY($1)",
    ] {
        rows += sqlx::query(sql)
            .bind(&identities)
            .execute(&mut *conn)
            .await?
            .rows_affected();
    }
    // Its trust-link write ledger (by DID; profiles and their originals go
    // with the identities).
    rows += sqlx::query("DELETE FROM labeler_write_pending WHERE did = ANY($1)")
        .bind(&plan.dids)
        .execute(&mut *conn)
        .await?
        .rows_affected();
    for table in labeler_tables(&mut *conn).await? {
        rows += run(
            &mut *conn,
            &format!(
                "DELETE FROM \"{}\" WHERE labeler_id = $1",
                table.replace('"', "")
            ),
            id,
        )
        .await?;
    }
    // Its accounts are deleted at their PDS too, delivered by the outbox
    // (`super::account_delete`). Locus decides from its own records whether
    // this cairn created an account, so every account is asked for; a PDS
    // that did not (or cannot) answers a final refusal, logged.
    for a in plan.locus.iter().chain(&plan.elsewhere) {
        sqlx::query(
            "INSERT INTO labeler_account_deletion (did, pds_url, attempts, next_attempt_at)
             VALUES ($1, $2, 0, $3)
             ON CONFLICT (did) DO UPDATE SET pds_url = EXCLUDED.pds_url, attempts = 0,
                                             next_attempt_at = EXCLUDED.next_attempt_at",
        )
        .bind(&a.did)
        .bind(&a.pds)
        .bind(at)
        .execute(&mut *conn)
        .await?;
    }
    let umbrae = super::umbrae_gate::umbrae_id_of(&mut *conn, id)
        .await?
        .is_some();
    rows += run(&mut *conn, "DELETE FROM labeler WHERE id = $1", id).await?;
    // The registry drops it on commit: its hosts and DID documents stop
    // being served.
    notify(&mut *conn, id).await?;
    // The files last: nothing before this can refuse any more.
    if has_files {
        for uuid in &uuids {
            dir.remove_identity(uuid).map_err(KeyError::from)?;
        }
    }
    tx.commit().await?;
    if umbrae {
        // An Umbrae labeler's line: DEBUG, its numeric id only.
        tracing::debug!(event = "labeler_deleted", labeler = id, actor, rows);
        return Ok(Deleted { plan, rows });
    }
    tracing::info!(
        event = "labeler_deleted",
        labeler = id,
        slug = %plan.slug,
        name = %plan.name,
        dids = ?plan.dids,
        actor,
        rows,
        locus_accounts = ?plan.locus.iter().map(|a| a.did.as_str()).collect::<Vec<_>>(),
        accounts_left = ?plan.elsewhere.iter().map(|a| format!("{} at {}", a.did, a.pds)).collect::<Vec<_>>(),
    );
    Ok(Deleted { plan, rows })
}

#[cfg(test)]
#[path = "lifecycle_tests.rs"]
mod tests;
