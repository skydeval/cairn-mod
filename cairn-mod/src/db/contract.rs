//! The contract step, `cairn migrate --contract`.
//!
//! A separate operator command, never part of `cairn migrate`'s set, meant
//! to run while the new `cairn serve` serves. It **refuses**, changing
//! nothing, unless the first start's backfill has finished
//! (`service_state.labelers_backfilled`) and every index of the index step is
//! valid and ready ([`super::indexes::not_ready`]). Then:
//!
//! - every old key of [`CONTRACT_DROPS`] goes ([`drop_entry`]): a table
//!   constraint by `ALTER TABLE … DROP CONSTRAINT`, an index by `DROP INDEX
//!   CONCURRENTLY` outside a transaction, and a primary key is swapped, in
//!   one transaction, for one on the new index (named as the index, so the
//!   index step and `cairn serve`'s start check still find it);
//! - `enforcement_outbox.parent_uris`, neither read nor written, is
//!   dropped;
//! - every foreign key of [`NOT_VALID_FOREIGN_KEYS`] and every CHECK of
//!   [`NOT_VALID_CHECKS`] is validated.
//!
//! Each `ACCESS EXCLUSIVE` statement runs in its own short transaction with
//! `SET LOCAL lock_timeout = '5s'`, retried a few times when the lock is not
//! granted. Every step checks the catalog first, so a run after a failure
//! (or after success) resumes, and a run on a contracted database changes
//! nothing. `member.role` is dropped once the role import has run
//! (`service_state.members_imported`); it stays until then.
//!
//! Until the contract step has run, a second moderation labeler is refused
//! ([`crate::model::labeler::setup::contracted`]).

use std::time::Duration;

use sqlx::{PgConnection, PgPool};

use super::indexes::{
    CONTRACT_DROPS, ContractDrop, NOT_VALID_CHECKS, NOT_VALID_FOREIGN_KEYS, OldUniqueness,
    not_ready,
};
use crate::model::labeler::BACKFILLED_KEY;

/// The `service_state` key the contract step sets when it has finished.
pub const CONTRACTED_KEY: &str = "labelers_contracted";

/// How many times a statement whose lock was not granted is tried.
const ATTEMPTS: u32 = 5;

/// Why the contract step refused or stopped.
#[derive(Debug, thiserror::Error)]
pub enum ContractError {
    /// The first start's backfill has not finished: start the new
    /// `cairn serve` once first. Nothing was changed.
    #[error(
        "the backfill has not finished (service_state.{BACKFILLED_KEY} is not set): start the new cairn serve once, then run cairn migrate --contract"
    )]
    NotBackfilled,
    /// The contract step for an empty database found data in it. Nothing
    /// was changed.
    #[error("the database is not empty")]
    NotEmpty,
    /// Indexes of the index step are not valid and ready: run `cairn
    /// migrate` first. Nothing was changed.
    #[error("indexes are not valid and ready: {}; run cairn migrate first", .0.join(", "))]
    IndexesNotReady(Vec<&'static str>),
    /// A statement failed; what ran before it stays, and the next run
    /// resumes.
    #[error("contract step {step}: {source}")]
    Step {
        /// The step (the constraint, index or column).
        step: String,
        /// The database error.
        #[source]
        source: sqlx::Error,
    },
}

/// What one run did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Contracted {
    /// The old uniquenesses removed now.
    pub dropped: Vec<&'static str>,
    /// Whether `parent_uris` was dropped now.
    pub parent_uris_dropped: bool,
    /// Whether `member.role` was dropped now.
    pub member_role_dropped: bool,
    /// The foreign keys and CHECKs validated now.
    pub validated: Vec<&'static str>,
}

impl Contracted {
    /// Whether this run changed nothing (the database was contracted).
    pub fn is_noop(&self) -> bool {
        self.dropped.is_empty()
            && !self.parent_uris_dropped
            && !self.member_role_dropped
            && self.validated.is_empty()
    }
}

fn step_err(step: &str) -> impl Fn(sqlx::Error) -> ContractError + '_ {
    move |source| ContractError::Step {
        step: step.to_owned(),
        source,
    }
}

fn lock_refused(e: &sqlx::Error) -> bool {
    matches!(e, sqlx::Error::Database(d) if d.code().as_deref() == Some("55P03"))
}

/// Run `statements` in one transaction with a 5 s lock timeout, retrying
/// when the lock is not granted.
async fn short_tx(pool: &PgPool, statements: &[String]) -> Result<(), sqlx::Error> {
    let mut attempt = 1;
    loop {
        let r = async {
            let mut tx = crate::db::begin(pool).await?;
            sqlx::query("SET LOCAL lock_timeout = '5s'")
                .execute(&mut *tx)
                .await?;
            for s in statements {
                sqlx::raw_sql(s).execute(&mut *tx).await?;
            }
            tx.commit().await
        }
        .await;
        match r {
            Err(e) if lock_refused(&e) && attempt < ATTEMPTS => {
                tracing::warn!(event = "labelers_contract_lock_retry", attempt);
                attempt += 1;
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            other => return other,
        }
    }
}

async fn has_constraint(
    conn: &mut PgConnection,
    table: &str,
    name: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_constraint
                        WHERE conrelid = to_regclass($1) AND conname = $2)",
    )
    .bind(table)
    .bind(name)
    .fetch_one(conn)
    .await
}

async fn has_relation(conn: &mut PgConnection, name: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
        .bind(name)
        .fetch_one(conn)
        .await
}

/// Whether chat subjects may be written: the status uniquenesses under
/// which a conversation status beside its account's would collide are
/// gone. Its own catalog predicate, since the earlier contract step's marker
/// may already be set on a database that still holds the per-labeler status
/// index.
///
/// # Errors
///
/// A database error.
pub async fn chat_gate_open(pool: &PgPool) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT to_regclass('moderation_subject_status_labeler_subject_idx') IS NULL
            AND NOT EXISTS (SELECT 1 FROM pg_constraint
                            WHERE conname = 'moderation_subject_status_did_record_path_key')",
    )
    .fetch_one(pool)
    .await
}

/// The preconditions: the backfill marker, and every index
/// valid and ready.
///
/// # Errors
///
/// [`ContractError::NotBackfilled`], [`ContractError::IndexesNotReady`], or
/// a database error as a step.
pub async fn check(pool: &PgPool) -> Result<(), ContractError> {
    let backfilled = crate::model::labeler::import::backfilled(pool)
        .await
        .map_err(step_err("precondition"))?;
    if !backfilled {
        return Err(ContractError::NotBackfilled);
    }
    let missing = not_ready(pool).await.map_err(step_err("precondition"))?;
    if !missing.is_empty() {
        return Err(ContractError::IndexesNotReady(missing));
    }
    Ok(())
}

/// Remove one old key of [`CONTRACT_DROPS`], checking the catalog first:
/// `false` when it is already gone (a resumed run, or a key an earlier index
/// step built that this database never held). An index is dropped with
/// `DROP INDEX CONCURRENTLY IF EXISTS`, one statement outside a
/// transaction, which takes SHARE UPDATE EXCLUSIVE and so blocks no read or
/// write of a busy table; a failed or cancelled one leaves the index
/// invalid, which the next run drops. A table constraint cannot be dropped
/// that way and keeps a short transaction (a primary key is swapped for its
/// new index in the same one).
///
/// # Errors
///
/// A database error.
pub async fn drop_entry(pool: &PgPool, d: &ContractDrop) -> Result<bool, sqlx::Error> {
    let mut conn = pool.acquire().await?;
    match d.kind {
        OldUniqueness::Constraint | OldUniqueness::PrimaryKey => {
            if !has_constraint(&mut conn, d.table, d.old).await? {
                return Ok(false);
            }
            drop(conn);
            let mut statements = vec![format!("ALTER TABLE {} DROP CONSTRAINT {}", d.table, d.old)];
            if d.kind == OldUniqueness::PrimaryKey {
                statements.push(format!(
                    "ALTER TABLE {} ADD CONSTRAINT {} PRIMARY KEY USING INDEX {}",
                    d.table, d.replaced_by, d.replaced_by
                ));
            }
            short_tx(pool, &statements).await?;
        }
        OldUniqueness::Index | OldUniqueness::PlainIndex => {
            if !has_relation(&mut conn, d.old).await? {
                return Ok(false);
            }
            sqlx::raw_sql(&format!("DROP INDEX CONCURRENTLY IF EXISTS {}", d.old))
                .execute(&mut *conn)
                .await?;
        }
    }
    tracing::info!(
        event = "labelers_contract_dropped",
        old = d.old,
        table = d.table
    );
    Ok(true)
}

/// Run the contract step (module docs).
///
/// # Errors
///
/// A refused precondition (nothing changed), or the step that failed (what
/// ran before it stays; the next run resumes).
pub async fn contract(pool: &PgPool) -> Result<Contracted, ContractError> {
    check(pool).await?;
    contract_steps(pool, false).await
}

/// Whether the database holds no case data: no event, status, report,
/// label or member row.
async fn holds_no_data(pool: &PgPool) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT NOT EXISTS (SELECT 1 FROM moderation_event)
            AND NOT EXISTS (SELECT 1 FROM moderation_subject_status)
            AND NOT EXISTS (SELECT 1 FROM report)
            AND NOT EXISTS (SELECT 1 FROM label)
            AND NOT EXISTS (SELECT 1 FROM member)",
    )
    .fetch_one(pool)
    .await
}

/// The contract step on a database that holds no data yet (the import's
/// target, before its data is written): every index of the index step must
/// be valid and ready, and the database empty, in place of the backfill
/// marker, which such a database cannot have; then the same steps as
/// [`contract`], and `member.role` dropped outright, since an empty
/// database has no role to import from it.
///
/// # Errors
///
/// [`ContractError::NotEmpty`] or [`ContractError::IndexesNotReady`] (nothing
/// changed), or the step that failed.
pub async fn contract_empty(pool: &PgPool) -> Result<Contracted, ContractError> {
    if !holds_no_data(pool)
        .await
        .map_err(step_err("precondition"))?
    {
        return Err(ContractError::NotEmpty);
    }
    let missing = not_ready(pool).await.map_err(step_err("precondition"))?;
    if !missing.is_empty() {
        return Err(ContractError::IndexesNotReady(missing));
    }
    contract_steps(pool, true).await
}

/// The steps [`contract`] and [`contract_empty`] share; `member_role_anyway`
/// drops `member.role` without waiting for the role import.
async fn contract_steps(
    pool: &PgPool,
    member_role_anyway: bool,
) -> Result<Contracted, ContractError> {
    let mut out = Contracted::default();
    for d in CONTRACT_DROPS {
        if drop_entry(pool, d).await.map_err(step_err(d.old))? {
            out.dropped.push(d.old);
        }
    }
    let mut conn = pool.acquire().await.map_err(step_err("connect"))?;
    let parent_uris: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM information_schema.columns
                        WHERE table_schema = current_schema()
                          AND table_name = 'enforcement_outbox' AND column_name = 'parent_uris')",
    )
    .fetch_one(&mut *conn)
    .await
    .map_err(step_err("parent_uris"))?;
    if parent_uris {
        short_tx(
            pool,
            &["ALTER TABLE enforcement_outbox DROP COLUMN parent_uris".to_owned()],
        )
        .await
        .map_err(step_err("parent_uris"))?;
        out.parent_uris_dropped = true;
    }
    // `member.role`: read only by the role import, so dropped
    // once that import has run (its marker set); before that it stays.
    let role_column: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM information_schema.columns
                        WHERE table_schema = current_schema()
                          AND table_name = 'member' AND column_name = 'role')",
    )
    .fetch_one(&mut *conn)
    .await
    .map_err(step_err("member.role"))?;
    let members_imported: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT value FROM service_state WHERE key = $1")
            .bind(crate::model::labeler::import::MEMBERS_IMPORTED_KEY)
            .fetch_optional(&mut *conn)
            .await
            .map_err(step_err("member.role"))?;
    if role_column
        && (member_role_anyway || members_imported == Some(serde_json::Value::Bool(true)))
    {
        short_tx(pool, &["ALTER TABLE member DROP COLUMN role".to_owned()])
            .await
            .map_err(step_err("member.role"))?;
        out.member_role_dropped = true;
    }
    for (table, fk) in NOT_VALID_FOREIGN_KEYS.iter().chain(NOT_VALID_CHECKS) {
        let valid: Option<bool> = sqlx::query_scalar(
            "SELECT convalidated FROM pg_constraint
             WHERE conrelid = to_regclass($1) AND conname = $2",
        )
        .bind(table)
        .bind(fk)
        .fetch_optional(&mut *conn)
        .await
        .map_err(step_err(fk))?;
        if valid != Some(false) {
            continue;
        }
        // VALIDATE takes SHARE UPDATE EXCLUSIVE: writes go on meanwhile.
        sqlx::raw_sql(&format!("ALTER TABLE {table} VALIDATE CONSTRAINT {fk}"))
            .execute(&mut *conn)
            .await
            .map_err(step_err(fk))?;
        out.validated.push(fk);
    }
    sqlx::query(
        "INSERT INTO service_state (key, value, updated_at)
         VALUES ($1, 'true', clock_timestamp())
         ON CONFLICT (key) DO NOTHING",
    )
    .bind(CONTRACTED_KEY)
    .execute(&mut *conn)
    .await
    .map_err(step_err("marker"))?;
    Ok(out)
}

#[cfg(test)]
#[path = "contract_tests.rs"]
mod tests;
