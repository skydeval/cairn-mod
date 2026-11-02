//! The safelink transaction.
//!
//! **The safelink lock.** Every safelink write (`addRule`, `updateRule`,
//! `removeRule`, `syncSource`) runs in a [`SafelinkTx`], whose first
//! statement is
//!
//! ```sql
//! SELECT pg_advisory_xact_lock(1667301381, 0)  -- (0x6361_0005, 0)
//! ```
//!
//! that is, class [`locks::SAFELINK_CLASS`] (`0x6361_0005`, decimal
//! `1667301381`) and key [`locks::SAFELINK_KEY`] (`0`), in Postgres's
//! two-key advisory form. An operator can take the same lock by hand (
//! ) with that statement in an open transaction. The lock is held to
//! commit, and no `safelink_event` row is inserted before it, so event ids
//! are drawn, and committed, in order: a consumer paging `queryEvents` by id
//! never skips one (the id sequence keeps `CACHE 1`, migration 0005).
//!
//! **No other lock.** A [`SafelinkTx`] is not a step of
//! [`super::OrderedTx`]'s order and offers none of its steps: no per-URI
//! lock, no `tracked_account` row, no chain-tip lock, no report or outbox
//! row. Nothing else takes the safelink lock, so a safelink write waits only
//! on another safelink write.
//!
//! **One clock (U4,  S13).** [`SafelinkTx::db_now`] is one read of
//! the database server's `clock_timestamp()`, taken after the lock and
//! truncated to milliseconds, and every row of the write is stamped with it.

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgPool, Postgres, Transaction};

use super::locks;

/// A safelink write transaction: the safelink lock, then the write's
/// statements.
#[derive(Debug)]
pub struct SafelinkTx {
    tx: Transaction<'static, Postgres>,
    now: Option<DateTime<Utc>>,
}

impl SafelinkTx {
    /// Begin a transaction and take the safelink lock as its first
    /// statement, waiting for any other safelink write to commit.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn begin(pool: &PgPool) -> Result<Self, sqlx::Error> {
        let mut tx = pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock($1, $2)")
            .bind(locks::SAFELINK_CLASS)
            .bind(locks::SAFELINK_KEY)
            .execute(&mut *tx)
            .await?;
        Ok(Self { tx, now: None })
    }

    /// The write's one clock read: the database server's
    /// `clock_timestamp()`, truncated to milliseconds, read on first call
    /// (after the lock) and reused after.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn db_now(&mut self) -> Result<DateTime<Utc>, sqlx::Error> {
        if let Some(now) = self.now {
            return Ok(now);
        }
        let now: DateTime<Utc> =
            sqlx::query_scalar("SELECT date_trunc('milliseconds', clock_timestamp())")
                .fetch_one(&mut *self.tx)
                .await?;
        self.now = Some(now);
        Ok(now)
    }

    /// The connection, for the write's statements on `safelink_rule` and
    /// `safelink_event`.
    pub fn conn(&mut self) -> &mut PgConnection {
        &mut self.tx
    }

    /// Commit, releasing the lock.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn commit(self) -> Result<(), sqlx::Error> {
        self.tx.commit().await
    }

    /// Roll back, releasing the lock.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn rollback(self) -> Result<(), sqlx::Error> {
        self.tx.rollback().await
    }
}

#[cfg(test)]
mod tests;
