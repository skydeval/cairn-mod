//! Postgres: the pool, migrations, advisory-lock key spaces and the
//! transaction pipeline that enforces the lock order (,,,
//!).

pub mod audit;
pub mod contract;
pub mod indexes;
pub mod instance;
pub mod locks;
pub mod safelink;
pub mod txn;

pub use self::safelink::SafelinkTx;
pub use self::txn::{LockOrderError, OrderedTx, OutboxKey, RowLock, Step, TxError, TxKind};

use std::time::Duration;

use sqlx::PgPool;
use sqlx::migrate::{MigrateError, Migrator};
use sqlx::postgres::PgPoolOptions;

/// The embedded migrations (`cairn-mod/migrations/`).
pub static MIGRATOR: Migrator = sqlx::migrate!();

/// The connect timeout for every database connection attempt.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Open a connection pool.
///
/// # Errors
///
/// The database cannot be reached within [`CONNECT_TIMEOUT`].
pub async fn connect(url: &str) -> Result<PgPool, sqlx::Error> {
    PgPoolOptions::new()
        .acquire_timeout(CONNECT_TIMEOUT)
        .connect(url)
        .await
}

/// Apply every migration not yet applied. Applying twice is a no-op.
///
/// # Errors
///
/// A migration failed, or an applied migration was changed.
pub async fn migrate(pool: &PgPool) -> Result<(), MigrateError> {
    MIGRATOR.run(pool).await
}

/// A description of a connection error fit for a log line: the error class
/// and, for a server error, its SQLSTATE and message. Never the URL.
pub fn describe_connect_error(e: &sqlx::Error) -> String {
    match e {
        sqlx::Error::Io(io) => format!("i/o error: {}", io.kind()),
        sqlx::Error::Tls(_) => "TLS error".to_owned(),
        sqlx::Error::PoolTimedOut => "timed out".to_owned(),
        sqlx::Error::Configuration(_) => "the database URL is not usable".to_owned(),
        sqlx::Error::Protocol(_) => "protocol error".to_owned(),
        sqlx::Error::Database(d) => format!(
            "server error {}: {}",
            d.code().unwrap_or_default(),
            d.message()
        ),
        _ => "database error".to_owned(),
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod pipeline_tests;

#[cfg(test)]
mod report_lock_tests;
