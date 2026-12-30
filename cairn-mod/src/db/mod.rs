//! Postgres: the pool, migrations, advisory-lock key spaces and the
//! transaction pipeline that enforces the lock order.

pub mod audit;
pub mod contract;
pub mod copy;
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

/// Begin a transaction. Use this and not `pool.begin()`.
///
/// `BEGIN` runs in a task of its own, so a caller cancelled while it is on
/// its way (a client that went away, a task aborted by a stop) does not
/// interrupt it: the transaction is still made, then dropped and rolled
/// back. sqlx 0.8 does not roll back a `BEGIN` cut short: the connection goes
/// back to the pool with the transaction open, where later statements run
/// inside it, never commit and keep their locks.
///
/// # Errors
///
/// The database is unreachable, or the pool is closed.
pub async fn begin(
    pool: &PgPool,
) -> Result<sqlx::Transaction<'static, sqlx::Postgres>, sqlx::Error> {
    let pool = pool.clone();
    tokio::spawn(async move { pool.begin().await })
        .await
        // The task ends early only when the runtime is shutting down.
        .unwrap_or(Err(sqlx::Error::PoolClosed))
}

/// Apply every migration not yet applied. Applying twice is a no-op.
///
/// # Errors
///
/// A migration failed, or an applied migration was changed.
pub async fn migrate(pool: &PgPool) -> Result<(), MigrateError> {
    MIGRATOR.run(pool).await
}

/// Why cairn refuses a database server before migrating it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unsupported {
    /// The server's page size is under 8 192 bytes: every key bound is
    /// computed for a btree entry limit of 2 704 bytes.
    #[error(
        "the database server's block_size is {0}; cairn needs 8192 or more (a server built with the default page size)"
    )]
    BlockSize(i32),
    /// The database's encoding is not UTF-8: the key prefixes and digests
    /// cairn computes count and hash UTF-8.
    #[error(
        "the database's encoding is {0}; cairn needs a UTF8 database (move it with a dump and a restore into a new UTF8 database)"
    )]
    Encoding(String),
}

impl Unsupported {
    /// The log event's name.
    pub fn event(&self) -> &'static str {
        match self {
            Self::BlockSize(_) => "DatabaseBlockSizeUnsupported",
            Self::Encoding(_) => "DatabaseEncodingUnsupported",
        }
    }

    /// The refusal for a server of `block_size` and a database of
    /// `encoding`, if any.
    pub fn of(block_size: i32, encoding: &str) -> Option<Self> {
        if block_size < 8192 {
            Some(Self::BlockSize(block_size))
        } else if encoding != "UTF8" {
            Some(Self::Encoding(encoding.to_owned()))
        } else {
            None
        }
    }
}

/// Whether the server and database are ones cairn refuses
/// ([`Unsupported`]): read before anything is migrated.
///
/// # Errors
///
/// A database error.
pub async fn server_unsupported(pool: &PgPool) -> Result<Option<Unsupported>, sqlx::Error> {
    let (block_size, encoding): (i32, String) = sqlx::query_as(
        "SELECT current_setting('block_size')::int, current_setting('server_encoding')",
    )
    .fetch_one(pool)
    .await?;
    Ok(Unsupported::of(block_size, &encoding))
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
