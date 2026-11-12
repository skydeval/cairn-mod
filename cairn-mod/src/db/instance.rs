//! The instance lock.
//!
//! `cairn serve` holds a session-level advisory lock on
//! ([`INSTANCE_CLASS`], [`INSTANCE_KEY`]) on a dedicated connection for its
//! whole life, and binds its listener only once it has it. So an accidental
//! second process waits and serves nothing.
//!
//! - **Settings first.** Right after connecting, before asking for the lock,
//!   the session gets [`SESSION_SETTINGS`]: a 20 s `idle_session_timeout`
//!   (the 5 s check keeps a healthy session inside it), TCP keepalives
//!   5 / 5 / 3 and a 15 s `tcp_user_timeout`, so the server frees the lock of
//!   a process behind a network break within about 20 s (Postgres 14+).
//! - **Wait.** While another session holds the lock, or the database cannot
//!   be reached, [`InstanceLock::acquire`] retries every [`RETRY`], each
//!   connect bounded by [`CONNECT_TIMEOUT`], logging
//!   `event = "instance_lock_wait"` once. It never gives up.
//! - **Check.** [`InstanceLock::watch`] runs `SELECT 1` every
//!   [`CHECK_INTERVAL`] with a [`CHECK_TIMEOUT`]; it returns on the first
//!   failure, and the process then exits 70 so its supervisor restarts it
//!   into the wait.
//!
//! The lock needs a direct connection: a transaction-pooling bouncer would
//! not keep a session lock.

use std::str::FromStr;
use std::time::Duration;

use sqlx::postgres::{PgConnectOptions, PgConnection};
use sqlx::{ConnectOptions, Connection};

use super::CONNECT_TIMEOUT;
use super::locks::{INSTANCE_CLASS, INSTANCE_KEY};

/// The wait loop's retry interval.
pub const RETRY: Duration = Duration::from_secs(5);
/// How often the held lock's connection is checked.
pub const CHECK_INTERVAL: Duration = Duration::from_secs(5);
/// The timeout of each check.
pub const CHECK_TIMEOUT: Duration = Duration::from_secs(5);

/// Set on the lock session before the lock is asked for, in this order.
pub const SESSION_SETTINGS: [&str; 5] = [
    "SET idle_session_timeout = '20s'",
    "SET tcp_keepalives_idle = 5",
    "SET tcp_keepalives_interval = 5",
    "SET tcp_keepalives_count = 3",
    "SET tcp_user_timeout = 15000",
];

/// Why the held lock's connection was given up.
#[derive(Debug, thiserror::Error)]
pub enum LockLost {
    /// The check query failed.
    #[error("the instance-lock connection failed its check: {}", super::describe_connect_error(.0))]
    Failed(sqlx::Error),
    /// The check query did not answer within [`CHECK_TIMEOUT`].
    #[error("the instance-lock connection did not answer its check in time")]
    TimedOut,
}

/// The held instance lock: the dedicated session that holds it.
#[derive(Debug)]
pub struct InstanceLock {
    conn: PgConnection,
}

/// One attempt's result.
enum Attempt {
    Held(InstanceLock),
    /// Connected, but another session holds the lock.
    Busy(PgConnection),
    /// The database could not be reached or the session failed.
    Unreachable(String),
}

impl InstanceLock {
    /// Wait until this process holds the instance lock, retrying every
    /// `retry` (use [`RETRY`]). Never returns without the lock.
    pub async fn acquire(url: &str, retry: Duration) -> Self {
        let mut warned = false;
        let mut conn: Option<PgConnection> = None;
        loop {
            match Self::attempt(url, conn.take()).await {
                Attempt::Held(lock) => {
                    tracing::info!(event = "instance_lock_acquired");
                    return lock;
                }
                Attempt::Busy(c) => {
                    conn = Some(c);
                    if !warned {
                        warned = true;
                        tracing::warn!(
                            event = "instance_lock_wait",
                            "another cairn serve holds the instance lock; waiting and serving nothing"
                        );
                    }
                }
                Attempt::Unreachable(why) => {
                    if !warned {
                        warned = true;
                        tracing::warn!(
                            event = "instance_lock_wait",
                            error = %why,
                            "the database cannot be reached; retrying"
                        );
                    }
                }
            }
            tokio::time::sleep(retry).await;
        }
    }

    async fn attempt(url: &str, conn: Option<PgConnection>) -> Attempt {
        let mut conn = match conn {
            Some(c) => c,
            None => match connect_with_settings(url).await {
                Ok(c) => c,
                Err(why) => return Attempt::Unreachable(why),
            },
        };
        let got: Result<bool, sqlx::Error> =
            sqlx::query_scalar("SELECT pg_try_advisory_lock($1, $2)")
                .bind(INSTANCE_CLASS)
                .bind(INSTANCE_KEY)
                .fetch_one(&mut conn)
                .await;
        match got {
            Ok(true) => Attempt::Held(Self { conn }),
            Ok(false) => Attempt::Busy(conn),
            Err(e) => Attempt::Unreachable(super::describe_connect_error(&e)),
        }
    }

    /// Check the lock's connection every `interval`, each check bounded by
    /// `timeout` (use [`CHECK_INTERVAL`] and [`CHECK_TIMEOUT`]). Returns only
    /// when a check fails.
    pub async fn watch(&mut self, interval: Duration, timeout: Duration) -> LockLost {
        loop {
            tokio::time::sleep(interval).await;
            match tokio::time::timeout(timeout, sqlx::query("SELECT 1").execute(&mut self.conn))
                .await
            {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => return LockLost::Failed(e),
                Err(_) => return LockLost::TimedOut,
            }
        }
    }

    /// The lock session's backend process id.
    ///
    /// # Errors
    ///
    /// The session failed.
    pub async fn backend_pid(&mut self) -> Result<i32, sqlx::Error> {
        sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut self.conn)
            .await
    }

    /// One server setting's raw value as the lock session sees it.
    ///
    /// # Errors
    ///
    /// The session failed.
    pub async fn setting(&mut self, name: &str) -> Result<String, sqlx::Error> {
        sqlx::query_scalar("SELECT setting FROM pg_settings WHERE name = $1")
            .bind(name)
            .fetch_one(&mut self.conn)
            .await
    }

    /// Release the lock by closing its session.
    pub async fn release(self) {
        let _ = self.conn.close().await;
    }
}

/// Connect within [`CONNECT_TIMEOUT`] and apply [`SESSION_SETTINGS`].
async fn connect_with_settings(url: &str) -> Result<PgConnection, String> {
    let opts = PgConnectOptions::from_str(url).map_err(|_| "the database URL is not usable")?;
    let mut conn = match tokio::time::timeout(CONNECT_TIMEOUT, opts.connect()).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => return Err(super::describe_connect_error(&e)),
        Err(_) => return Err("timed out".to_owned()),
    };
    for statement in SESSION_SETTINGS {
        sqlx::query(statement)
            .execute(&mut conn)
            .await
            .map_err(|e| super::describe_connect_error(&e))?;
    }
    Ok(conn)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::db_url;

    const FAST: Duration = Duration::from_millis(100);

    #[crate::testing::cairn_test(migrations = false)]
    async fn session_settings_are_applied_before_the_lock(pool: sqlx::PgPool) {
        let mut lock = InstanceLock::acquire(&db_url(&pool).await, FAST).await;
        for (name, want) in [
            ("idle_session_timeout", "20000"),
            ("tcp_keepalives_idle", "5"),
            ("tcp_keepalives_interval", "5"),
            ("tcp_keepalives_count", "3"),
            ("tcp_user_timeout", "15000"),
        ] {
            assert_eq!(lock.setting(name).await.unwrap(), want, "{name}");
        }
        let pid = lock.backend_pid().await.unwrap();
        let held: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_locks
                            WHERE locktype = 'advisory' AND pid = $1 AND granted
                              AND classid = $2::oid AND objid = $3::oid)",
        )
        .bind(pid)
        .bind(i64::from(INSTANCE_CLASS))
        .bind(i64::from(INSTANCE_KEY))
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(held, "the lock session holds the instance lock");
        lock.release().await;
    }

    #[crate::testing::cairn_test(migrations = false)]
    async fn a_second_acquire_waits_until_the_first_releases(pool: sqlx::PgPool) {
        let url = db_url(&pool).await;
        let first = InstanceLock::acquire(&url, FAST).await;
        let second = tokio::spawn({
            let url = url.clone();
            async move { InstanceLock::acquire(&url, FAST).await }
        });
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert!(
            !second.is_finished(),
            "the second must wait while the first holds"
        );
        first.release().await;
        let second = tokio::time::timeout(Duration::from_secs(5), second)
            .await
            .expect("the second acquires once the first released")
            .unwrap();
        second.release().await;
    }

    #[crate::testing::cairn_test(migrations = false)]
    async fn killing_the_lock_backend_ends_the_watch(pool: sqlx::PgPool) {
        let mut lock = InstanceLock::acquire(&db_url(&pool).await, FAST).await;
        let pid = lock.backend_pid().await.unwrap();
        let killed: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1)")
            .bind(pid)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(killed);
        let lost = tokio::time::timeout(
            Duration::from_secs(10),
            lock.watch(CHECK_INTERVAL, CHECK_TIMEOUT),
        )
        .await
        .expect("the watch notices within 10 s");
        assert!(matches!(lost, LockLost::Failed(_)), "{lost}");
        // The lock is free again for a successor.
        let next = tokio::time::timeout(
            Duration::from_secs(5),
            InstanceLock::acquire(&db_url(&pool).await, FAST),
        )
        .await
        .expect("a successor gets the lock");
        next.release().await;
    }

    #[crate::testing::cairn_test(migrations = false)]
    async fn a_healthy_watch_keeps_running(pool: sqlx::PgPool) {
        let mut lock = InstanceLock::acquire(&db_url(&pool).await, FAST).await;
        let r = tokio::time::timeout(
            Duration::from_millis(700),
            lock.watch(Duration::from_millis(50), CHECK_TIMEOUT),
        )
        .await;
        assert!(r.is_err(), "no check failed");
        lock.release().await;
    }

    #[tokio::test]
    async fn an_unreachable_database_is_retried_not_given_up() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let url = format!("postgres://u:pw@127.0.0.1:{port}/x");
        let r = tokio::time::timeout(
            Duration::from_millis(800),
            InstanceLock::acquire(&url, FAST),
        )
        .await;
        assert!(r.is_err(), "acquire keeps waiting");
    }
}
