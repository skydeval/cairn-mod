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
//!   [`InstanceLock::try_acquire`] makes one attempt instead, for a command
//!   that refuses rather than waits (`cairn import ozone`), and tells a held
//!   lock from a database it could not reach.
//! - **Check.** [`InstanceLock::check`] runs one `SELECT 1` within a
//!   timeout. Only use keeps the session inside its idle timeout, so the
//!   held lock is checked every [`CHECK_INTERVAL`] with a [`CHECK_TIMEOUT`]
//!   from the moment it is taken to its release: by a [`Holder`]
//!   ([`InstanceLock::hold`]), a task that owns the session and polls it,
//!   or by [`InstanceLock::watch`], which loops over the check. The first
//!   failure gives the session up, and the process then exits 70 so its
//!   supervisor restarts it into the wait.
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
    /// The holder had already given the session up after a failed check,
    /// reported to an earlier caller.
    #[error("the instance-lock connection was already given up after a failed check")]
    Gone,
}

/// [`InstanceLock::try_acquire`] could not tell whether the lock is held:
/// the database could not be reached, or its session settings or the lock
/// query failed. The text is [`super::describe_connect_error`]'s, never the
/// URL.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct LockUnreachable(pub String);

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

    /// One attempt at the lock, without waiting: `Ok(Some(_))` is the lock,
    /// `Ok(None)` means another session holds it.
    ///
    /// # Errors
    ///
    /// [`LockUnreachable`]: whether the lock is held is unknown.
    pub async fn try_acquire(url: &str) -> Result<Option<Self>, LockUnreachable> {
        match Self::attempt(url, None).await {
            Attempt::Held(lock) => {
                tracing::info!(event = "instance_lock_acquired");
                Ok(Some(lock))
            }
            Attempt::Busy(conn) => {
                let _ = conn.close().await;
                Ok(None)
            }
            Attempt::Unreachable(why) => Err(LockUnreachable(why)),
        }
    }

    /// The lock's session, for a caller that runs its own statement on it
    /// (the import's terminations). An error there makes the session one
    /// not to use again, as after a failed [`Self::check`].
    pub(crate) fn connection(&mut self) -> &mut PgConnection {
        &mut self.conn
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

    /// One check of the lock's connection: `SELECT 1`, bounded by `timeout`
    /// (use [`CHECK_TIMEOUT`]). After an error the session is not to be used
    /// again.
    ///
    /// # Errors
    ///
    /// [`LockLost`]: the query failed or did not answer in time.
    pub async fn check(&mut self, timeout: Duration) -> Result<(), LockLost> {
        match tokio::time::timeout(timeout, sqlx::query("SELECT 1").execute(&mut self.conn)).await {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(e)) => Err(LockLost::Failed(e)),
            Err(_) => Err(LockLost::TimedOut),
        }
    }

    /// Check the lock's connection every `interval`, each check bounded by
    /// `timeout` (use [`CHECK_INTERVAL`] and [`CHECK_TIMEOUT`]). Returns only
    /// when a check fails.
    pub async fn watch(&mut self, interval: Duration, timeout: Duration) -> LockLost {
        loop {
            tokio::time::sleep(interval).await;
            if let Err(lost) = self.check(timeout).await {
                return lost;
            }
        }
    }

    /// Hand the lock to a [`Holder`] task that checks it every
    /// [`CHECK_INTERVAL`], each check bounded by [`CHECK_TIMEOUT`].
    pub fn hold(self) -> Holder {
        self.hold_with(CHECK_INTERVAL, CHECK_TIMEOUT)
    }

    /// [`Self::hold`] with the given poll interval and check timeout.
    pub fn hold_with(self, interval: Duration, timeout: Duration) -> Holder {
        let (cmd_tx, cmd_rx) = tokio::sync::mpsc::channel(1);
        let (lost_tx, lost_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(hold_task(self, interval, timeout, cmd_rx, lost_tx));
        Holder {
            cmd: cmd_tx,
            lost: Some(lost_rx),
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

/// The held instance lock, owned by a task that checks its session every
/// interval ([`InstanceLock::hold`]), so the session is never idle long
/// enough for the server to end it, whatever the owner of the holder is
/// doing meanwhile.
///
/// The first failed check ends the task and drops the session; it is
/// reported by [`Holder::lost`], or by the call that met it. Dropping the
/// holder ends the task and closes the session, which frees the lock.
#[derive(Debug)]
pub struct Holder {
    cmd: tokio::sync::mpsc::Sender<Command>,
    lost: Option<tokio::sync::oneshot::Receiver<LockLost>>,
}

/// A request to the holder task. Each is taken only between checks, so a
/// check in progress finishes first.
#[derive(Debug)]
enum Command {
    /// Check now and answer.
    Poll(tokio::sync::oneshot::Sender<Result<(), LockLost>>),
    /// Stop and hand the lock back.
    Take(tokio::sync::oneshot::Sender<InstanceLock>),
}

impl Holder {
    /// Resolves with the [`LockLost`] of the first failed periodic check.
    /// Cancel-safe: a `select!` may await it beside other work, and a later
    /// call picks up where a cancelled one left off. Once it has resolved
    /// it never resolves again.
    pub async fn lost(&mut self) -> LockLost {
        match self.lost.as_mut() {
            Some(rx) => {
                let lost = rx.await.unwrap_or(LockLost::Gone);
                self.lost = None;
                lost
            }
            None => std::future::pending().await,
        }
    }

    /// One check at once (after any check in progress).
    ///
    /// # Errors
    ///
    /// [`LockLost`]: this check failed, or an earlier one had.
    pub async fn poll_now(&mut self) -> Result<(), LockLost> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        if self.cmd.send(Command::Poll(tx)).await.is_err() {
            return Err(self.ended().await);
        }
        match rx.await {
            Ok(r) => r,
            Err(_) => Err(self.ended().await),
        }
    }

    /// Stop the task, once a check in progress has finished, and take the
    /// lock back.
    ///
    /// # Errors
    ///
    /// [`LockLost`]: a check had failed, so there is no lock to return.
    pub async fn take(mut self) -> Result<InstanceLock, LockLost> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        if self.cmd.send(Command::Take(tx)).await.is_err() {
            return Err(self.ended().await);
        }
        match rx.await {
            Ok(lock) => Ok(lock),
            Err(_) => Err(self.ended().await),
        }
    }

    /// Release the lock by closing its session.
    pub async fn release(self) {
        if let Ok(lock) = self.take().await {
            lock.release().await;
        }
    }

    /// The task has ended: the failure it reported, when no caller has seen
    /// it yet.
    async fn ended(&mut self) -> LockLost {
        match self.lost.take() {
            Some(rx) => rx.await.unwrap_or(LockLost::Gone),
            None => LockLost::Gone,
        }
    }
}

async fn hold_task(
    mut lock: InstanceLock,
    interval: Duration,
    timeout: Duration,
    mut cmd: tokio::sync::mpsc::Receiver<Command>,
    lost: tokio::sync::oneshot::Sender<LockLost>,
) {
    let mut next = tokio::time::Instant::now() + interval;
    loop {
        tokio::select! {
            biased;
            c = cmd.recv() => match c {
                Some(Command::Poll(reply)) => {
                    let r = lock.check(timeout).await;
                    next = tokio::time::Instant::now() + interval;
                    match r {
                        Ok(()) => {
                            let _ = reply.send(Ok(()));
                        }
                        Err(e) => {
                            tracing::warn!(event = "instance_lock_check_failed", error = %e);
                            let _ = reply.send(Err(e));
                            return;
                        }
                    }
                }
                Some(Command::Take(reply)) => {
                    // A caller that has gone drops the lock with the reply.
                    let _ = reply.send(lock);
                    return;
                }
                // The holder was dropped: the session closes with the lock.
                None => return,
            },
            () = tokio::time::sleep_until(next) => {
                if let Err(e) = lock.check(timeout).await {
                    let _ = lost.send(e);
                    return;
                }
                next = tokio::time::Instant::now() + interval;
            }
        }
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

    /// Whether a successor can take the lock within `within`.
    async fn successor_gets_it(url: &str, within: Duration) -> bool {
        match tokio::time::timeout(within, InstanceLock::acquire(url, FAST)).await {
            Ok(next) => {
                next.release().await;
                true
            }
            Err(_) => false,
        }
    }

    #[crate::testing::cairn_test(migrations = false)]
    async fn the_holder_keeps_a_session_alive_past_its_idle_timeout(pool: sqlx::PgPool) {
        let url = db_url(&pool).await;
        let mut lock = InstanceLock::acquire(&url, FAST).await;
        // A short idle timeout stands for the 20 s one: with no use for
        // 1 s the server would end the session and free the lock.
        sqlx::query("SET idle_session_timeout = '1s'")
            .execute(&mut lock.conn)
            .await
            .unwrap();
        let mut holder = lock.hold_with(Duration::from_millis(200), CHECK_TIMEOUT);
        tokio::time::sleep(Duration::from_millis(2500)).await;
        holder.poll_now().await.expect("the session is still alive");
        assert!(
            !successor_gets_it(&url, Duration::from_millis(600)).await,
            "the lock is still held"
        );
        let mut lock = holder.take().await.expect("the lock is handed back");
        lock.backend_pid()
            .await
            .expect("the handed-back session works");
        lock.hold().release().await;
        assert!(
            successor_gets_it(&url, Duration::from_secs(5)).await,
            "release frees the lock"
        );
    }

    #[crate::testing::cairn_test(migrations = false)]
    async fn the_holder_reports_a_killed_backend(pool: sqlx::PgPool) {
        let url = db_url(&pool).await;
        let mut lock = InstanceLock::acquire(&url, FAST).await;
        let pid = lock.backend_pid().await.unwrap();
        let mut holder = lock.hold_with(Duration::from_millis(50), CHECK_TIMEOUT);
        let _: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1)")
            .bind(pid)
            .fetch_one(&pool)
            .await
            .unwrap();
        let lost = tokio::time::timeout(Duration::from_secs(5), holder.lost())
            .await
            .expect("the holder notices within 5 s");
        assert!(matches!(lost, LockLost::Failed(_)), "{lost}");
        assert!(holder.poll_now().await.is_err(), "no lock after a loss");
        assert!(holder.take().await.is_err(), "nothing to hand back");
        assert!(successor_gets_it(&url, Duration::from_secs(5)).await);
    }

    #[crate::testing::cairn_test(migrations = false)]
    async fn a_failed_poll_now_is_reported(pool: sqlx::PgPool) {
        let url = db_url(&pool).await;
        let mut lock = InstanceLock::acquire(&url, FAST).await;
        let pid = lock.backend_pid().await.unwrap();
        // A long interval: only the explicit poll meets the failure.
        let mut holder = lock.hold_with(Duration::from_secs(3600), CHECK_TIMEOUT);
        let _: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1)")
            .bind(pid)
            .fetch_one(&pool)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(matches!(holder.poll_now().await, Err(LockLost::Failed(_))));
        let lost = tokio::time::timeout(Duration::from_secs(1), holder.lost())
            .await
            .expect("lost resolves once the task has ended");
        assert!(matches!(lost, LockLost::Gone), "{lost}");
    }

    #[crate::testing::cairn_test(migrations = false)]
    async fn try_acquire_tells_held_from_busy_from_unreachable(pool: sqlx::PgPool) {
        let url = db_url(&pool).await;
        let first = InstanceLock::try_acquire(&url)
            .await
            .expect("reachable")
            .expect("free");
        assert!(
            InstanceLock::try_acquire(&url)
                .await
                .expect("reachable")
                .is_none(),
            "busy while the first holds it"
        );
        first.release().await;
        let again = InstanceLock::try_acquire(&url).await.unwrap();
        assert!(again.is_some(), "free again after the release");
        again.unwrap().release().await;

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let down = format!("postgres://u:pw@127.0.0.1:{port}/x");
        let err = InstanceLock::try_acquire(&down).await.unwrap_err();
        assert!(!err.0.contains("pw"), "no credential in {err}");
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
