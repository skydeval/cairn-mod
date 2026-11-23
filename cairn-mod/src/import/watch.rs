//! The watch: from the moment the `SHARE` locks are granted until the
//! pre-commit check, a connection of its own reads the source every
//! interval, each reading its own autocommit statement:
//!
//! - **waiters**: lock requests not granted on any relation of the source
//!   schema (its tables, their indexes, their TOAST relations and those
//!   relations' indexes), in the source database, from a backend that is
//!   not the importer's. Any refuses at once, except an autovacuum worker's
//!   (an anti-wraparound run, which does not skip locked tables): it is
//!   logged and left waiting. A waiter whose backend type the role cannot
//!   see refuses as any other.
//! - **client backends** of the source database that are not the
//!   importer's. Any refuses. A row whose backend type the role may not see
//!   is not counted, only reported.
//!
//! Each reading also polls the instance lock's session
//! ([`InstanceLock::check`]), which the watch owns while it runs, so the
//! session never idles out. A reading that fails twice in a row refuses.
//!
//! **The watch carries out its own refusal**, without waiting on the
//! import task, which may be parked on a read that waits behind the very
//! waiter seen: it aborts the import task, ends each of the importer's
//! other source backends with `pg_terminate_backend` (so the source
//! transaction and every lock end, whatever the import task is doing), ends
//! the target data connection's backend when a target transaction is open,
//! and releases the instance lock. The lock session is checked before each
//! termination; a failed check turns the refusal into
//! `ImportInstanceLockLost`.
//!
//! **Stopping.** Before the pre-commit check the import task asks the watch
//! to stop ([`WatchCtl::stop`]); a reading in progress finishes first, and
//! if it refuses, the watch refuses instead of answering. Otherwise it
//! hands back the lock and its connection, for the holder and the
//! pre-commit check ([`reading`]).

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use sqlx::Executor;
use sqlx::postgres::PgConnection;
use tokio::sync::{mpsc, oneshot};
use tokio::task::AbortHandle;

use super::refusal::{Backend, Failure, Live, Refusal, Waiter};
use super::source::Conn;
use crate::db::CONNECT_TIMEOUT;
use crate::db::instance::{CHECK_TIMEOUT, InstanceLock, LockLost};

/// The default interval between readings.
pub const INTERVAL: Duration = Duration::from_secs(5);

/// The backends the importer owns, for the readings' exclusions and the
/// refusal's terminations.
#[derive(Debug, Default)]
pub struct Registry {
    inner: Mutex<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    source: Vec<i32>,
    /// Source connections being opened: their backends exist before their
    /// pids are known.
    connecting: usize,
    target: Option<i32>,
    target_tx_open: bool,
}

impl Registry {
    /// Add a source backend of the importer's (the main connection, a
    /// helper).
    pub fn add_source(&self, pid: i32) {
        self.lock().source.push(pid);
    }

    /// A source connection of the importer's is being opened. Until
    /// [`Self::connected`], a client backend that carries the run's
    /// `application_name` is taken to be it.
    pub fn connecting(&self) {
        self.lock().connecting += 1;
    }

    /// The connection [`Self::connecting`] announced is open with backend
    /// `pid`, or failed (`None`).
    pub fn connected(&self, pid: Option<i32>) {
        let mut g = self.lock();
        if let Some(p) = pid {
            g.source.push(p);
        }
        g.connecting = g.connecting.saturating_sub(1);
    }

    /// Leave out of a reading's waiters and client backends the importer's
    /// own: for both, the
    /// registered ones, read after the reading so a helper registered
    /// meanwhile counts, and, while a connection is being opened, one that
    /// carries the run's `application_name`. Read under one lock, so a
    /// backend seen in the reading is either registered by now or still
    /// connecting.
    pub fn discount_own(&self, r: &mut Reading, app_name: &str) {
        let g = self.lock();
        r.waiters.retain(|w| !g.source.contains(&w.pid));
        r.clients.retain(|b| {
            !(g.source.contains(&b.pid)
                || (g.connecting > 0 && b.application_name.as_deref() == Some(app_name)))
        });
    }

    /// The target data connection's backend.
    pub fn set_target(&self, pid: i32) {
        self.lock().target = Some(pid);
    }

    /// Whether a target transaction is open.
    pub fn set_target_tx_open(&self, open: bool) {
        self.lock().target_tx_open = open;
    }

    /// The importer's source backends.
    pub fn source(&self) -> Vec<i32> {
        self.lock().source.clone()
    }

    fn target_to_end(&self) -> Option<i32> {
        let g = self.lock();
        g.target.filter(|_| g.target_tx_open)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// One reading of the source.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reading {
    /// Waiters that refuse.
    pub waiters: Vec<Waiter>,
    /// Waiting autovacuum workers: logged, not refused.
    pub autovacuum: Vec<Waiter>,
    /// Client backends that are not the importer's.
    pub clients: Vec<Backend>,
    /// Rows whose backend type the role may not see: not counted.
    pub hidden: usize,
}

impl Reading {
    /// The refusal this reading makes, if any.
    pub fn refusal(&self) -> Option<Live> {
        if !self.waiters.is_empty() {
            Some(Live::Waiters(self.waiters.clone()))
        } else if !self.clients.is_empty() {
            Some(Live::ClientBackends(self.clients.clone()))
        } else {
            None
        }
    }
}

/// One reading on `conn` (a watch connection), for a source schema of OID
/// `schema_oid`, excluding the importer's backends `own`.
///
/// # Errors
///
/// A query failed or timed out.
pub async fn reading(
    conn: &mut PgConnection,
    schema_oid: i64,
    own: &[i32],
) -> Result<Reading, sqlx::Error> {
    let waiting: Vec<(i32, String, String, Option<String>)> = sqlx::query_as(
        "WITH rels AS (
             SELECT c.oid FROM pg_class c WHERE c.relnamespace = $1::oid
             UNION
             SELECT c.reltoastrelid FROM pg_class c
              WHERE c.relnamespace = $1::oid AND c.reltoastrelid <> 0
             UNION
             SELECT i.indexrelid FROM pg_index i
               JOIN pg_class c ON i.indrelid = c.reltoastrelid
              WHERE c.relnamespace = $1::oid AND c.reltoastrelid <> 0
         )
         SELECT l.pid, l.mode, coalesce(r.relname::text, l.relation::text), a.backend_type
         FROM pg_locks l
         LEFT JOIN pg_class r ON r.oid = l.relation
         LEFT JOIN pg_stat_activity a ON a.pid = l.pid
         WHERE NOT l.granted AND l.locktype = 'relation'
           AND l.database = (SELECT oid FROM pg_database WHERE datname = current_database())
           AND l.relation IN (SELECT oid FROM rels)
           AND NOT (l.pid = ANY($2))
         ORDER BY l.pid",
    )
    .bind(schema_oid)
    .bind(own)
    .fetch_all(&mut *conn)
    .await?;
    let mut r = Reading::default();
    for (pid, mode, relation, backend_type) in waiting {
        let w = Waiter {
            pid,
            relation,
            mode,
            backend_type,
        };
        if w.backend_type.as_deref() == Some("autovacuum worker") {
            r.autovacuum.push(w);
        } else {
            r.waiters.push(w);
        }
    }
    type Row = (
        i32,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    );
    let sessions: Vec<Row> = sqlx::query_as(
        "SELECT pid, usename::text, application_name, host(client_addr), state,
                backend_start::text, left(query, 200), backend_type
         FROM pg_stat_activity
         WHERE datname = current_database() AND NOT (pid = ANY($1))
         ORDER BY pid",
    )
    .bind(own)
    .fetch_all(&mut *conn)
    .await?;
    for (pid, usename, application_name, client_addr, state, backend_start, query, backend_type) in
        sessions
    {
        match backend_type.as_deref() {
            Some("client backend") => r.clients.push(Backend {
                pid,
                usename,
                application_name,
                client_addr,
                state,
                backend_start,
                query,
                backend_type,
            }),
            None => r.hidden += 1,
            Some(_) => {}
        }
    }
    Ok(r)
}

/// What the watch hands back when it stops.
#[derive(Debug)]
pub struct Handback {
    /// The instance lock, for the holder.
    pub lock: InstanceLock,
    /// The watch connection, for the pre-commit check.
    pub conn: Conn,
}

/// How the watch ended.
#[derive(Debug)]
pub enum End {
    /// It was asked to stop and handed the lock back.
    Stopped,
    /// It refused, and carried the refusal out.
    Refused(Failure),
}

/// The handle to ask the watch to stop.
#[derive(Debug, Clone)]
pub struct WatchCtl {
    tx: mpsc::Sender<oneshot::Sender<Handback>>,
}

impl WatchCtl {
    /// Ask the watch to stop. `None` when it refused instead (or had
    /// already ended).
    pub async fn stop(&self) -> Option<Handback> {
        let (tx, rx) = oneshot::channel();
        self.tx.send(tx).await.ok()?;
        rx.await.ok()
    }
}

/// The watch, before it starts.
#[derive(Debug)]
pub struct Watch {
    /// Its source connection.
    pub conn: Conn,
    /// The instance lock, which it owns while it runs.
    pub lock: InstanceLock,
    /// The source schema's OID.
    pub schema_oid: i64,
    /// The importer's backends.
    pub registry: Arc<Registry>,
    /// The target URL, for a new connection when the lock's is lost.
    pub target_url: String,
    /// The interval between readings.
    pub interval: Duration,
    /// The run's `application_name`, which a helper still connecting
    /// carries before its pid is registered.
    pub app_name: String,
}

impl Watch {
    /// Start the watch beside the import task `task`.
    pub fn start(self, task: AbortHandle) -> (WatchCtl, tokio::task::JoinHandle<End>) {
        let (tx, rx) = mpsc::channel(1);
        let handle = tokio::spawn(self.run(task, rx));
        (WatchCtl { tx }, handle)
    }

    fn own(&self) -> Vec<i32> {
        let mut own = self.registry.source();
        own.push(self.conn.pid);
        own
    }

    async fn run(
        mut self,
        task: AbortHandle,
        mut stop: mpsc::Receiver<oneshot::Sender<Handback>>,
    ) -> End {
        let mut failed = 0u32;
        let mut next = tokio::time::Instant::now();
        loop {
            tokio::select! {
                biased;
                req = stop.recv() => {
                    let Some(reply) = req else {
                        // Every handle is gone: nothing can ask for the
                        // lock back, so give it up.
                        self.lock.release().await;
                        return End::Stopped;
                    };
                    let handback = Handback { lock: self.lock, conn: self.conn };
                    if let Err(back) = reply.send(handback) {
                        back.lock.release().await;
                    }
                    return End::Stopped;
                }
                () = tokio::time::sleep_until(next) => {
                    next = tokio::time::Instant::now() + self.interval;
                    if let Err(lost) = self.lock.check(CHECK_TIMEOUT).await {
                        return self.refuse(task, Refusal::InstanceLockLost(lost), true).await;
                    }
                    let own = self.own();
                    match reading(&mut self.conn.conn, self.schema_oid, &own).await {
                        Ok(mut r) => {
                            failed = 0;
                            self.registry.discount_own(&mut r, &self.app_name);
                            for w in &r.autovacuum {
                                tracing::warn!(event = "import_autovacuum_waits", pid = w.pid, relation = %w.relation, mode = %w.mode);
                            }
                            if let Some(live) = r.refusal() {
                                return self.refuse(task, Refusal::SourceLive(live), false).await;
                            }
                        }
                        Err(e) => {
                            failed += 1;
                            tracing::warn!(event = "import_watch_reading_failed", error = %crate::db::describe_connect_error(&e), failed);
                            if failed >= 2 {
                                return self.refuse(task, Refusal::SourceLive(Live::WatchFailed), false).await;
                            }
                        }
                    }
                }
            }
        }
    }

    /// Carry out a refusal: abort the import task, end the importer's
    /// other source backends and an open target transaction, release the
    /// lock. `lost` says the lock's session has already failed.
    async fn refuse(mut self, task: AbortHandle, refusal: Refusal, lost: bool) -> End {
        tracing::error!(event = "import_watch_refused", refusal = refusal.name(), detail = %refusal);
        task.abort();
        let mut lock = if lost {
            drop(self.lock);
            None
        } else {
            Some(self.lock)
        };
        let mut lost_now: Option<LockLost> = None;
        let mut notes = Vec::new();
        let version = self.conn.server_version;
        for pid in self.registry.source() {
            check_before(&mut lock, &mut lost_now).await;
            match terminate(&mut self.conn.conn, pid, version).await {
                Ok(true) => {}
                Ok(false) => notes.push(format!(
                    "the importer's source backend {pid} was still present after its termination"
                )),
                Err(e) => notes.push(format!(
                    "ending the importer's source backend {pid} failed: {}",
                    crate::db::describe_connect_error(&e)
                )),
            }
        }
        if let Some(pid) = self.registry.target_to_end() {
            check_before(&mut lock, &mut lost_now).await;
            let ended = match lock.as_mut() {
                Some(l) => terminate(l.connection(), pid, version).await,
                None => match fresh_target(&self.target_url).await {
                    Some(mut c) => {
                        let r = terminate(&mut c, pid, version).await;
                        drop(c);
                        r
                    }
                    None => {
                        notes.push(
                            "no new target connection could be made to end the target transaction; its dropped connection never commits, so the server rolls it back".to_owned(),
                        );
                        Ok(true)
                    }
                },
            };
            if let Err(e) = ended {
                notes.push(format!(
                    "ending the target transaction's backend failed: {}",
                    crate::db::describe_connect_error(&e)
                ));
            }
        }
        if let Some(l) = lock {
            l.release().await;
        }
        let refusal = match lost_now {
            Some(l) if !lost => Refusal::InstanceLockLost(l),
            _ => refusal,
        };
        for n in &notes {
            tracing::warn!(event = "import_cleanup_note", note = %n);
        }
        End::Refused(Failure { refusal, notes })
    }
}

/// Check the lock's session before a termination, so it never idles out;
/// a failed check gives the lock up and records the loss.
async fn check_before(lock: &mut Option<InstanceLock>, lost: &mut Option<LockLost>) {
    if let Some(l) = lock.as_mut()
        && let Err(e) = l.check(CHECK_TIMEOUT).await
    {
        tracing::error!(event = "instance_lock_check_failed", error = %e);
        *lock = None;
        *lost = Some(e);
    }
}

/// A plain target connection within [`CONNECT_TIMEOUT`].
async fn fresh_target(url: &str) -> Option<PgConnection> {
    use sqlx::ConnectOptions;
    use std::str::FromStr;
    let opts = sqlx::postgres::PgConnectOptions::from_str(url).ok()?;
    tokio::time::timeout(CONNECT_TIMEOUT, opts.connect())
        .await
        .ok()?
        .ok()
}

/// End backend `pid` from `conn` and wait until it has gone: on PostgreSQL
/// 14 and later `pg_terminate_backend(pid, 5000)` in a transaction of its
/// own with a 15 s statement timeout; before, the signal and then a poll of
/// `pg_stat_activity` every 100 ms for up to 5 s. `Ok(false)`: it was still
/// present.
///
/// # Errors
///
/// A statement failed.
pub async fn terminate(
    conn: &mut PgConnection,
    pid: i32,
    server_version: i32,
) -> Result<bool, sqlx::Error> {
    if server_version >= 140_000 {
        (&mut *conn).execute("BEGIN").await?;
        let mut r = (&mut *conn)
            .execute("SET LOCAL statement_timeout = '15s'")
            .await
            .map(|_| false);
        if r.is_ok() {
            r = sqlx::query_scalar("SELECT pg_terminate_backend($1, 5000)")
                .bind(pid)
                .fetch_one(&mut *conn)
                .await;
        }
        let end = if r.is_ok() { "COMMIT" } else { "ROLLBACK" };
        let _ = (&mut *conn).execute(end).await;
        r?;
    } else {
        let _: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1)")
            .bind(pid)
            .fetch_one(&mut *conn)
            .await?;
    }
    for _ in 0..50 {
        let present: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid = $1)")
                .bind(pid)
                .fetch_one(&mut *conn)
                .await?;
        if !present {
            return Ok(true);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn waiter(pid: i32, backend_type: Option<&str>) -> Waiter {
        Waiter {
            pid,
            relation: "label".to_owned(),
            mode: "ShareUpdateExclusiveLock".to_owned(),
            backend_type: backend_type.map(str::to_owned),
        }
    }

    fn client(pid: i32, app: &str) -> Backend {
        Backend {
            pid,
            usename: None,
            application_name: Some(app.to_owned()),
            client_addr: None,
            state: None,
            backend_start: None,
            query: None,
            backend_type: Some("client backend".to_owned()),
        }
    }

    /// A helper still connecting carries the run's name before its pid is
    /// registered, and is not counted; once nothing is connecting, only a
    /// registered pid is the importer's, whatever name a session carries.
    #[test]
    fn a_helper_still_connecting_is_not_another_session() {
        let reg = Registry::default();
        let reading = || Reading {
            clients: vec![client(10, "cairn-import-x"), client(11, "psql")],
            waiters: vec![waiter(10, Some("client backend"))],
            ..Reading::default()
        };
        reg.connecting();
        let mut r = reading();
        reg.discount_own(&mut r, "cairn-import-x");
        assert_eq!(r.clients.iter().map(|b| b.pid).collect::<Vec<_>>(), [11]);
        assert_eq!(r.waiters.len(), 1, "an unregistered waiter still counts");

        reg.connected(Some(10));
        let mut r = reading();
        reg.discount_own(&mut r, "cairn-import-x");
        assert_eq!(r.clients.iter().map(|b| b.pid).collect::<Vec<_>>(), [11]);
        assert!(r.waiters.is_empty(), "registered meanwhile");

        let mut r = Reading {
            clients: vec![client(12, "cairn-import-x")],
            ..Reading::default()
        };
        reg.discount_own(&mut r, "cairn-import-x");
        assert_eq!(
            r.clients.len(),
            1,
            "the name alone, with nothing connecting"
        );
    }

    /// A waiting autovacuum worker (an anti-wraparound run) is left
    /// waiting; one whose backend type the role cannot see refuses, and
    /// the refusal says what it may be.
    #[test]
    fn an_autovacuum_waiter_is_logged_and_a_hidden_one_refuses() {
        let r = Reading {
            autovacuum: vec![waiter(7, Some("autovacuum worker"))],
            hidden: 2,
            ..Reading::default()
        };
        assert_eq!(r.refusal(), None);

        let r = Reading {
            waiters: vec![waiter(8, None)],
            ..Reading::default()
        };
        let live = r.refusal().expect("refused");
        assert!(matches!(&live, Live::Waiters(w) if w[0].pid == 8));
        assert!(live.to_string().contains("anti-wraparound"), "{live}");

        let r = Reading {
            waiters: vec![waiter(9, Some("client backend"))],
            ..Reading::default()
        };
        assert!(!r.refusal().unwrap().to_string().contains("anti-wraparound"));
    }
}
