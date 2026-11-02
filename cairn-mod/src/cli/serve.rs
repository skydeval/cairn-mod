//! `cairn serve`: harden the process, take the instance lock,
//! then bind and serve until a shutdown signal or a lost lock.
//!
//! Order at startup:
//!
//! 1. [`crate::process::harden`]: no core dumps, crash handlers on alternate
//!    stacks;
//! 2. the config and the signing key file (exit 78
//!    unless mode 0600 and owned by the effective UID,);
//! 3. the instance lock, waited for without exiting;
//! 4. the database pool, then the listener: nothing is bound before the
//!    lock is held.
//!
//! While serving, the lock connection is checked every 5 s; a failed check
//! exits 70. SIGTERM or SIGINT shuts down gracefully (exit 0).

use std::future::{Future, IntoFuture};
use std::net::SocketAddr;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use crate::auth::key::SigningKey;
use crate::config::Loaded;
use crate::db::instance::{self, InstanceLock};
use crate::error::exit;
use crate::telemetry::Metrics;
use crate::{db, process};

/// The default listen address of `cairn serve`.
pub const DEFAULT_LISTEN: &str = "0.0.0.0:8080";

/// Exit code for a startup failure that is neither a config nor a database
/// condition (hardening failed, the address cannot be bound).
pub const STARTUP_FAILED: u8 = 1;

/// Run `cairn serve`.
pub fn run(config_path: &Path, listen: SocketAddr) -> ExitCode {
    if let Err(e) = process::harden() {
        tracing::error!(event = "hardening_failed", error = %e);
        eprintln!("cairn serve: {e}");
        return ExitCode::from(STARTUP_FAILED);
    }
    let loaded = match super::load_config(config_path) {
        Ok(l) => l,
        Err(code) => return code,
    };
    let key = match load_signing_key(&loaded) {
        Ok(k) => Arc::new(k),
        Err(code) => return code,
    };
    process::runtime().block_on(async move {
        let metrics = match Metrics::install() {
            Ok(m) => m,
            Err(e) => {
                tracing::error!(event = "metrics_install_failed", error = %e);
                return ExitCode::from(STARTUP_FAILED);
            }
        };
        serve_until(&loaded, key, listen, metrics, shutdown_signal()).await
    })
}

/// Load `[service] signing_key_path`, or the exit-78 answer: a key
/// file with the wrong mode or owner, or unusable contents, refuses the
/// start.
pub fn load_signing_key(loaded: &Loaded) -> Result<SigningKey, ExitCode> {
    SigningKey::load(&loaded.config.service.signing_key_path).map_err(|e| {
        tracing::error!(event = "signing_key_refused", error = %e);
        eprintln!("cairn serve: {e}");
        ExitCode::from(exit::CONFIG)
    })
}

/// SIGTERM or SIGINT.
async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = match signal(SignalKind::terminate()) {
        Ok(s) => s,
        Err(_) => {
            let _ = tokio::signal::ctrl_c().await;
            return;
        }
    };
    tokio::select! {
        _ = term.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
    tracing::info!(event = "shutdown_requested");
}

/// The serving part of `cairn serve`, after hardening and config: wait for
/// the instance lock, connect, bind `listen`, and serve until `shutdown`
/// completes (exit 0) or the lock connection fails its check (exit 70).
pub async fn serve_until(
    loaded: &Loaded,
    key: Arc<SigningKey>,
    listen: SocketAddr,
    metrics: Metrics,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> ExitCode {
    let url = &loaded.config.database.url.0;
    let mut lock = InstanceLock::acquire(url, instance::RETRY).await;

    // Held for the handlers later issues add; connecting after the lock
    // keeps a waiting process from opening a pool it cannot use.
    let _pool = match db::connect(url).await {
        Ok(p) => p,
        Err(e) => {
            tracing::error!(event = "database_unreachable", error = %db::describe_connect_error(&e));
            return ExitCode::from(exit::DATABASE);
        }
    };

    let listener = match tokio::net::TcpListener::bind(listen).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(event = "bind_failed", addr = %listen, error = %e.kind());
            return ExitCode::from(STARTUP_FAILED);
        }
    };
    tracing::info!(event = "serving", addr = %listen, label_key = %key.did_key());

    let app = metrics.router();
    let server = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .into_future();

    let outcome = tokio::select! {
        r = server => Ok(r),
        lost = lock.watch(instance::CHECK_INTERVAL, instance::CHECK_TIMEOUT) => Err(lost),
    };
    match outcome {
        Ok(Ok(())) => {
            lock.release().await;
            tracing::info!(event = "stopped");
            ExitCode::SUCCESS
        }
        Ok(Err(e)) => {
            tracing::error!(event = "server_failed", error = %e.kind());
            ExitCode::from(STARTUP_FAILED)
        }
        Err(lost) => {
            tracing::error!(event = "instance_lock_lost", error = %lost);
            ExitCode::from(exit::DATABASE)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::db::locks::INSTANCE_CLASS;
    use crate::testing::{config_with, db_url};

    fn test_key() -> Arc<SigningKey> {
        Arc::new(SigningKey::from_bytes([0x42; 32]))
    }

    #[test]
    fn the_start_is_refused_unless_the_key_file_is_0600_and_ours() {
        use std::os::unix::fs::PermissionsExt;
        let good = crate::testing::key_file();
        let loaded = config_with("postgres://u@h/d", good.to_str().unwrap(), "");
        let key = load_signing_key(&loaded).expect("a 0600 key file loads");
        assert_eq!(
            key.did_key(),
            "did:key:zQ3shwPCvpBTKrDwtwYtJfrBD1nCBHbwwp4PRtyhDGA98s3oN"
        );

        std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(load_signing_key(&loaded).unwrap_err(), ExitCode::from(78));

        let missing = config_with("postgres://u@h/d", "/nonexistent/label.key", "");
        assert_eq!(load_signing_key(&missing).unwrap_err(), ExitCode::from(78));
    }

    fn free_addr() -> SocketAddr {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    }

    async fn listening(addr: SocketAddr) -> bool {
        tokio::net::TcpStream::connect(addr).await.is_ok()
    }

    async fn holder_pid(pool: &sqlx::PgPool) -> Option<i32> {
        sqlx::query_scalar(
            // pg_locks is cluster-wide; other tests' databases hold their own
            // instance locks.
            "SELECT pid FROM pg_locks
             WHERE locktype = 'advisory' AND granted AND classid = $1::oid
               AND database = (SELECT oid FROM pg_database WHERE datname = current_database())",
        )
        .bind(i64::from(INSTANCE_CLASS))
        .fetch_optional(pool)
        .await
        .unwrap()
    }

    #[sqlx::test(migrations = false)]
    async fn waits_for_the_lock_before_binding_then_serves_and_stops(pool: sqlx::PgPool) {
        let url = db_url(&pool).await;
        let loaded = config_with(&url, "/k", "");
        let other = InstanceLock::acquire(&url, Duration::from_millis(100)).await;

        let addr = free_addr();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let (_rec, metrics) = Metrics::unregistered();
        let task = tokio::spawn(async move {
            serve_until(&loaded, test_key(), addr, metrics, async {
                let _ = stop_rx.await;
            })
            .await
        });

        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(
            !listening(addr).await,
            "nothing is bound while another holds the lock"
        );
        assert!(!task.is_finished(), "it waits, it does not exit");

        other.release().await;
        let mut up = false;
        for _ in 0..80 {
            if listening(addr).await {
                up = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(up, "serves once the lock is free");
        let resp = reqwest::get(format!("http://{addr}/metrics"))
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);

        stop_tx.send(()).unwrap();
        let code = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(code, ExitCode::SUCCESS);
        let mut released = false;
        for _ in 0..50 {
            if holder_pid(&pool).await.is_none() {
                released = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(released, "the lock is released on stop");
    }

    #[sqlx::test(migrations = false)]
    async fn a_killed_lock_backend_exits_70_within_10_s(pool: sqlx::PgPool) {
        let url = db_url(&pool).await;
        let loaded = config_with(&url, "/k", "");
        let addr = free_addr();
        let (_rec, metrics) = Metrics::unregistered();
        let task = tokio::spawn(async move {
            serve_until(&loaded, test_key(), addr, metrics, std::future::pending()).await
        });
        let mut pid = None;
        for _ in 0..50 {
            pid = holder_pid(&pool).await;
            if pid.is_some() && listening(addr).await {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let pid = pid.expect("serve took the lock");
        let _: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1)")
            .bind(pid)
            .fetch_one(&pool)
            .await
            .unwrap();
        let code = tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("exits within 10 s")
            .unwrap();
        assert_eq!(code, ExitCode::from(70));
    }
}
