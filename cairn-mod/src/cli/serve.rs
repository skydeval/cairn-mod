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
//! 4. the database pool;
//! 5. the scope watcher's startup read (E1 within 10 s, else the persisted
//!    scope, else unscoped,) and the E5 instance clock from
//!    `service_state`;
//! 6. the listener: nothing is bound before the lock is held and the mode
//!    is known.
//!
//! While serving, the scope watcher reads E1 every 60 s (10 s after a
//! failure), the E5 probe runs every 60 s while the instance clock is set,
//! the relay log reads each `[relays] urls` relay, and the lock
//! connection is checked every 5 s; a failed check exits 70.
//! SIGTERM or SIGINT shuts down gracefully (exit 0).

use std::future::{Future, IntoFuture};
use std::net::SocketAddr;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use crate::auth::key::SigningKey;
use crate::auth::outbound::ServiceSigner;
use crate::auth::service::ServiceAuth;
use crate::clients::did::DidResolver;
use crate::clients::http::{FetchPolicy, HttpClient};
use crate::clients::pds::PdsClient;
use crate::clients::prism::e1::E1Client;
use crate::clients::prism::e5::E5Client;
use crate::clients::prism::{CallClass, PrismClient};
use crate::clock::SystemClock;
use crate::config::Loaded;
use crate::db::instance::{self, InstanceLock};
use crate::error::exit;
use crate::model::labels::sequencer::Sequencer;
use crate::model::scope::{MembershipSource, ScopeWatcher};
use crate::model::snapshot::chain::IndexSource;
use crate::model::snapshot::e5::{InstanceClock, run_probe};
use crate::relay::TrackedSet;
use crate::relay::followup::AnyOutboxRow;
use crate::telemetry::Metrics;
use crate::ui::UiState;
use crate::ui::oauth::{Client, EcKey, Flows};
use crate::ui::status::StatusSources;
use crate::xrpc::AppState;
use crate::{db, process, relay, ui, xrpc};

/// The upstreams `cairn serve` starts its background readers with.
#[derive(Debug)]
pub struct Upstreams<M, I> {
    /// E1, for the scope watcher.
    pub e1: Arc<M>,
    /// E5 versions with the probe's (exempt) call class.
    pub e5_probe: Arc<I>,
    /// The prism base client, for the UI header's endpoint-mismatch flag.
    pub prism: Option<Arc<PrismClient>>,
}

/// The hardened client every upstream call of `serve` goes through:
/// [`FetchPolicy::STRICT`]. In a build with the `stubs` feature and
/// `[dev] stub_origins` set, it also admits plain http to those loopback
/// origins, and only to them. A build without the
/// feature has no other client.
#[cfg_attr(not(feature = "stubs"), allow(unused_variables))]
pub fn upstream_http(loaded: &Loaded) -> HttpClient {
    #[cfg(feature = "stubs")]
    if !loaded.config.dev.stub_origins.is_empty() {
        return HttpClient::with_stub_origins(Arc::new(loaded.config.dev.stub_origins.clone()));
    }
    HttpClient::new()
}

/// The DID resolver over `http`: the public PLC directory, or `[dev]
/// plc_url` in a `stubs` build.
#[cfg_attr(not(feature = "stubs"), allow(unused_variables))]
pub fn upstream_resolver(loaded: &Loaded, http: HttpClient) -> DidResolver {
    #[cfg(feature = "stubs")]
    if let Some(plc) = &loaded.config.dev.plc_url
        && let Ok(plc) = url::Url::parse(plc.as_str())
    {
        return DidResolver::with(http, plc, Arc::new(SystemClock));
    }
    DidResolver::new(http)
}

/// Each relay's connect policy: [`FetchPolicy::STRICT`], or, in a `stubs`
/// build, loopback ws for a relay at a configured `ws://` stub origin.
#[cfg(feature = "stubs")]
fn relay_policy(loaded: &Loaded) -> impl Fn(&crate::config::NormalizedUrl) -> FetchPolicy + '_ {
    |relay| loaded.config.dev.stub_origins.relay_policy(relay)
}

/// Each relay's connect policy: always [`FetchPolicy::STRICT`].
#[cfg(not(feature = "stubs"))]
fn relay_policy(_: &Loaded) -> impl Fn(&crate::config::NormalizedUrl) -> FetchPolicy {
    |_| FetchPolicy::STRICT
}

/// Say loudly at startup that a stub run's relaxation is on.
#[cfg_attr(not(feature = "stubs"), allow(unused_variables))]
fn warn_if_relaxed(loaded: &Loaded) {
    #[cfg(feature = "stubs")]
    if !loaded.config.dev.stub_origins.is_empty() {
        let origins: Vec<String> = loaded
            .config
            .dev
            .stub_origins
            .iter()
            .map(ToString::to_string)
            .collect();
        tracing::warn!(
            event = "stub_origins_admitted",
            origins = %origins.join(" "),
            plc = loaded.config.dev.plc_url.as_ref().map(|u| u.as_str()),
            "a stubs build with [dev] stub_origins: plain http and ws to these loopback origins are allowed; never run this against real data"
        );
    }
}

/// The production upstreams: the prism clients over the hardened client,
/// signing as the service with the label key.
pub fn prism_upstreams(loaded: &Loaded, key: Arc<SigningKey>) -> Upstreams<E1Client, E5Client> {
    let http = upstream_http(loaded);
    let resolver = upstream_resolver(loaded, http.clone());
    let signer = ServiceSigner::new(
        loaded.config.service.did.as_str(),
        key,
        Arc::new(SystemClock),
    );
    let prism = Arc::new(PrismClient::new(
        http,
        resolver,
        signer,
        loaded.config.prism.did.as_str(),
        loaded.config.prism.url.clone(),
    ));
    Upstreams {
        e1: Arc::new(E1Client::new(prism.clone())),
        e5_probe: Arc::new(E5Client::new(prism.clone(), CallClass::Exempt)),
        prism: Some(prism),
    }
}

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

/// The serving part of `cairn serve`, after hardening and config, with the
/// production upstreams ([`prism_upstreams`]).
pub async fn serve_until(
    loaded: &Loaded,
    key: Arc<SigningKey>,
    listen: SocketAddr,
    metrics: Metrics,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> ExitCode {
    let upstreams = prism_upstreams(loaded, key.clone());
    serve_with(loaded, key, listen, metrics, upstreams, shutdown).await
}

/// Wait for the instance lock, connect, start the scope watcher and the E5
/// probe, bind `listen`, and serve until `shutdown` completes (exit 0) or
/// the lock connection fails its check (exit 70).
pub async fn serve_with<M, I>(
    loaded: &Loaded,
    key: Arc<SigningKey>,
    listen: SocketAddr,
    metrics: Metrics,
    upstreams: Upstreams<M, I>,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> ExitCode
where
    M: MembershipSource + 'static,
    I: IndexSource + 'static,
{
    // The UI's OAuth client key: the same file rules as the signing key
    //; a refused file is a configuration error.
    let oauth_key = match EcKey::load(&loaded.config.ui.oauth_key_path) {
        Ok(k) => k,
        Err(e) => {
            tracing::error!(event = "oauth_key_refused", error = %e);
            eprintln!("cairn serve: [ui] oauth_key_path: {e}");
            return ExitCode::from(exit::CONFIG);
        }
    };

    warn_if_relaxed(loaded);
    let url = &loaded.config.database.url.0;
    let mut lock = InstanceLock::acquire(url, instance::RETRY).await;

    // Connecting after the lock keeps a waiting process from opening a pool
    // it cannot use.
    let pool = match db::connect(url).await {
        Ok(p) => p,
        Err(e) => {
            tracing::error!(event = "database_unreachable", error = %db::describe_connect_error(&e));
            return ExitCode::from(exit::DATABASE);
        }
    };

    // The mode before anything is served; only the watcher changes it.
    let (mut watcher, scope) =
        ScopeWatcher::new(pool.clone(), upstreams.e1, loaded.config.service.mode);
    watcher.startup().await;
    let watcher_task = tokio::spawn(watcher.run());

    // The E5 instance clock survives restarts; the probe clears it.
    let e5_clock = match InstanceClock::load(&pool).await {
        Ok(c) => Arc::new(c),
        Err(e) => {
            tracing::error!(event = "database_unreachable", error = %crate::error::Error::from(e));
            watcher_task.abort();
            return ExitCode::from(exit::DATABASE);
        }
    };
    let probe_task = tokio::spawn(run_probe(
        pool.clone(),
        e5_clock,
        upstreams.e5_probe,
        loaded.config.service.did.as_str().to_owned(),
        loaded.config.snapshot.e5_absent,
    ));
    // The relay log: one consumer per `[relays] urls` entry.
    let tracked = TrackedSet::new();
    let (relay_status, relay_tasks) = relay::start(
        &pool,
        &loaded.config.relays.urls,
        relay_policy(loaded),
        &tracked,
    )
    .await;
    let mut background = vec![watcher_task, probe_task];
    background.extend(relay_tasks);
    if !loaded.config.relays.urls.is_empty() {
        // Missing-rev deadlines, gap serving and follow-up reads at the
        // author's PDS. The own-takedown check is the interim superset until
        // the shared predicate lands.
        let http = upstream_http(loaded);
        let clock = Arc::new(SystemClock);
        let signer = ServiceSigner::new(
            loaded.config.service.did.as_str(),
            key.clone(),
            clock.clone(),
        );
        background.push(relay::start_worker(
            pool.clone(),
            upstream_resolver(loaded, http.clone()),
            PdsClient::new(http, signer, clock),
            AnyOutboxRow,
        ));
    }
    let stop_background = || background.iter().for_each(tokio::task::JoinHandle::abort);

    // The XRPC surface: label fan-out and inbound service auth.
    let sequencer = match Sequencer::start(pool.clone()).await {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(event = "database_unreachable", error = %crate::error::Error::from(e));
            stop_background();
            return ExitCode::from(exit::DATABASE);
        }
    };
    let state = AppState {
        pool: pool.clone(),
        config: Arc::new(loaded.config.clone()),
        key: key.clone(),
        auth: Arc::new(ServiceAuth::new(
            loaded.config.service.did.as_str(),
            upstream_resolver(loaded, upstream_http(loaded)),
            Arc::new(SystemClock),
        )),
        sequencer,
    };

    let listener = match tokio::net::TcpListener::bind(listen).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(event = "bind_failed", addr = %listen, error = %e.kind());
            stop_background();
            return ExitCode::from(STARTUP_FAILED);
        }
    };
    tracing::info!(event = "serving", addr = %listen, label_key = %key.did_key());

    let ui_http = upstream_http(loaded);
    let ui_state = UiState {
        pool: pool.clone(),
        flows: Flows::new(
            Arc::new(Client::new(&loaded.config, oauth_key)),
            ui_http.clone(),
            upstream_resolver(loaded, ui_http),
        ),
        status: StatusSources {
            scope,
            prism: upstreams.prism,
            relays: relay_status,
            started: tokio::time::Instant::now(),
        },
        reasons: Arc::new(
            crate::model::reasons::ReasonList::load(loaded.config.reports.reasons_file.as_deref())
                .unwrap_or_else(|e| {
                    // The list only fills the UI's reason filters; reports are
                    // checked where they are taken.
                    tracing::warn!(event = "ui_reasons_unavailable", error = %e);
                    crate::model::reasons::ReasonList::default_list()
                }),
        ),
        service_did: loaded.config.service.did.as_str().to_owned(),
    };
    let app = metrics
        .router()
        .merge(xrpc::router(state))
        .merge(ui::router(ui_state));
    let server = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .into_future();

    let outcome = tokio::select! {
        r = server => Ok(r),
        lost = lock.watch(instance::CHECK_INTERVAL, instance::CHECK_TIMEOUT) => Err(lost),
    };
    stop_background();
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

    use std::collections::HashMap;

    use crate::config::Mode;
    use crate::model::scope::{E1Caller, E1Failed, Memberships};
    use crate::model::snapshot::chain::IndexAnswer;

    /// Tests never connect to the public relays.
    const NO_RELAYS: &str = "[relays]\nurls = []";

    fn test_key() -> Arc<SigningKey> {
        Arc::new(SigningKey::from_bytes([0x42; 32]))
    }

    /// E1 answering one scope, after a delay.
    #[derive(Debug)]
    struct FakeE1(Mode, Duration);

    impl MembershipSource for FakeE1 {
        async fn memberships(
            &self,
            _dids: &[String],
            _caller: E1Caller,
        ) -> Result<Memberships, E1Failed> {
            tokio::time::sleep(self.1).await;
            Ok(Memberships {
                scope: self.0,
                statuses: HashMap::new(),
            })
        }
    }

    #[derive(Debug)]
    struct NoIndex;

    impl IndexSource for NoIndex {
        async fn get_record_versions(&self, _uri: &str) -> IndexAnswer {
            IndexAnswer::NotFound { degraded: false }
        }
    }

    fn fakes() -> Upstreams<FakeE1, NoIndex> {
        Upstreams {
            e1: Arc::new(FakeE1(Mode::Community, Duration::ZERO)),
            e5_probe: Arc::new(NoIndex),
            prism: None,
        }
    }

    #[sqlx::test]
    async fn the_scope_is_read_and_persisted_before_the_listener_binds(pool: sqlx::PgPool) {
        let url = db_url(&pool).await;
        let oauth = crate::testing::key_file();
        let loaded =
            crate::testing::config_with_oauth(&url, "/k", oauth.to_str().unwrap(), NO_RELAYS);
        let addr = free_addr();
        let (_rec, metrics) = Metrics::unregistered();
        let upstreams = Upstreams {
            e1: Arc::new(FakeE1(Mode::Community, Duration::from_millis(800))),
            e5_probe: Arc::new(NoIndex),
            prism: None,
        };
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            serve_with(&loaded, test_key(), addr, metrics, upstreams, async {
                let _ = stop_rx.await;
            })
            .await
        });
        let mut up = false;
        for _ in 0..100 {
            if listening(addr).await {
                up = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(up, "serves");
        // The moment the listener answers, the startup read has completed.
        let scope: Option<serde_json::Value> =
            sqlx::query_scalar("SELECT value FROM service_state WHERE key = 'observed_scope'")
                .fetch_optional(&pool)
                .await
                .unwrap();
        assert_eq!(scope.unwrap()["scope"], "community");
        stop_tx.send(()).unwrap();
        let code = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(code, ExitCode::SUCCESS);
    }

    #[sqlx::test]
    async fn a_refused_oauth_key_file_exits_78_before_the_lock(pool: sqlx::PgPool) {
        let url = db_url(&pool).await;
        let loaded = config_with(&url, "/k", NO_RELAYS); // no such OAuth key file
        let (_rec, metrics) = Metrics::unregistered();
        let code = serve_with(
            &loaded,
            test_key(),
            free_addr(),
            metrics,
            fakes(),
            std::future::pending(),
        )
        .await;
        assert_eq!(code, ExitCode::from(78));
    }

    #[test]
    fn the_production_upstreams_sign_for_the_configured_prism() {
        let loaded = config_with("postgres://u@h/d", "/k", "");
        let up = prism_upstreams(&loaded, test_key());
        assert_eq!(up.e5_probe.class(), CallClass::Exempt);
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

    #[sqlx::test]
    async fn waits_for_the_lock_before_binding_then_serves_and_stops(pool: sqlx::PgPool) {
        let url = db_url(&pool).await;
        let oauth = crate::testing::key_file();
        let loaded =
            crate::testing::config_with_oauth(&url, "/k", oauth.to_str().unwrap(), NO_RELAYS);
        let other = InstanceLock::acquire(&url, Duration::from_millis(100)).await;

        let addr = free_addr();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let (_rec, metrics) = Metrics::unregistered();
        let task = tokio::spawn(async move {
            serve_with(&loaded, test_key(), addr, metrics, fakes(), async {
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

    #[sqlx::test]
    async fn a_killed_lock_backend_exits_70_within_10_s(pool: sqlx::PgPool) {
        let url = db_url(&pool).await;
        let oauth = crate::testing::key_file();
        let loaded =
            crate::testing::config_with_oauth(&url, "/k", oauth.to_str().unwrap(), NO_RELAYS);
        let addr = free_addr();
        let (_rec, metrics) = Metrics::unregistered();
        let task = tokio::spawn(async move {
            serve_with(
                &loaded,
                test_key(),
                addr,
                metrics,
                fakes(),
                std::future::pending(),
            )
            .await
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
