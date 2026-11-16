//! A run's first steps, in order, and the lock that spans them.
//!
//! 1. **The instance lock** ([`InstanceLock::try_acquire`]): held by a
//!    [`Holder`] task that polls its session from here on, so the target's
//!    20 s idle timeout never frees it. Then the **source connection**, with
//!    the run's `application_name` nonce, and the **target data
//!    connection**; the **target-is-source test**; the target's
//!    **emptiness**; its server's page size and encoding.
//! 2. **The source**: the catalog reads, the version and the columns, the
//!    watch's connection, the `SHARE` locks and the snapshot, inside which
//!    the catalog is read again.
//! 3. **The watch** takes the lock from the holder ([`Holder::take`]) and
//!    runs beside the import task for at least the quiet window. The import
//!    task then asks it to stop, gives the lock back to a holder
//!    ([`InstanceLock::hold`]), makes the **pre-commit check** on the
//!    watch's connection, and one more poll of the lock's session, which
//!    must pass before anything could be committed.
//!
//! A lost lock before the watch starts aborts the steps at once (nothing
//! is written, no file made); while the watch runs, the watch refuses; after
//! it stops, the last poll fails. Each is `ImportInstanceLockLost`, exit 70.
//!
//! This build has no plan pass and writes nothing: a run ends after the
//! pre-commit check, its source transaction ended and the lock released,
//! and reports what it read ([`Outcome`]).

use std::sync::Arc;
use std::time::Duration;

use sqlx::postgres::PgConnection;

use super::refusal::{Failure, Refusal};
use super::source::{self, Catalog, LockTiming, Snapshot, Source};
use super::target::{self, TargetConn};
use super::version::SourceVersion;
use super::watch::{self, Registry, Watch};
use crate::db::instance::{Holder, InstanceLock};

/// The least quiet window the command accepts.
pub const MIN_QUIET_WINDOW: Duration = Duration::from_secs(65);
/// The default quiet window.
pub const DEFAULT_QUIET_WINDOW: Duration = Duration::from_secs(75);

/// What a run is given.
#[derive(Debug, Clone)]
pub struct Options {
    /// The source database URL.
    pub source_url: String,
    /// The source schema.
    pub source_schema: String,
    /// The target database URL.
    pub target_url: String,
    /// Accept a source newer than this build knows.
    pub allow_newer: bool,
    /// Write nothing.
    pub dry_run: bool,
    /// How long, at least, the locks are held and watched.
    pub quiet_window: Duration,
    /// The interval between the watch's readings.
    pub watch_interval: Duration,
    /// The source locks' timings.
    pub locks: LockTiming,
    /// Test-build pauses and stalls.
    pub hooks: Hooks,
}

impl Options {
    /// The defaults for everything but the three databases' names.
    pub fn new(source_url: String, source_schema: String, target_url: String) -> Self {
        Self {
            source_url,
            source_schema,
            target_url,
            allow_newer: false,
            dry_run: false,
            quiet_window: DEFAULT_QUIET_WINDOW,
            watch_interval: watch::INTERVAL,
            locks: LockTiming::default(),
            hooks: Hooks::default(),
        }
    }
}

/// Points where a test build pauses or stalls a run. The command never sets
/// any.
#[derive(Debug, Clone, Default)]
pub struct Hooks {
    /// Pause this long after the locks, before the watch starts.
    pub pause_before_watch: Option<Duration>,
    /// Pause this long after the watch stops, before the last poll.
    pub pause_before_commit: Option<Duration>,
    /// Open a target transaction in the import task.
    pub open_target_tx: bool,
    /// Open two helpers, start a read on the first, then never go on: the
    /// watch must refuse without the import task.
    pub helpers_then_stall: Option<String>,
}

/// What a run read and found.
#[derive(Debug, Clone)]
pub struct Outcome {
    /// The source's version.
    pub version: SourceVersion,
    /// The source database's encoding.
    pub encoding: String,
    /// How many tables the source schema has.
    pub tables: usize,
    /// `clock_timestamp()` at the snapshot.
    pub snapshot_at: chrono::DateTime<chrono::Utc>,
    /// The watermarks in the snapshot.
    pub at_snapshot: Watermarks,
    /// The watermarks at the pre-commit check (outside the snapshot).
    pub at_check: Watermarks,
    /// Source rows whose backend type the role could not see, at the
    /// pre-commit check.
    pub hidden_backends: usize,
    /// Whether this was a dry run.
    pub dry_run: bool,
}

/// Evidence, never a refusal: the source's high-water marks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Watermarks {
    /// `max(moderation_event.id)`.
    pub event: Option<i64>,
    /// `max(label.id)`.
    pub label: Option<i64>,
    /// `label_id_seq`'s `last_value` and `is_called`.
    pub label_seq: Option<(i64, bool)>,
    /// `pg_stat_database.xact_commit`.
    pub xact_commit: Option<i64>,
    /// `pg_stat_database.sessions` (PostgreSQL 14 and later).
    pub sessions: Option<i64>,
}

async fn watermarks(
    c: &mut PgConnection,
    catalog: &Catalog,
    server_version: i32,
) -> Result<Watermarks, sqlx::Error> {
    let mut w = Watermarks::default();
    if catalog.shape.has_column("moderation_event", "id") {
        w.event = sqlx::query_scalar("SELECT max(id)::bigint FROM moderation_event")
            .fetch_one(&mut *c)
            .await?;
    }
    if catalog.shape.has_column("label", "id") {
        w.label = sqlx::query_scalar("SELECT max(id)::bigint FROM label")
            .fetch_one(&mut *c)
            .await?;
    }
    let seq: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_class
                        WHERE relname = 'label_id_seq' AND relkind = 'S' AND relnamespace = $1::oid)",
    )
    .bind(catalog.schema_oid)
    .fetch_one(&mut *c)
    .await?;
    if seq {
        w.label_seq = Some(
            sqlx::query_as("SELECT last_value::bigint, is_called FROM label_id_seq")
                .fetch_one(&mut *c)
                .await?,
        );
    }
    let sql = if server_version >= 140_000 {
        "SELECT xact_commit, sessions FROM pg_stat_database WHERE datname = current_database()"
    } else {
        "SELECT xact_commit, NULL::bigint FROM pg_stat_database WHERE datname = current_database()"
    };
    let (x, s): (Option<i64>, Option<i64>) = sqlx::query_as(sql).fetch_one(&mut *c).await?;
    w.xact_commit = x;
    w.sessions = s;
    Ok(w)
}

/// Await `work`, unless the holder's poll fails first.
async fn under<T>(
    holder: &mut Holder,
    work: impl std::future::Future<Output = Result<T, Refusal>>,
) -> Result<T, Refusal> {
    tokio::select! {
        biased;
        lost = holder.lost() => Err(Refusal::InstanceLockLost(lost)),
        r = work => r,
    }
}

/// Run the import's first steps and its watch, as above.
///
/// # Errors
///
/// [`Failure`]: the refusal that stopped it.
pub async fn run(opts: Options) -> Result<Outcome, Failure> {
    // Step 1: the lock first, and its holder from here on.
    let lock = match InstanceLock::try_acquire(&opts.target_url).await {
        Ok(Some(l)) => l,
        Ok(None) => return Err(Refusal::InstanceBusy.into()),
        Err(e) => return Err(Refusal::TargetUnreachable(e.0).into()),
    };
    let mut holder = lock.hold();
    let first = under(&mut holder, steps_1_2(&opts)).await;
    let (snapshot, catalog, target, watch_conn, registry) = match first {
        Ok(v) => v,
        Err(r) => {
            if !matches!(r, Refusal::InstanceLockLost(_)) {
                holder.release().await;
            }
            return Err(r.into());
        }
    };
    if let Some(p) = opts.hooks.pause_before_watch {
        if let Err(r) = under(&mut holder, async {
            tokio::time::sleep(p).await;
            Ok(())
        })
        .await
        {
            return Err(r.into());
        }
    }
    // Step 2's end: the watch takes the lock.
    let lock = match holder.take().await {
        Ok(l) => l,
        Err(lost) => return Err(Refusal::InstanceLockLost(lost).into()),
    };
    let started = tokio::time::Instant::now();
    // The import task, not yet running: the watch needs its abort handle,
    // and the task the watch's handle.
    let ctl_slot: Arc<tokio::sync::OnceCell<watch::WatchCtl>> =
        Arc::new(tokio::sync::OnceCell::new());
    let (go_tx, go_rx) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(import_task(
        go_rx,
        ImportTask {
            snapshot,
            target,
            catalog: catalog.clone(),
            registry: Arc::clone(&registry),
            ctl: Arc::clone(&ctl_slot),
            opts: opts.clone(),
            started,
        },
    ));
    let watch = Watch {
        conn: watch_conn,
        lock,
        schema_oid: catalog.schema_oid,
        registry: Arc::clone(&registry),
        target_url: opts.target_url.clone(),
        interval: opts.watch_interval,
    };
    let (ctl, watch_handle) = watch.start(task.abort_handle());
    let _ = ctl_slot.set(ctl.clone());
    let _ = go_tx.send(());

    let own = match task.await {
        Ok(Ok(outcome)) => {
            let _ = watch_handle.await;
            return Ok(outcome);
        }
        Ok(Err(f)) => f,
        Err(e) => Refusal::SourceUnreachable(format!("the import task ended: {e}")).into(),
    };
    // The import task failed by itself, or the watch aborted it. If the
    // watch still runs, stop it and give the lock up; a refusal of the
    // watch's wins.
    if let Some(back) = ctl.stop().await {
        back.lock.release().await;
    }
    match watch_handle.await {
        Ok(watch::End::Refused(f)) => Err(f),
        _ => Err(own),
    }
}

type Steps = (Snapshot, Catalog, TargetConn, source::Conn, Arc<Registry>);

/// Steps 1 and 2, under the holder.
async fn steps_1_2(opts: &Options) -> Result<Steps, Refusal> {
    let app_name = source::nonce_name();
    let mut src = Source::open(
        &opts.source_url,
        &opts.source_schema,
        &app_name,
        opts.locks,
    )
    .await?;
    let mut target = TargetConn::connect(&opts.target_url).await?;
    let is_source = target
        .is_source(src.conn.pid, src.app_name())
        .await
        .map_err(|e| Refusal::target(&e))?;
    let src_id = target::identity(&mut src.conn.conn).await.ok();
    let tgt_id = target::identity(&mut target.conn).await.ok();
    tracing::info!(
        event = "import_target_identity",
        is_source,
        source_database = src_id.as_ref().map(|i| i.database.as_str()),
        source_addr = src_id.as_ref().and_then(|i| i.addr.as_deref()),
        source_port = src_id.as_ref().and_then(|i| i.port),
        source_system_identifier = src_id.as_ref().and_then(|i| i.system_identifier.as_deref()),
        target_database = tgt_id.as_ref().map(|i| i.database.as_str()),
        target_addr = tgt_id.as_ref().and_then(|i| i.addr.as_deref()),
        target_port = tgt_id.as_ref().and_then(|i| i.port),
        target_system_identifier = tgt_id.as_ref().and_then(|i| i.system_identifier.as_deref()),
    );
    if is_source {
        let unknown = || super::refusal::Endpoint {
            host: "?".to_owned(),
            port: 0,
            database: "?".to_owned(),
        };
        return Err(Refusal::TargetIsSource {
            source_db: super::refusal::Endpoint::of(&opts.source_url).unwrap_or_else(unknown),
            target_db: super::refusal::Endpoint::of(&opts.target_url).unwrap_or_else(unknown),
        });
    }
    if let Some(table) = target
        .first_non_empty()
        .await
        .map_err(|e| Refusal::target(&e))?
    {
        return Err(Refusal::TargetNotEmpty(table));
    }
    if let Some(why) = target.unsupported().await.map_err(|e| Refusal::target(&e))? {
        return Err(Refusal::TargetUnsupported(why));
    }

    // Step 2: the source.
    let catalog = src.catalog().await?;
    let version = SourceVersion::of(&catalog.applied).ok_or_else(|| {
        Refusal::SourceNotOzone("its kysely_migration holds no applied migration".to_owned())
    })?;
    if !version.unknown.is_empty() && !opts.allow_newer {
        return Err(Refusal::SourceTooNew(version.unknown));
    }
    let registry = Arc::new(Registry::default());
    registry.add_source(src.conn.pid);
    registry.set_target(target.pid);
    let mut watch_conn = src.open_watch().await?;
    let own = [src.conn.pid, watch_conn.pid];
    let snapshot = src.lock_and_snapshot(&mut watch_conn, &own, &catalog).await?;
    Ok((snapshot, catalog, target, watch_conn, registry))
}

struct ImportTask {
    snapshot: Snapshot,
    target: TargetConn,
    catalog: Catalog,
    registry: Arc<Registry>,
    ctl: Arc<tokio::sync::OnceCell<watch::WatchCtl>>,
    opts: Options,
    started: tokio::time::Instant,
}

/// The import task: in this build, the hooks, the quiet window, the stop
/// of the watch and the pre-commit check.
async fn import_task(
    go: tokio::sync::oneshot::Receiver<()>,
    t: ImportTask,
) -> Result<Outcome, Failure> {
    let _ = go.await;
    let ImportTask {
        mut snapshot,
        mut target,
        catalog,
        registry,
        ctl,
        opts,
        started,
    } = t;
    let version = SourceVersion::of(&catalog.applied).expect("checked in step 2");
    let snapshot_at = snapshot.taken_at;
    let server_version = snapshot.server_version();
    let at_snapshot = watermarks(snapshot.conn(), &catalog, server_version)
        .await
        .map_err(|e| Refusal::source(&e))?;
    if opts.hooks.open_target_tx {
        sqlx::Executor::execute(&mut target.conn, "BEGIN")
            .await
            .map_err(|e| Refusal::target(&e))?;
        registry.set_target_tx_open(true);
    }
    // Kept alive for the stall: dropping them would end their sessions.
    let mut helpers = Vec::new();
    if let Some(table) = &opts.hooks.helpers_then_stall {
        let mut first = snapshot.helper(|pid| registry.add_source(pid)).await?;
        let second = snapshot.helper(|pid| registry.add_source(pid)).await?;
        let mut cur = source::Cursor::declare(
            first.conn(),
            "stall",
            &format!("SELECT * FROM {} ORDER BY 1", source::ident(table)),
        )
        .await
        .map_err(|e| Refusal::source(&e))?;
        let _ = cur.next(first.conn()).await.map_err(|e| Refusal::source(&e))?;
        helpers.push(first);
        helpers.push(second);
        std::future::pending::<()>().await;
    }
    tokio::time::sleep_until(started + opts.quiet_window).await;
    let ctl = ctl.get().expect("set before the task starts").clone();
    let Some(back) = ctl.stop().await else {
        // The watch refused instead; it carries the refusal out.
        return Err(Refusal::SourceLive(super::refusal::Live::WatchFailed).into());
    };
    let mut watch_conn = back.conn;
    let mut holder = back.lock.hold();
    let own = {
        let mut o = registry.source();
        o.push(watch_conn.pid);
        o
    };
    let check = under(&mut holder, async {
        watch::reading(&mut watch_conn.conn, catalog.schema_oid, &own)
            .await
            .map_err(|e| Refusal::source(&e))
    })
    .await;
    let reading = match check {
        Ok(r) => r,
        Err(r) => {
            if !matches!(r, Refusal::InstanceLockLost(_)) {
                holder.release().await;
            }
            return Err(r.into());
        }
    };
    if let Some(live) = reading.refusal() {
        // The target transaction, if any, rolls back as its connection
        // drops.
        drop(target);
        holder.release().await;
        return Err(Refusal::SourceLive(live).into());
    }
    if let Some(p) = opts.hooks.pause_before_commit {
        if let Err(r) = under(&mut holder, async {
            tokio::time::sleep(p).await;
            Ok(())
        })
        .await
        {
            return Err(r.into());
        }
    }
    if let Err(lost) = holder.poll_now().await {
        drop(target);
        return Err(Refusal::InstanceLockLost(lost).into());
    }
    // The commit would go here; this build writes nothing.
    let at_check = watermarks(&mut watch_conn.conn, &catalog, watch_conn.server_version)
        .await
        .unwrap_or_default();
    if let Err(e) = snapshot.end().await {
        holder.release().await;
        return Err(Refusal::source(&e).into());
    }
    drop(watch_conn);
    drop(target);
    holder.release().await;
    Ok(Outcome {
        version,
        encoding: catalog.encoding.clone(),
        tables: catalog.shape.tables.len(),
        snapshot_at,
        at_snapshot,
        at_check,
        hidden_backends: reading.hidden,
        dry_run: opts.dry_run,
    })
}
