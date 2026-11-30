//! A run, from the instance lock to the commit: its steps in order, and the
//! lock that spans them.
//!
//! 1. **The instance lock** ([`InstanceLock::try_acquire`]): held by a
//!    [`Holder`] task that polls its session from here on, so the target's
//!    20 s idle timeout never frees it. Then the **source connection**, with
//!    the run's `application_name` nonce, and the **target data
//!    connection**; the **target-is-source test**; the target's
//!    **emptiness**; then a **crashed run's files marker**, acted on at once
//!    ([`files::act_on_crashed`]); its server's page size and encoding; and
//!    the **config step's first part** ([`setup::prepare`]): the env and an
//!    existing `--config`, before any network read.
//! 2. **The source**: the catalog reads, the version and the columns, the
//!    watch's connection, the `SHARE` locks and the snapshot, inside which
//!    the catalog is read again. In the snapshot, a `SQL_ASCII` source's
//!    text is checked to be UTF-8, then the watermarks and the ages of
//!    Ozone's last periodic work are read as evidence.
//! 3. **The watch** takes the lock from the holder ([`Holder::take`]) and
//!    runs beside the import task for at least the quiet window. The import
//!    task makes the **network reads** and the config step's second part
//!    ([`setup::complete`]), then, unless this is a dry run, writes **the
//!    files** under the files marker ([`setup::Plan::write`]). It then
//!    asks the watch to stop, gives the lock back to a holder
//!    ([`InstanceLock::hold`]), makes the **pre-commit check** on the
//!    watch's connection, and one more poll of the lock's session, which
//!    must pass before anything could be committed.
//!
//! A lost lock before the watch starts aborts the steps at once (nothing
//! is written, no file made); while the watch runs, the watch refuses; after
//! it stops, the last poll fails. Each is `ImportInstanceLockLost`, exit 70.
//! Every ending before a commit removes the files the run made, by the
//! identity rule, the watch's abort of the import task included.
//!
//! With the identity steps' inputs, the import task also makes the
//! push-row network reads and the **plan pass** before any file, then,
//! unless this is a dry run, the target's **schema** and the **one data
//! transaction**, left open across the quiet window and the pre-commit
//! check and committed after the last poll. A commit whose answer is lost
//! is settled by the run row; only a committed import keeps its files.

use std::sync::Arc;
use std::time::Duration;

use sqlx::postgres::PgConnection;

use super::files::{self, Created, Recovered};
use super::refusal::{Failure, Refusal};
use super::setup;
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
    /// `--owner`, checked for form, as the run row's options record it (the
    /// identity steps take the owner from `setup`); `None` only where a
    /// test runs the steps without the command.
    pub owner: Option<Owner>,
    /// `--prism-did`, checked for form; as `owner`.
    pub prism_did: Option<crate::config::Did>,
    /// The identity, key and config steps' inputs; `None` only where a test
    /// runs the source steps without them.
    pub setup: Option<setup::Inputs>,
    /// The resolvers of the network reads; `None`: the command's own.
    pub net: Option<setup::Net>,
    /// Test-build pauses and stalls.
    pub hooks: Hooks,
}

/// `--owner`: a DID, or a handle the run resolves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Owner {
    /// A `did:plc` or `did:web` DID.
    Did(String),
    /// A handle, normalized.
    Handle(String),
}

impl Owner {
    /// Parse `--owner`.
    ///
    /// # Errors
    ///
    /// `ImportOwnerInvalid` (exit 64): neither a `did:plc` or `did:web` DID
    /// nor a handle.
    pub fn parse(input: &str) -> Result<Self, Refusal> {
        let t = input.trim();
        if t.starts_with("did:") {
            let well_formed = (t.starts_with("did:plc:") || t.starts_with("did:web:"))
                && crate::config::Did::parse(t).is_some();
            if well_formed {
                return Ok(Self::Did(t.to_owned()));
            }
            return Err(Refusal::OwnerInvalid(format!(
                "--owner {t:?} is not a did:plc: or did:web: DID"
            )));
        }
        crate::clients::handle::normalize(t)
            .map(Self::Handle)
            .map_err(|_| Refusal::OwnerInvalid(format!("--owner {t:?} is not a DID or a handle")))
    }
}

impl Options {
    /// The defaults for everything but the source URL, its schema and the
    /// target URL.
    pub fn new(source_url: String, source_schema: String, target_url: String) -> Self {
        Self {
            source_url,
            source_schema,
            target_url,
            owner: None,
            prism_did: None,
            setup: None,
            net: None,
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
    /// Stop after the catalog reads, before the locks: signal `reached`,
    /// then wait for `resume`.
    pub pause_after_catalog: Option<Arc<Pause>>,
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

/// A handshake for a test that changes the source at one point of a run.
#[derive(Debug, Default)]
pub struct Pause {
    /// Notified when the run reaches the point.
    pub reached: tokio::sync::Notify,
    /// Notified by the test to let the run go on.
    pub resume: tokio::sync::Notify,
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
    /// The ages of Ozone's last periodic work, at the snapshot.
    pub ages: Ages,
    /// Source rows whose backend type the role could not see, at the
    /// pre-commit check.
    pub hidden_backends: usize,
    /// Whether this was a dry run.
    pub dry_run: bool,
    /// What a crashed run's marker held, and what step 1 did with it.
    pub recovered: Option<Recovered>,
    /// The identity, key and config steps' plan, when they ran.
    pub plan: Option<Summary>,
    /// What the removal of this run's files left, one line each.
    pub files_left: Vec<String>,
    /// The committed import, when one was.
    pub committed: Option<Committed>,
}

/// What the identity, key and config steps decided, for the report.
#[derive(Debug, Clone)]
pub struct Summary {
    /// The service DID.
    pub service_did: String,
    /// Its document was fetched (else built).
    pub fetched: bool,
    /// The parts the given values completed.
    pub completed: Vec<&'static str>,
    /// The twin's DID.
    pub kryphocron_twin_did: String,
    /// The owner, `handle (did)` or the DID.
    pub owner: String,
    /// The files the run creates (or a dry run would), in order.
    pub files: Vec<std::path::PathBuf>,
    /// Whether the config is generated (else the existing `--config`).
    pub generated: bool,
    /// The items.
    pub items: Vec<super::item::Item>,
    /// The plan pass's counts.
    pub planned: Option<super::items::Tally>,
}

impl Summary {
    fn of(p: &setup::Plan) -> Self {
        Self {
            service_did: p.service_did.clone(),
            fetched: p.document.fetched,
            completed: p.document.completed.clone(),
            kryphocron_twin_did: p.twin.did.clone(),
            owner: p.owner.label(),
            files: p.files.iter().map(|f| f.path.clone()).collect(),
            generated: p.config_text.is_some(),
            items: p.items.clone(),
            planned: None,
        }
    }
}

/// The files the file step created, shared so that every ending of the run, the
/// watch's abort of the import task included, removes them.
type FilesSlot = Arc<std::sync::Mutex<Option<Created>>>;

/// Remove the files in `slot` (if any), returning what was left.
fn remove_files(slot: &FilesSlot) -> Vec<String> {
    let taken = slot
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    taken.map(Created::remove).unwrap_or_default()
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
    /// Every `job_cursor` row: its job, cursor and `updatedAt`, as stored.
    pub job_cursors: Vec<(String, Option<String>, Option<String>)>,
    /// `pg_stat_database.xact_commit`.
    pub xact_commit: Option<i64>,
    /// `pg_stat_database.sessions` (PostgreSQL 14 and later).
    pub sessions: Option<i64>,
}

/// Evidence, never a refusal: how long before the snapshot a stopped Ozone
/// last did its periodic work. A cleanly stopped Ozone has recent ones.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ages {
    /// The age of `job_cursor['strike_expiry']`'s `updatedAt` at the
    /// snapshot; `None` when the row is missing or its time does not parse.
    pub strike_expiry: Option<chrono::TimeDelta>,
    /// The age of the latest `report_stat.computedAt` for the snapshot's
    /// day (UTC) at the snapshot; `None` when there is none.
    pub report_stat: Option<chrono::TimeDelta>,
}

/// A time Ozone stored as text: an ISO 8601 time (`toISOString()`), or the
/// text of a `now()` default (`2026-01-01 00:00:00.123+00`).
fn ozone_time(s: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    let s = s.trim();
    chrono::DateTime::parse_from_rfc3339(s)
        .or_else(|_| chrono::DateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.f%#z"))
        .ok()
        .map(|t| t.with_timezone(&chrono::Utc))
}

async fn watermarks(
    c: &mut PgConnection,
    catalog: &Catalog,
    server_version: i32,
) -> Result<Watermarks, Refusal> {
    let mut w = Watermarks::default();
    if catalog.shape.has_column("moderation_event", "id") {
        w.event = sqlx::query_scalar("SELECT max(id)::bigint FROM moderation_event")
            .fetch_one(&mut *c)
            .await
            .map_err(|e| Refusal::source_read(&e, "moderation_event"))?;
    }
    if catalog.shape.has_column("label", "id") {
        w.label = sqlx::query_scalar("SELECT max(id)::bigint FROM label")
            .fetch_one(&mut *c)
            .await
            .map_err(|e| Refusal::source_read(&e, "label"))?;
    }
    let seq: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_class
                        WHERE relname = 'label_id_seq' AND relkind = 'S' AND relnamespace = $1::oid)",
    )
    .bind(catalog.schema_oid)
    .fetch_one(&mut *c)
    .await
    .map_err(|e| Refusal::source(&e))?;
    if seq {
        w.label_seq = Some(
            sqlx::query_as("SELECT last_value::bigint, is_called FROM label_id_seq")
                .fetch_one(&mut *c)
                .await
                .map_err(|e| Refusal::source_read(&e, "label_id_seq"))?,
        );
    }
    if ["job", "cursor", "updatedAt"]
        .iter()
        .all(|col| catalog.shape.has_column("job_cursor", col))
    {
        w.job_cursors = sqlx::query_as(
            "SELECT job::text, cursor::text, \"updatedAt\"::text FROM job_cursor ORDER BY job",
        )
        .fetch_all(&mut *c)
        .await
        .map_err(|e| Refusal::source_read(&e, "job_cursor"))?;
    }
    let sql = if server_version >= 140_000 {
        "SELECT xact_commit, sessions FROM pg_stat_database WHERE datname = current_database()"
    } else {
        "SELECT xact_commit, NULL::bigint FROM pg_stat_database WHERE datname = current_database()"
    };
    let (x, s): (Option<i64>, Option<i64>) = sqlx::query_as(sql)
        .fetch_one(&mut *c)
        .await
        .map_err(|e| Refusal::source(&e))?;
    w.xact_commit = x;
    w.sessions = s;
    Ok(w)
}

/// The [`Ages`] at the snapshot `at`, from the snapshot's watermarks and
/// `report_stat`.
async fn ages(
    c: &mut PgConnection,
    catalog: &Catalog,
    at: chrono::DateTime<chrono::Utc>,
    w: &Watermarks,
) -> Result<Ages, Refusal> {
    let strike_expiry = w
        .job_cursors
        .iter()
        .find(|(job, _, _)| job == "strike_expiry")
        .and_then(|(_, _, updated)| updated.as_deref().and_then(ozone_time))
        .map(|t| at - t);
    let mut report_stat = None;
    if catalog.shape.has_column("report_stat", "computedAt")
        && catalog.shape.has_column("report_stat", "date")
    {
        let times: Vec<String> =
            sqlx::query_scalar("SELECT \"computedAt\"::text FROM report_stat WHERE date = $1")
                .bind(at.format("%Y-%m-%d").to_string())
                .fetch_all(&mut *c)
                .await
                .map_err(|e| Refusal::source_read(&e, "report_stat"))?;
        report_stat = times
            .iter()
            .filter_map(|t| ozone_time(t))
            .max()
            .map(|t| at - t);
    }
    Ok(Ages {
        strike_expiry,
        report_stat,
    })
}

/// `f`, boxed as a `Send` future: the import task's steps are deep enough
/// that the compiler cannot prove their futures `Send` for every lifetime
/// through the spawn, but can for each step on its own.
pub(crate) fn sendable<'a, T>(
    f: impl std::future::Future<Output = T> + Send + 'a,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>> {
    Box::pin(f)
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

/// Run the import and its watch, as above.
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
    let (snapshot, catalog, target, watch_conn, registry, prepared, recovered) = match first {
        Ok(v) => v,
        Err(r) => {
            if !matches!(r, Refusal::InstanceLockLost(_)) {
                holder.release().await;
            }
            return Err(r.into());
        }
    };
    if let Some(p) = opts.hooks.pause_before_watch
        && let Err(r) = under(&mut holder, async {
            tokio::time::sleep(p).await;
            Ok(())
        })
        .await
    {
        return Err(r.into());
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
    let app_name = snapshot.app_name().to_owned();
    let files_slot: FilesSlot = Arc::default();
    let (schema_tx, mut schema_rx) = tokio::sync::mpsc::channel(1);
    let mut task = tokio::spawn(import_task(
        go_rx,
        ImportTask {
            snapshot,
            target,
            catalog: catalog.clone(),
            registry: Arc::clone(&registry),
            ctl: Arc::clone(&ctl_slot),
            opts: opts.clone(),
            started,
            prepared,
            recovered,
            files: Arc::clone(&files_slot),
            schema: schema_tx,
        },
    ));
    let watch = Watch {
        conn: watch_conn,
        lock,
        schema_oid: catalog.schema_oid,
        registry: Arc::clone(&registry),
        target_url: opts.target_url.clone(),
        interval: opts.watch_interval,
        app_name,
    };
    let (ctl, watch_handle) = watch.start(task.abort_handle());
    let _ = ctl_slot.set(ctl.clone());
    let _ = go_tx.send(());

    // The task's schema requests are answered here, beside it.
    let joined = loop {
        tokio::select! {
            r = &mut task => break r,
            Some(reply) = schema_rx.recv() => {
                // On a blocking thread of its own, so no future of it has
                // to be `Send` (the run itself is spawned by its callers).
                let url = opts.target_url.clone();
                let handle = tokio::runtime::Handle::current();
                let r = tokio::task::spawn_blocking(move || handle.block_on(schema_step(&url)))
                    .await
                    .unwrap_or_else(|e| Err(Refusal::SelfCheck(format!("the schema step: {e}"))));
                let _ = reply.send(r);
            }
        }
    };
    let own = match joined {
        Ok(Ok(outcome)) => {
            let _ = watch_handle.await;
            return Ok(outcome);
        }
        Ok(Err(f)) => f,
        Err(e) => Refusal::SourceUnreachable(format!("the import task ended: {e}")).into(),
    };
    // The import task failed by itself, or the watch aborted it. Its files
    // go first, by the identity rule; then, if the watch still runs, stop it
    // and give the lock up; a refusal of the watch's wins.
    let left = remove_files(&files_slot);
    if let Some(back) = ctl.stop().await {
        back.lock.release().await;
    }
    let mut f = match watch_handle.await {
        Ok(watch::End::Refused(f)) => f,
        _ => own,
    };
    f.notes.extend(left);
    Err(f)
}

type Steps = (
    Snapshot,
    Catalog,
    TargetConn,
    source::Conn,
    Arc<Registry>,
    Option<setup::Prepared>,
    Option<Recovered>,
);

/// Steps 1 and 2, under the holder.
async fn steps_1_2(opts: &Options) -> Result<Steps, Refusal> {
    let app_name = source::nonce_name();
    let mut src =
        Source::open(&opts.source_url, &opts.source_schema, &app_name, opts.locks).await?;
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
    // A crashed run's files, beside an empty target: removed now, before
    // the config step reads `--config`, so a file a crashed run made is
    // never taken for the operator's.
    let recovered = match &opts.setup {
        Some(s) => files::act_on_crashed(&s.config_dir, opts.dry_run)?,
        None => None,
    };
    if let Some(r) = &recovered {
        for p in &r.left {
            tracing::warn!(
                event = "import_crashed_file_left",
                path = %p.display(),
                "a crashed import listed this path; another file is there now, and it is left"
            );
        }
    }
    if let Some(why) = target
        .unsupported()
        .await
        .map_err(|e| Refusal::target(&e))?
    {
        return Err(Refusal::TargetUnsupported(why));
    }
    // The config step's first part: the env and an existing config, before
    // any network read.
    let prepared = match &opts.setup {
        Some(s) => Some(setup::prepare(
            s.clone(),
            &opts.target_url,
            recovered.as_ref(),
            opts.dry_run,
        )?),
        None => None,
    };

    // Step 2: the source.
    let catalog = src.catalog().await?;
    let version = SourceVersion::of(&catalog.applied).ok_or_else(|| {
        Refusal::SourceNotOzone("its kysely_migration holds no applied migration".to_owned())
    })?;
    if !version.unknown.is_empty() && !opts.allow_newer {
        return Err(Refusal::SourceTooNew(version.unknown));
    }
    if let Some(p) = &opts.hooks.pause_after_catalog {
        p.reached.notify_one();
        p.resume.notified().await;
    }
    let registry = Arc::new(Registry::default());
    registry.add_source(src.conn.pid);
    registry.set_target(target.pid);
    let mut watch_conn = src.open_watch().await?;
    let own = [src.conn.pid, watch_conn.pid];
    let snapshot = src
        .lock_and_snapshot(&mut watch_conn, &own, &catalog)
        .await?;
    Ok((
        snapshot, catalog, target, watch_conn, registry, prepared, recovered,
    ))
}

struct ImportTask {
    snapshot: Snapshot,
    target: TargetConn,
    catalog: Catalog,
    registry: Arc<Registry>,
    ctl: Arc<tokio::sync::OnceCell<watch::WatchCtl>>,
    opts: Options,
    started: tokio::time::Instant,
    prepared: Option<setup::Prepared>,
    recovered: Option<Recovered>,
    files: FilesSlot,
    schema: SchemaAsk,
}

/// The import task: the test hooks, the network reads and the plan pass, the
/// files, the schema and the data transaction, the quiet window, the stop of
/// the watch, the pre-commit check and the commit.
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
        prepared,
        recovered,
        files: files_slot,
        schema,
    } = t;
    let version = SourceVersion::of(&catalog.applied).expect("checked in step 2");
    let snapshot_at = snapshot.taken_at;
    let server_version = snapshot.server_version();
    // In SQL_ASCII the server neither converts nor checks text, so every
    // value is checked here, before any value is decoded.
    if catalog.encoding == "SQL_ASCII" {
        let bad = snapshot.invalid_utf8(&catalog.shape).await?;
        if !bad.is_empty() {
            return Err(Refusal::SourceEncoding(bad).into());
        }
    }
    let at_snapshot = watermarks(snapshot.conn(), &catalog, server_version).await?;
    let ages = ages(snapshot.conn(), &catalog, snapshot_at, &at_snapshot).await?;
    if opts.hooks.open_target_tx {
        sqlx::Executor::execute(&mut target.conn, "BEGIN")
            .await
            .map_err(|e| Refusal::target(&e))?;
        registry.set_target_tx_open(true);
    }
    // Kept alive for the stall: dropping them would end their sessions.
    let mut helpers = Vec::new();
    if let Some(table) = &opts.hooks.helpers_then_stall {
        let mut first = snapshot.helper(&registry).await?;
        let second = snapshot.helper(&registry).await?;
        let mut cur = source::Cursor::declare(
            first.conn(),
            "stall",
            &format!("SELECT * FROM {} ORDER BY 1", source::ident(table)),
        )
        .await
        .map_err(|e| Refusal::source(&e))?;
        let _ = cur
            .next(first.conn())
            .await
            .map_err(|e| Refusal::source(&e))?;
        helpers.push(first);
        helpers.push(second);
        std::future::pending::<()>().await;
    }
    // The network reads and the config step's second part; then the file
    // step, unless this is a dry run.
    let mut summary = None;
    let mut data: Option<Data> = None;
    if let Some(p) = prepared {
        let plan = setup::complete(p, opts.net.clone(), &version.newest, snapshot_at).await?;
        summary = Some(Summary::of(&plan));
        // The plan pass, and the network reads it needs, before any file.
        let prepared_data = sendable(plan_steps(
            &mut snapshot,
            &catalog,
            &plan,
            &opts,
            snapshot_at,
        ))
        .await?;
        if let Some(s) = &mut summary {
            s.planned = Some(prepared_data.planned.tally.clone());
        }
        data = Some(Data {
            plan,
            pre: prepared_data,
        });
        let plan = &data.as_ref().expect("just set").plan;
        if !opts.dry_run {
            match plan.write() {
                Ok(created) => {
                    *files_slot
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(created);
                }
                Err(e) => {
                    let (r, left) = *e;
                    return Err(Failure {
                        refusal: r,
                        notes: left,
                    });
                }
            }
        }
    }
    // The schema step, then the one data transaction, left open
    // for the commit after the pre-commit check.
    let mut open_tx: Option<OpenTx> = None;
    if let Some(d) = &data
        && !opts.dry_run
    {
        match sendable(write_steps(
            &mut snapshot,
            &catalog,
            d,
            &opts,
            snapshot_at,
            &version,
            &schema,
        ))
        .await
        {
            Ok(t) => open_tx = Some(t),
            Err(r) => {
                let left = remove_files(&files_slot);
                return Err(Failure {
                    refusal: r,
                    notes: left,
                });
            }
        }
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
    if let Some(p) = opts.hooks.pause_before_commit
        && let Err(r) = under(&mut holder, async {
            tokio::time::sleep(p).await;
            Ok(())
        })
        .await
    {
        return Err(r.into());
    }
    if let Err(lost) = holder.poll_now().await {
        drop(target);
        return Err(Refusal::InstanceLockLost(lost).into());
    }
    // The commit, once the poll above passed. With no data
    // transaction (a dry run, or a run without the identity steps) the
    // files made for it are removed as a failure's are.
    let mut committed = None;
    let files_left = match open_tx {
        None => remove_files(&files_slot),
        Some(t) => match sendable(commit(t)).await {
            Ok(c) => {
                // The files are the committed import's: only the marker
                // goes.
                let taken = files_slot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take();
                committed = Some(c);
                taken.and_then(Created::finish).into_iter().collect()
            }
            Err(Uncommitted::Failed(r)) => {
                let left = remove_files(&files_slot);
                holder.release().await;
                return Err(Failure {
                    refusal: r,
                    notes: left,
                });
            }
            Err(Uncommitted::Unknown(r)) => {
                // The marker stays: the next run's first step settles it.
                holder.release().await;
                return Err(r.into());
            }
        },
    };
    // The check's watermarks are evidence: a failed read leaves them
    // empty.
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
        ages,
        hidden_backends: reading.hidden,
        dry_run: opts.dry_run,
        recovered,
        plan: summary,
        files_left,
        committed,
    })
}

/// The identity steps' plan, beside the plan pass's result.
struct Data {
    plan: setup::Plan,
    pre: Planned,
}

/// What the plan pass and the network reads gave.
struct Planned {
    planned: super::write::Passed,
    net: Arc<super::map::outbox::NetAnswers>,
    older_keys: Vec<String>,
    defined: Vec<String>,
    label_seq_last: Option<i64>,
}

/// The source's signing keys other than the current one (each a
/// `did:key`), and the source's member DIDs.
async fn source_keys_and_members(
    c: &mut PgConnection,
    catalog: &Catalog,
    current: &str,
) -> Result<(Vec<String>, Vec<String>), Refusal> {
    let keys: Vec<String> = if catalog.shape.has_table("signing_key") {
        sqlx::query_scalar("SELECT key::text FROM signing_key ORDER BY id")
            .fetch_all(&mut *c)
            .await
            .map_err(|e| Refusal::source_read(&e, "signing_key"))?
    } else {
        Vec::new()
    };
    let members: Vec<String> = if catalog.shape.has_table("member") {
        sqlx::query_scalar("SELECT did::text FROM member ORDER BY did")
            .fetch_all(&mut *c)
            .await
            .map_err(|e| Refusal::source_read(&e, "member"))?
    } else {
        Vec::new()
    };
    Ok((keys.into_iter().filter(|k| k != current).collect(), members))
}

/// The network clients of the push-row reads, signing as the service
/// identity with the PDS target's headers.
fn outbox_net(plan: &setup::Plan, opts: &Options) -> super::map::outbox::Net {
    let http = crate::clients::http::HttpClient::new();
    let clock: Arc<dyn crate::clock::Clock> = Arc::new(crate::clock::SystemClock);
    let signer = crate::auth::outbound::ServiceSigner::new(
        &plan.service_did,
        Arc::clone(&plan.key),
        Arc::clone(&clock),
    );
    super::map::outbox::Net {
        dids: opts.net.as_ref().map_or_else(
            || crate::clients::did::DidResolver::new(http.clone()),
            |n| n.dids.clone(),
        ),
        pds: crate::clients::pds::PdsClient::new(http, signer, clock, plan.pds_headers.clone()),
    }
}

fn ctx_of<'s>(
    conn: &'s mut PgConnection,
    catalog: &Catalog,
    plan: &setup::Plan,
    snapshot_at: chrono::DateTime<chrono::Utc>,
    older_keys: &[String],
    net: Arc<super::map::outbox::NetAnswers>,
) -> super::map::Ctx<'s> {
    super::map::Ctx {
        src: conn,
        shape: catalog.shape.clone(),
        s: snapshot_at,
        service_did: plan.service_did.clone(),
        key: Arc::clone(&plan.key),
        older_keys: older_keys.iter().map(|k| (k.clone(), None)).collect(),
        current_key_id: None,
        config: Arc::new(plan.config.config.clone()),
        net,
    }
}

/// The twin's source checks, the network reads and the plan pass.
async fn plan_steps(
    snapshot: &mut Snapshot,
    catalog: &Catalog,
    plan: &setup::Plan,
    opts: &Options,
    snapshot_at: chrono::DateTime<chrono::Utc>,
) -> Result<Planned, Refusal> {
    let current = plan.key.did_key();
    let (older_keys, members) = source_keys_and_members(snapshot.conn(), catalog, &current).await?;
    if let Some(r) = plan.kryphocron_twin_refusal(members.iter().map(String::as_str), &older_keys) {
        return Err(r);
    }
    let server_version = snapshot.server_version();
    let label_seq_last = watermarks(snapshot.conn(), catalog, server_version)
        .await?
        .label_seq
        .map(|(v, _)| v);
    let defined: Vec<String> = crate::model::label_values::LabelValues::load(None)
        .map_err(|e| Refusal::SelfCheck(e.to_string()))?
        .identifiers()
        .into_iter()
        .map(str::to_owned)
        .collect();
    let net_clients = outbox_net(plan, opts);
    let mut ctx = ctx_of(
        snapshot.conn(),
        catalog,
        plan,
        snapshot_at,
        &older_keys,
        Arc::default(),
    );
    let net = Arc::new(super::map::outbox::NetAnswers::read(&mut ctx, &net_clients).await?);
    ctx.net = Arc::clone(&net);
    let planned = super::write::plan(&mut ctx, &plan.team_dids, &defined).await?;
    Ok(Planned {
        planned,
        net,
        older_keys,
        defined,
        label_seq_last,
    })
}

/// The data transaction, written and not yet committed.
struct OpenTx {
    tx: crate::db::OrderedTx,
    pool: sqlx::PgPool,
    url: String,
    pid: i32,
    written: super::write::Written,
}

/// What was committed.
#[derive(Debug, Clone)]
pub struct Committed {
    /// The run row's id.
    pub run_id: i64,
    /// The stored report's hash.
    pub report_sha256: [u8; 32],
    /// The counts.
    pub tally: super::items::Tally,
}

/// The options the run row records: a fixed list of flags, no secret.
fn options_json(opts: &Options) -> serde_json::Value {
    let s = opts.setup.as_ref();
    serde_json::json!({
        "source_db": super::items::strip_credentials(&opts.source_url),
        "source_schema": opts.source_schema,
        "allow_newer": opts.allow_newer,
        "quiet_window_secs": opts.quiet_window.as_secs(),
        "owner": opts.owner.as_ref().map(|o| match o { Owner::Did(d) | Owner::Handle(d) => d.clone() }),
        "prism_did": opts.prism_did.as_ref().map(|d| d.as_str().to_owned()),
        "config": s.map(|s| s.config.display().to_string()),
        "config_dir": s.map(|s| s.config_dir.display().to_string()),
        "key_dir": s.map(|s| s.key_dir.display().to_string()),
        "public_url": s.and_then(|s| s.public_url.clone()),
        "kryphocron_host": s.and_then(|s| s.kryphocron_host.clone()),
        "pds_url": s.and_then(|s| s.pds_url.as_ref().map(|u| u.as_str().to_owned())),
        "repo_key": s.and_then(|s| s.repo_key.clone()),
        "handle": s.and_then(|s| s.handle.clone()),
    })
}

/// The schema step (each of its parts its own transaction), then the data
/// transaction.
async fn write_steps(
    snapshot: &mut Snapshot,
    catalog: &Catalog,
    d: &Data,
    opts: &Options,
    snapshot_at: chrono::DateTime<chrono::Utc>,
    version: &SourceVersion,
    schema: &SchemaAsk,
) -> Result<OpenTx, Refusal> {
    let t = |e: sqlx::Error| Refusal::target(&e);
    // The schema step runs outside the import task (its futures cannot be
    // proven `Send` through the spawn), asked for and answered by channel.
    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
    schema
        .send(reply_tx)
        .await
        .map_err(|_| Refusal::SelfCheck("the schema step's channel closed".to_owned()))?;
    reply_rx
        .await
        .map_err(|_| Refusal::SelfCheck("the schema step gave no answer".to_owned()))??;
    // One connection, with no statement, idle or transaction timeout.
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(crate::db::CONNECT_TIMEOUT)
        .connect(&opts.target_url)
        .await
        .map_err(t)?;
    let mut tx = sendable(crate::db::OrderedTx::begin(&pool))
        .await
        .map_err(t)?;
    let (pid, server_version): (i32, i32) = sendable(
        sqlx::query_as("SELECT pg_backend_pid(), current_setting('server_version_num')::int")
            .fetch_one(tx.conn()),
    )
    .await
    .map_err(t)?;
    let mut settings = vec![
        "SET LOCAL statement_timeout = 0",
        "SET LOCAL idle_in_transaction_session_timeout = 0",
    ];
    if server_version >= 170_000 {
        settings.push("SET LOCAL transaction_timeout = 0");
    }
    for s in settings {
        sendable(sqlx::query(s).execute(tx.conn()))
            .await
            .map_err(t)?;
    }
    tx.lock_chain_tip()
        .await
        .map_err(|e| Refusal::SelfCheck(e.to_string()))?;
    let plan = &d.plan;
    let reasons = crate::model::reasons::ReasonList::load(None)
        .map_err(|e| Refusal::SelfCheck(e.to_string()))?;
    let definitions = crate::model::label_values::LabelValues::load(None)
        .map_err(|e| Refusal::SelfCheck(e.to_string()))?;
    let cfg = &plan.config.config;
    let older = &d.pre.older_keys;
    let kryphocron_twin_key = plan.twin.signing_key();
    let sources = crate::model::labeler::import::Sources {
        public: crate::model::labeler::import::TomlIdentity {
            did: &plan.service_did,
            origin: &plan.public_url,
            pds_url: plan.document.pds_url.as_ref(),
            repo_key: plan.document.repo_key.as_deref(),
            key: Some(&*plan.key),
            uuid: None,
            handle: plan.document.handle.as_deref(),
            did_document_base: Some(&plan.document.base),
            older_keys: older,
        },
        kryphocron: crate::model::labeler::import::TomlIdentity {
            did: &plan.twin.did,
            origin: &plan.twin.origin,
            pds_url: plan.twin.pds_url.as_ref(),
            repo_key: plan.twin.repo_key.as_deref(),
            key: Some(&**kryphocron_twin_key),
            uuid: None,
            handle: None,
            did_document_base: None,
            older_keys: &[],
        },
        definitions: &definitions,
        definitions_from: "default",
        reasons: &reasons,
        reasons_from: "default",
        publish: crate::model::labeler::import::Publish::FromServiceState,
    };
    let _ = cfg;
    let facts = super::write::RunFacts {
        source_version: version.newest.clone(),
        source_schema: opts.source_schema.clone(),
        snapshot_at,
        options: options_json(opts),
        summary: serde_json::json!({
            "items": plan.items.iter().map(|i| serde_json::json!({"reason": i.reason, "detail": i.detail})).collect::<Vec<_>>(),
            "network_reads": d.pre.net.reads,
            "network_millis": u64::try_from(d.pre.net.millis).unwrap_or(u64::MAX),
            "status_reads_stopped": d.pre.net.stopped.iter().map(|(t, r, n)| serde_json::json!({"target": t, "reason": r, "left": n})).collect::<Vec<_>>(),
            "undefined_values": d.pre.planned.undefined.iter().map(|(v, n)| serde_json::json!({"value": v, "labels": n})).collect::<Vec<_>>(),
        }),
        label_seq_last: d.pre.label_seq_last,
        owner: plan.owner.did.clone(),
    };
    let mut ctx = ctx_of(
        snapshot.conn(),
        catalog,
        plan,
        snapshot_at,
        older,
        Arc::clone(&d.pre.net),
    );
    let written = sendable(super::write::write(
        &mut tx,
        &mut ctx,
        &facts,
        &sources,
        &plan.team_dids,
        &d.pre.defined,
        &d.pre.planned,
    ))
    .await?;
    Ok(OpenTx {
        tx,
        pool,
        url: opts.target_url.clone(),
        pid,
        written,
    })
}

/// The import task's request for the schema step, answered by [`run`].
type SchemaAsk = tokio::sync::mpsc::Sender<tokio::sync::oneshot::Sender<Result<(), Refusal>>>;

/// The schema step: the sqlx set, the index step and the contract step for an empty
/// target, each its own transaction.
async fn schema_step(url: &str) -> Result<(), Refusal> {
    let pool = crate::db::connect(url)
        .await
        .map_err(|e| Refusal::target(&e))?;
    let r = async {
        crate::db::migrate(&pool)
            .await
            .map_err(|e| Refusal::TargetDatabase(format!("migrating the target: {e}")))?;
        crate::db::indexes::build(&pool)
            .await
            .map_err(|e| Refusal::TargetDatabase(format!("the target's index step: {e}")))?;
        crate::db::contract::contract_empty(&pool)
            .await
            .map_err(|e| Refusal::TargetDatabase(format!("the target's contract step: {e}")))?;
        Ok(())
    }
    .await;
    pool.close().await;
    r
}

/// Why nothing was committed, or whether it was is unknown.
enum Uncommitted {
    /// The server refused the commit: nothing is committed.
    Failed(Refusal),
    /// The answer was lost and the run row could not be read.
    Unknown(Refusal),
}

/// Commit, resolving a lost answer by the run row.
async fn commit(t: OpenTx) -> Result<Committed, Uncommitted> {
    let OpenTx {
        tx,
        pool,
        url,
        pid,
        written,
    } = t;
    let done = Committed {
        run_id: written.run_id,
        report_sha256: written.report_sha256,
        tally: written.passed.tally.clone(),
    };
    match tx.commit().await {
        Ok(()) => {
            pool.close().await;
            Ok(done)
        }
        Err(sqlx::Error::Database(e)) => Err(Uncommitted::Failed(Refusal::TargetDatabase(
            format!("the commit was refused: {}", e.message()),
        ))),
        Err(e) => {
            // The outcome is unknown: end the data backend, wait until it
            // is gone, then read the run row.
            let unknown = || {
                Uncommitted::Unknown(Refusal::TargetDatabase(format!(
                    "the commit's answer was lost ({}) and the import's run row could not be read: whether the import is committed is unknown; the next run's first step settles it",
                    crate::db::describe_connect_error(&e)
                )))
            };
            let Ok(other) = crate::db::connect(&url).await else {
                return Err(unknown());
            };
            let _ = sqlx::query("SELECT pg_terminate_backend($1, 5000)")
                .bind(pid)
                .execute(&other)
                .await;
            for _ in 0..100 {
                let gone: Result<bool, _> = sqlx::query_scalar(
                    "SELECT NOT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid = $1)",
                )
                .bind(pid)
                .fetch_one(&other)
                .await;
                if gone.unwrap_or(false) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            let row: Result<Option<Option<Vec<u8>>>, _> =
                sqlx::query_scalar("SELECT report_sha256 FROM import_run WHERE id = $1")
                    .bind(done.run_id)
                    .fetch_optional(&other)
                    .await;
            match row {
                Ok(Some(Some(h))) if h.as_slice() == done.report_sha256 => Ok(done),
                Ok(_) => Err(Uncommitted::Failed(Refusal::TargetDatabase(
                    "the commit's answer was lost and nothing was committed".to_owned(),
                ))),
                Err(_) => Err(unknown()),
            }
        }
    }
}
