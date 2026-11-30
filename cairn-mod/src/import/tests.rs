//! The import's run against an Ozone-shaped source: a database of
//! its own on the test server, beside the test's target database.

use std::sync::Arc;
use std::time::Duration;

use sqlx::{Connection, Executor, PgConnection, PgPool};

use super::refusal::{Live, Refusal};
use super::run::{Options, Outcome, Pause, run};
use super::source::LockTiming;
use super::version::OZONE_MIGRATIONS;
use crate::db::instance::InstanceLock;
use crate::db::locks::{INSTANCE_CLASS, INSTANCE_KEY};
use crate::testing::db_url;

/// An Ozone-shaped source: the migration tables, events and labels.
const FIXTURE: &str = r#"
CREATE TABLE kysely_migration (name varchar(255) PRIMARY KEY, timestamp varchar(255) NOT NULL);
CREATE TABLE kysely_migration_lock (id varchar(255) PRIMARY KEY, is_locked integer NOT NULL DEFAULT 0);
INSERT INTO kysely_migration_lock VALUES ('migration_lock', 0);
CREATE TABLE moderation_event (id serial PRIMARY KEY, action varchar NOT NULL,
    "subjectDid" varchar NOT NULL, comment varchar,
    "subjectType" varchar NOT NULL DEFAULT 'com.atproto.admin.defs#repoRef',
    "createdAt" varchar NOT NULL DEFAULT '2026-01-01T00:00:00.000Z',
    "createdBy" varchar NOT NULL DEFAULT 'did:plc:mod');
CREATE TABLE label (id bigserial PRIMARY KEY, src varchar NOT NULL, uri varchar NOT NULL,
    cid varchar NOT NULL, val varchar NOT NULL, neg boolean NOT NULL, cts varchar NOT NULL);
INSERT INTO moderation_event (action, "subjectDid", comment)
    SELECT 'tools.ozone.moderation.defs#modEventComment', 'did:plc:a', 'c' || g
    FROM generate_series(1, 20) g;
INSERT INTO label (src, uri, cid, val, neg, cts)
    SELECT 'did:web:labeler.test', 'did:plc:a' || g, '', 'spam', false, '2026-01-01T00:00:00.000Z'
    FROM generate_series(1, 20) g;
"#;

fn server_url() -> url::Url {
    url::Url::parse(&std::env::var("DATABASE_URL").expect("DATABASE_URL")).expect("URL")
}

async fn admin() -> PgConnection {
    PgConnection::connect(server_url().as_str())
        .await
        .expect("admin connection")
}

/// The source database beside a test's target.
struct Source {
    name: String,
    url: String,
}

impl Source {
    /// Create it, beside `target`, with the fixture and every known
    /// migration applied, and wait until no session of the setup is left.
    async fn new(target: &PgPool) -> Self {
        Self::with_create(target, "").await
    }

    /// As [`Self::new`], with `options` after `CREATE DATABASE <name>`.
    async fn with_create(target: &PgPool, options: &str) -> Self {
        let target_db: String = sqlx::query_scalar("SELECT current_database()::text")
            .fetch_one(target)
            .await
            .unwrap();
        let name = format!("{target_db}_src");
        let mut a = admin().await;
        a.execute(format!("DROP DATABASE IF EXISTS {name:?} WITH (FORCE)").as_str())
            .await
            .unwrap();
        a.execute(format!("CREATE DATABASE {name:?} {options}").as_str())
            .await
            .unwrap();
        let _ = a.close().await;
        let mut url = server_url();
        url.set_path(&name);
        let s = Self {
            name,
            url: url.to_string(),
        };
        let mut c = s.connect().await;
        c.execute(FIXTURE).await.unwrap();
        let names: Vec<String> = OZONE_MIGRATIONS.iter().map(|n| (*n).to_owned()).collect();
        sqlx::query("INSERT INTO kysely_migration SELECT unnest($1::text[]), '2026-01-01'")
            .bind(&names)
            .execute(&mut c)
            .await
            .unwrap();
        let _ = c.close().await;
        s.wait_quiet().await;
        s
    }

    async fn connect(&self) -> PgConnection {
        PgConnection::connect(&self.url).await.expect("source")
    }

    /// The source's client sessions whose `application_name` is like `like`.
    async fn sessions(&self, like: &str) -> i64 {
        let mut a = admin().await;
        let n: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity
             WHERE datname = $1 AND backend_type = 'client backend' AND application_name LIKE $2",
        )
        .bind(&self.name)
        .bind(like)
        .fetch_one(&mut a)
        .await
        .unwrap();
        let _ = a.close().await;
        n
    }

    /// Wait until no client session of the source is left.
    async fn wait_quiet(&self) {
        for _ in 0..100 {
            if self.sessions("%").await == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the source still has sessions");
    }

    /// Wait until no client session of the source but the importer's is
    /// left.
    async fn others_gone(&self) {
        let mut a = admin().await;
        for _ in 0..100 {
            let n: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity
                 WHERE datname = $1 AND backend_type = 'client backend'
                   AND application_name NOT LIKE 'cairn-import-%'",
            )
            .bind(&self.name)
            .fetch_one(&mut a)
            .await
            .unwrap();
            if n == 0 {
                let _ = a.close().await;
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the source still has other sessions");
    }

    /// A login role on the server, with password `pw`, and this source's
    /// URL as it.
    async fn role(&self) -> (String, String) {
        let role = format!("cairn_imp_{}", &self.name[12..24]);
        let mut a = admin().await;
        a.execute(format!("DROP ROLE IF EXISTS {role}").as_str())
            .await
            .unwrap();
        a.execute(format!("CREATE ROLE {role} LOGIN PASSWORD 'pw'").as_str())
            .await
            .unwrap();
        let _ = a.close().await;
        let mut url = url::Url::parse(&self.url).unwrap();
        url.set_username(&role).unwrap();
        url.set_password(Some("pw")).unwrap();
        (role, url.to_string())
    }

    /// Wait until the importer's sessions are gone.
    async fn importer_gone(&self) {
        for _ in 0..100 {
            if self.sessions("cairn-import-%").await == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the importer's source sessions are still there");
    }

    /// Wait until the importer holds its `SHARE` locks.
    async fn wait_locked(&self) {
        let mut a = admin().await;
        // 30 s: under a full suite's load a run's start can take seconds.
        for _ in 0..600 {
            let n: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid
                 WHERE a.datname = $1 AND a.application_name LIKE 'cairn-import-%'
                   AND l.mode = 'ShareLock' AND l.granted",
            )
            .bind(&self.name)
            .fetch_one(&mut a)
            .await
            .unwrap();
            if n >= 4 {
                let _ = a.close().await;
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the importer never held its locks");
    }

    async fn has_sqlx_migrations(&self) -> bool {
        let mut c = self.connect().await;
        let n: i64 =
            sqlx::query_scalar("SELECT count(*) FROM pg_class WHERE relname = '_sqlx_migrations'")
                .fetch_one(&mut c)
                .await
                .unwrap();
        let _ = c.close().await;
        self.wait_quiet().await;
        n > 0
    }

    async fn drop(self) {
        let mut a = admin().await;
        a.execute(format!("DROP DATABASE IF EXISTS {:?} WITH (FORCE)", self.name).as_str())
            .await
            .unwrap();
        let _ = a.close().await;
    }
}

/// Fast options for a test: a 2 s window, readings every 300 ms, 2 s lock
/// waits.
fn options(source: &Source, target_url: String) -> Options {
    let mut o = Options::new(source.url.clone(), "public".to_owned(), target_url);
    o.dry_run = true;
    o.quiet_window = Duration::from_secs(2);
    o.watch_interval = Duration::from_millis(300);
    o.locks = LockTiming {
        lock_timeout: Duration::from_secs(2),
        budget: Duration::from_secs(6),
    };
    o
}

type RunHandle = tokio::task::JoinHandle<Result<Outcome, super::refusal::Failure>>;

/// Wait until `run` holds its `SHARE` locks; a run that ends first fails the
/// test with its result.
async fn locked(source: &Source, run: &mut RunHandle) {
    tokio::select! {
        r = run => panic!(
            "the run ended before it held its locks: {}",
            match r {
                Ok(Ok(o)) => format!("accepted: {o:?}"),
                Ok(Err(f)) => f.to_string(),
                Err(e) => e.to_string(),
            }
        ),
        () = source.wait_locked() => {}
    }
}

async fn refused(opts: Options) -> Refusal {
    match run(opts).await {
        Ok(o) => panic!("expected a refusal, got {o:?}"),
        Err(f) => f.refusal,
    }
}

/// Whether the instance lock of the database at `url` is free.
async fn lock_free(url: &str) -> bool {
    match InstanceLock::try_acquire(url).await.expect("reachable") {
        Some(l) => {
            l.release().await;
            true
        }
        None => false,
    }
}

/// The backend holding the instance lock in `pool`'s database.
async fn lock_backend(pool: &PgPool) -> i32 {
    for _ in 0..200 {
        let pid: Option<i32> = sqlx::query_scalar(
            "SELECT pid FROM pg_locks
             WHERE locktype = 'advisory' AND granted AND classid = $1::oid AND objid = $2::oid
               AND database = (SELECT oid FROM pg_database WHERE datname = current_database())",
        )
        .bind(i64::from(INSTANCE_CLASS))
        .bind(i64::from(INSTANCE_KEY))
        .fetch_optional(pool)
        .await
        .unwrap();
        if let Some(p) = pid {
            return p;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("no instance lock held");
}

async fn kill(pool: &PgPool, pid: i32) {
    let _: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1)")
        .bind(pid)
        .fetch_one(pool)
        .await
        .unwrap();
}

/// A quiet source is read, its locks and sessions end with the run, and the
/// target, migrated but empty, is accepted. The ages of Ozone's last
/// strike-expiry run and report statistics are read as evidence, from
/// either form of stored time.
#[crate::testing::cairn_test]
async fn a_quiet_source_is_read_and_left_as_it_was(pool: PgPool) {
    let source = Source::new(&pool).await;
    let target = db_url(&pool).await;
    let mut c = source.connect().await;
    c.execute(
        r#"CREATE TABLE job_cursor (job text PRIMARY KEY, cursor text,
               "updatedAt" text NOT NULL DEFAULT clock_timestamp()::text);
           INSERT INTO job_cursor (job, cursor) VALUES ('strike_expiry', '2026-01-01T00:00:00.000Z'),
               ('queue_router', NULL);
           CREATE TABLE report_stat (id serial PRIMARY KEY, "computedAt" varchar NOT NULL,
               date varchar NOT NULL);
           INSERT INTO report_stat ("computedAt", date) VALUES
               (to_char(clock_timestamp() AT TIME ZONE 'utc' - interval '90 seconds', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
                to_char(clock_timestamp() AT TIME ZONE 'utc', 'YYYY-MM-DD')),
               ('2020-01-01T00:00:00.000Z', '2020-01-01')"#,
    )
    .await
    .unwrap();
    let _ = c.close().await;
    source.wait_quiet().await;
    let o: Outcome = run(options(&source, target.clone()))
        .await
        .expect("accepted");
    assert_eq!(o.version.newest, OZONE_MIGRATIONS[55]);
    assert!(o.version.prefix && o.version.unknown.is_empty());
    assert_eq!(o.tables, 6);
    assert_eq!(o.encoding, "UTF8");
    assert_eq!(
        (o.at_snapshot.event, o.at_snapshot.label),
        (Some(20), Some(20))
    );
    assert_eq!(o.at_snapshot.label_seq, Some((20, true)));
    assert_eq!(o.at_check.event, Some(20));
    let jobs: Vec<&str> = o
        .at_snapshot
        .job_cursors
        .iter()
        .map(|j| j.0.as_str())
        .collect();
    assert_eq!(jobs, ["queue_router", "strike_expiry"]);
    assert_eq!(o.at_check.job_cursors, o.at_snapshot.job_cursors);
    let strike = o
        .ages
        .strike_expiry
        .expect("a timestamptz's text form parses")
        .num_seconds();
    assert!((0..60).contains(&strike), "{strike}");
    let stats = o.ages.report_stat.expect("today's row").num_seconds();
    assert!((90..150).contains(&stats), "{stats}");
    source.importer_gone().await;
    assert!(lock_free(&target).await, "the lock is released");
    assert!(!source.has_sqlx_migrations().await);
    source.drop().await;
}

/// A target that is the source is refused before anything is read, locked
/// or written, however its URL spells the database and whatever its role
/// may see.
#[crate::testing::cairn_test(migrations = false)]
async fn a_target_that_is_the_source_is_refused_first(pool: PgPool) {
    let source = Source::new(&pool).await;
    let mut same = options(&source, source.url.clone());
    same.dry_run = false;
    let r = refused(same).await;
    assert!(matches!(r, Refusal::TargetIsSource { .. }), "{r}");
    assert_eq!(r.exit_code(), 65);
    assert!(!r.to_string().contains(":cairn@"), "no credential: {r}");
    assert!(!source.has_sqlx_migrations().await);
    assert!(lock_free(&source.url).await, "the lock is released");
    source.importer_gone().await;

    // Another spelling of the same host.
    let mut other = url::Url::parse(&source.url).unwrap();
    let host = other.host_str().unwrap().to_owned();
    let swapped = if host == "localhost" {
        "127.0.0.1"
    } else {
        "localhost"
    };
    other.set_host(Some(swapped)).unwrap();
    let r = refused(options(&source, other.to_string())).await;
    assert!(matches!(r, Refusal::TargetIsSource { .. }), "{r}");

    // A role without pg_read_all_stats, on the target side.
    let role = format!("cairn_imp_{}", &source.name[12..24]);
    let mut a = admin().await;
    a.execute(format!("DROP ROLE IF EXISTS {role}").as_str())
        .await
        .unwrap();
    a.execute(format!("CREATE ROLE {role} LOGIN PASSWORD 'pw'").as_str())
        .await
        .unwrap();
    let mut as_role = url::Url::parse(&source.url).unwrap();
    as_role.set_username(&role).unwrap();
    as_role.set_password(Some("pw")).unwrap();
    let r = refused(options(&source, as_role.to_string())).await;
    assert!(matches!(r, Refusal::TargetIsSource { .. }), "{r}");
    assert!(!source.has_sqlx_migrations().await);
    source.importer_gone().await;
    source.drop().await;
    a.execute(format!("DROP ROLE IF EXISTS {role}").as_str())
        .await
        .unwrap();
    let _ = a.close().await;
}

/// The target's refusals: a held lock, an unreachable server, a non-empty
/// database; and the source's: unreachable, not Ozone, too new.
#[crate::testing::cairn_test]
async fn the_targets_and_sources_refusals(pool: PgPool) {
    let source = Source::new(&pool).await;
    let target = db_url(&pool).await;

    let held = InstanceLock::try_acquire(&target).await.unwrap().unwrap();
    let r = refused(options(&source, target.clone())).await;
    assert!(matches!(r, Refusal::InstanceBusy), "{r}");
    held.release().await;

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let down = format!("postgres://u:pw@127.0.0.1:{port}/x");
    let r = refused(options(&source, down.clone())).await;
    assert!(matches!(r, Refusal::TargetUnreachable(_)), "{r}");
    assert_eq!(r.exit_code(), 69);

    let mut o = options(&source, target.clone());
    o.source_url = down;
    let r = refused(o).await;
    assert!(matches!(r, Refusal::SourceUnreachable(_)), "{r}");
    assert_eq!(r.exit_code(), 69);
    assert!(lock_free(&target).await);

    let mut o = options(&source, target.clone());
    o.source_schema = "ozone".to_owned();
    let r = refused(o).await;
    assert!(matches!(r, Refusal::SourceNotOzone(_)), "{r}");

    let mut c = source.connect().await;
    sqlx::query("INSERT INTO kysely_migration VALUES ('_20990101T000000000Z', 'x')")
        .execute(&mut c)
        .await
        .unwrap();
    let _ = c.close().await;
    source.wait_quiet().await;
    let r = refused(options(&source, target.clone())).await;
    assert!(
        matches!(&r, Refusal::SourceTooNew(n) if n == &["_20990101T000000000Z"]),
        "{r}"
    );
    let mut o = options(&source, target.clone());
    o.allow_newer = true;
    let v = run(o).await.expect("accepted with --allow-newer").version;
    assert_eq!(v.unknown, ["_20990101T000000000Z"]);

    crate::auth::roles::add_member(
        &pool,
        "did:plc:adminzaaaaaaaaaaaaaaaaaa",
        crate::auth::roles::Role::Admin,
    )
    .await
    .unwrap();
    let r = refused(options(&source, target.clone())).await;
    assert!(
        matches!(&r, Refusal::TargetNotEmpty(t) if t == "member"),
        "{r}"
    );
    assert!(lock_free(&target).await);
    source.importer_gone().await;
    source.drop().await;
}

/// An idle second session on the source refuses, and its details are named.
#[crate::testing::cairn_test(migrations = false)]
async fn another_session_on_the_source_is_refused(pool: PgPool) {
    let source = Source::new(&pool).await;
    let target = db_url(&pool).await;
    let mut idle = source.connect().await;
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut idle)
        .await
        .unwrap();
    let r = refused(options(&source, target.clone())).await;
    match &r {
        Refusal::SourceLive(Live::ClientBackends(b)) => {
            assert_eq!(b.iter().map(|b| b.pid).collect::<Vec<_>>(), [pid]);
        }
        other => panic!("{other}"),
    }
    assert_eq!(r.exit_code(), 65);
    source.importer_gone().await;
    assert!(lock_free(&target).await);
    let _ = idle.close().await;
    source.drop().await;
}

/// An open write's row lock makes the `SHARE` lock time out; the holder is
/// named.
#[crate::testing::cairn_test(migrations = false)]
async fn an_open_write_times_the_lock_out(pool: PgPool) {
    let source = Source::new(&pool).await;
    let target = db_url(&pool).await;
    let mut writer = source.connect().await;
    writer.execute("BEGIN").await.unwrap();
    writer
        .execute("UPDATE label SET neg = neg WHERE id = 1")
        .await
        .unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut writer)
        .await
        .unwrap();
    let r = refused(options(&source, target.clone())).await;
    match &r {
        Refusal::SourceLive(Live::LockTimeout { table, holders }) => {
            assert_eq!(table, "label");
            assert!(holders.iter().any(|h| h.pid == pid), "{r}");
        }
        other => panic!("{other}"),
    }
    source.importer_gone().await;
    assert!(lock_free(&target).await);
    writer.execute("ROLLBACK").await.unwrap();
    let _ = writer.close().await;
    source.drop().await;
}

/// A writer that connects once the locks are held waits, is refused within
/// a reading, its open target transaction is ended, and once the importer's
/// source transaction has ended the row commits to the source.
#[crate::testing::cairn_test(migrations = false)]
async fn a_writer_during_the_watch_is_refused_and_then_commits(pool: PgPool) {
    let source = Source::new(&pool).await;
    let target = db_url(&pool).await;
    let mut o = options(&source, target.clone());
    o.quiet_window = Duration::from_secs(60);
    o.hooks.open_target_tx = true;
    let mut run = tokio::spawn(run(o));
    locked(&source, &mut run).await;
    let url = source.url.clone();
    let writer = tokio::spawn(async move {
        let mut c = PgConnection::connect(&url).await.unwrap();
        sqlx::query(
            "INSERT INTO moderation_event (action, \"subjectDid\") VALUES ('x', 'did:plc:b')",
        )
        .execute(&mut c)
        .await
        .unwrap();
        let _ = c.close().await;
    });
    let r = tokio::time::timeout(Duration::from_secs(10), run)
        .await
        .expect("refused within seconds")
        .unwrap()
        .expect_err("refused")
        .refusal;
    assert!(
        matches!(
            r,
            Refusal::SourceLive(Live::Waiters(_) | Live::ClientBackends(_))
        ),
        "{r}"
    );
    tokio::time::timeout(Duration::from_secs(10), writer)
        .await
        .expect("the write goes through once the importer has gone")
        .unwrap();
    let mut c = source.connect().await;
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM moderation_event")
        .fetch_one(&mut c)
        .await
        .unwrap();
    assert_eq!(n, 21);
    let _ = c.close().await;
    source.importer_gone().await;
    let open: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_stat_activity
         WHERE datname = current_database() AND state LIKE 'idle in transaction%'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(open, 0, "the target transaction was ended");
    assert!(lock_free(&target).await);
    source.drop().await;
}

/// A waiting lock request on the source is read as a waiter, with its mode
/// and relation, beside its session.
#[crate::testing::cairn_test(migrations = false)]
async fn a_waiting_write_is_read_as_a_waiter(pool: PgPool) {
    let source = Source::new(&pool).await;
    let mut holder = source.connect().await;
    holder.execute("BEGIN").await.unwrap();
    holder
        .execute("LOCK TABLE label IN SHARE MODE")
        .await
        .unwrap();
    let held_by: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut holder)
        .await
        .unwrap();
    let url = source.url.clone();
    let writer = tokio::spawn(async move {
        let mut c = PgConnection::connect(&url).await.unwrap();
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut c)
            .await
            .unwrap();
        let w = tokio::spawn(async move {
            sqlx::query("DELETE FROM label WHERE id = 1")
                .execute(&mut c)
                .await
                .unwrap();
            let _ = c.close().await;
        });
        (pid, w)
    });
    let (writer_pid, insert) = writer.await.unwrap();
    let mut watch = super::source::connect(
        &source.url,
        "public",
        "cairn-import-watch-test",
        super::source::Kind::Watch,
        LockTiming::default(),
    )
    .await
    .unwrap();
    let schema_oid: i64 =
        sqlx::query_scalar("SELECT oid::bigint FROM pg_namespace WHERE nspname = 'public'")
            .fetch_one(&mut watch.conn)
            .await
            .unwrap();
    let own = [held_by, watch.pid];
    let mut seen = None;
    for _ in 0..100 {
        let r = super::watch::reading(&mut watch.conn, schema_oid, &own)
            .await
            .unwrap();
        if !r.waiters.is_empty() {
            seen = Some(r);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let r = seen.expect("the waiter is seen");
    assert_eq!(r.waiters.len(), 1, "{r:?}");
    let w = &r.waiters[0];
    assert_eq!(
        (w.pid, w.relation.as_str(), w.mode.as_str()),
        (writer_pid, "label", "RowExclusiveLock")
    );
    assert!(r.clients.iter().any(|b| b.pid == writer_pid));
    assert!(
        !r.clients.iter().any(|b| own.contains(&b.pid)),
        "own sessions not counted"
    );
    holder.execute("ROLLBACK").await.unwrap();
    insert.await.unwrap();
    let _ = holder.close().await;
    drop(watch);
    source.drop().await;
}

/// A schema change while helpers read is refused within a reading, with the
/// import task stalled: the watch ends the importer's source backends
/// itself, and the change then completes.
#[crate::testing::cairn_test(migrations = false)]
async fn a_schema_change_mid_read_is_refused_without_the_import_task(pool: PgPool) {
    let source = Source::new(&pool).await;
    let target = db_url(&pool).await;
    let mut o = options(&source, target.clone());
    o.quiet_window = Duration::from_secs(60);
    o.hooks.helpers_then_stall = Some("label".to_owned());
    let mut run = tokio::spawn(run(o));
    locked(&source, &mut run).await;
    // The main connection, two helpers and the watch.
    for _ in 0..200 {
        if source.sessions("cairn-import-%").await >= 4 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let url = source.url.clone();
    let alter = tokio::spawn(async move {
        let mut c = PgConnection::connect(&url).await.unwrap();
        c.execute("ALTER TABLE label ADD COLUMN extra integer")
            .await
            .unwrap();
        let _ = c.close().await;
    });
    let r = tokio::time::timeout(Duration::from_secs(10), run)
        .await
        .expect("refused without the stalled import task")
        .unwrap()
        .expect_err("refused")
        .refusal;
    assert!(
        matches!(
            r,
            Refusal::SourceLive(Live::Waiters(_) | Live::ClientBackends(_))
        ),
        "{r}"
    );
    source.importer_gone().await;
    tokio::time::timeout(Duration::from_secs(10), alter)
        .await
        .expect("the change completes")
        .unwrap();
    assert!(lock_free(&target).await);
    source.drop().await;
}

/// The instance lock's session lost before the watch starts, while it
/// runs, and after it stops: each is exit 70, and the importer's source
/// sessions end.
#[crate::testing::cairn_test(migrations = false)]
async fn a_lost_instance_lock_is_exit_70_at_each_stage(pool: PgPool) {
    let source = Source::new(&pool).await;
    let target = db_url(&pool).await;
    for stage in ["before the watch", "in the watch", "before the commit"] {
        let mut o = options(&source, target.clone());
        match stage {
            "before the watch" => o.hooks.pause_before_watch = Some(Duration::from_secs(20)),
            "in the watch" => o.quiet_window = Duration::from_secs(30),
            _ => {
                o.quiet_window = Duration::from_secs(1);
                o.hooks.pause_before_commit = Some(Duration::from_secs(20));
            }
        }
        let mut run = tokio::spawn(run(o));
        locked(&source, &mut run).await;
        if stage == "before the commit" {
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
        kill(&pool, lock_backend(&pool).await).await;
        let r = tokio::time::timeout(Duration::from_secs(15), run)
            .await
            .unwrap_or_else(|_| panic!("{stage}: ended within seconds"))
            .unwrap()
            .expect_err("refused")
            .refusal;
        assert!(matches!(r, Refusal::InstanceLockLost(_)), "{stage}: {r}");
        assert_eq!(r.exit_code(), 70, "{stage}");
        source.importer_gone().await;
        assert!(lock_free(&target).await, "{stage}");
    }
    source.drop().await;
}

/// The identity, key and config steps inside a run: a crashed run's file
/// is removed in the first step, the files are written under the marker during the
/// watch, and every ending before a commit removes them, a lost lock's
/// included.
#[crate::testing::cairn_test(migrations = false)]
async fn the_runs_files_are_made_and_removed_by_their_identity(pool: PgPool) {
    use super::files::{Planned, SECRET_MODE, create_all};
    use super::marker::MARKER_NAME;
    let source = Source::new(&pool).await;
    let target = db_url(&pool).await;
    let dir = std::path::absolute(crate::testing::temp_path("import-files")).unwrap();
    std::fs::create_dir_all(&dir).unwrap();
    // A crashed run's config, which does not parse.
    let crashed = create_all(
        &dir,
        &[Planned::new(
            dir.join("cairn.toml"),
            SECRET_MODE,
            b"not toml = =",
        )],
    )
    .unwrap();
    std::mem::forget(crashed);
    let (_stub, net) = super::setup::tests::net().await;
    let mut o = options(&source, target.clone());
    o.dry_run = false;
    o.setup = Some(super::setup::tests::inputs(&dir, &[]));
    o.net = Some(net.clone());
    let outcome = run(o).await.expect("accepted");
    assert_eq!(
        outcome.recovered.as_ref().map(|r| r.removed.clone()),
        Some(vec![dir.join("cairn.toml")])
    );
    let plan = outcome.plan.expect("planned");
    assert!(plan.generated && !plan.fetched);
    assert_eq!(plan.files.len(), 4);
    // Committed: the files are the import's, and only the marker went.
    let committed = outcome.committed.expect("committed");
    assert!(committed.run_id > 0);
    assert!(outcome.files_left.is_empty(), "{:?}", outcome.files_left);
    assert!(dir.join("cairn.toml").exists() && dir.join("label.key").exists());
    assert!(!dir.join(MARKER_NAME).exists());
    let events: i64 = sqlx::query_scalar("SELECT count(*) FROM moderation_event")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(events, 20, "every source event imported");
    let clean = crate::db::audit::verify(&pool).await.unwrap();
    assert!(clean.is_clean(), "{clean:?}");
    source.importer_gone().await;
    // An empty target and free paths again, for the next run.
    pool.execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public")
        .await
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // The lock lost while the watch runs, after the files are made.
    let mut o = options(&source, target.clone());
    o.dry_run = false;
    o.quiet_window = Duration::from_secs(30);
    o.setup = Some(super::setup::tests::inputs(&dir, &[]));
    o.net = Some(net);
    let mut run = tokio::spawn(run(o));
    locked(&source, &mut run).await;
    for _ in 0..200 {
        if dir.join(MARKER_NAME).exists() && dir.join("cairn.toml").exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(dir.join("cairn.toml").exists(), "the files were made");
    kill(&pool, lock_backend(&pool).await).await;
    let f = tokio::time::timeout(Duration::from_secs(15), run)
        .await
        .expect("ended")
        .unwrap()
        .expect_err("refused");
    assert!(matches!(f.refusal, Refusal::InstanceLockLost(_)), "{f}");
    assert!(!dir.join("cairn.toml").exists() && !dir.join(MARKER_NAME).exists());
    assert!(!dir.join("label.key").exists());
    source.importer_gone().await;
    assert!(lock_free(&target).await);
    let _ = std::fs::remove_dir_all(&dir);
    source.drop().await;
}

/// A source role that cannot read a table, then one that can read but not
/// lock, each refused by name before any lock.
#[crate::testing::cairn_test(migrations = false)]
async fn a_source_role_without_the_grants_is_refused_by_name(pool: PgPool) {
    let source = Source::new(&pool).await;
    let target = db_url(&pool).await;
    let role = format!("cairn_imp_{}", &source.name[12..24]);
    let mut a = admin().await;
    a.execute(format!("DROP ROLE IF EXISTS {role}").as_str())
        .await
        .unwrap();
    a.execute(format!("CREATE ROLE {role} LOGIN PASSWORD 'pw'").as_str())
        .await
        .unwrap();
    let mut c = source.connect().await;
    c.execute(
        format!(
            "GRANT SELECT ON kysely_migration, kysely_migration_lock, moderation_event TO {role};
             GRANT SELECT ON SEQUENCE label_id_seq TO {role}"
        )
        .as_str(),
    )
    .await
    .unwrap();
    let mut as_role = url::Url::parse(&source.url).unwrap();
    as_role.set_username(&role).unwrap();
    as_role.set_password(Some("pw")).unwrap();
    let mut o = options(&source, target.clone());
    o.source_url = as_role.to_string();
    let r = refused(o.clone()).await;
    match &r {
        Refusal::SourceSelectDenied(d) => {
            assert_eq!(d.tables, ["label"]);
            assert!(!d.schema_usage && !d.sequence && d.row_security.is_empty());
        }
        other => panic!("{other}"),
    }
    c.execute(format!("GRANT SELECT ON label TO {role}").as_str())
        .await
        .unwrap();
    let _ = c.close().await;
    source.wait_quiet().await;
    let r = refused(o).await;
    assert!(
        matches!(&r, Refusal::SourceLockDenied(t) if t == "kysely_migration"),
        "{r}"
    );
    source.importer_gone().await;
    assert!(lock_free(&target).await);
    source.drop().await;
    a.execute(format!("DROP ROLE IF EXISTS {role}").as_str())
        .await
        .unwrap();
    let _ = a.close().await;
}

async fn drop_role(role: &str) {
    let mut a = admin().await;
    a.execute(format!("DROP ROLE IF EXISTS {role}").as_str())
        .await
        .unwrap();
    let _ = a.close().await;
}

/// Row-level security enabled after the catalog check: the read that meets
/// it is refused by name, not read as an empty table.
#[crate::testing::cairn_test(migrations = false)]
async fn row_security_enabled_after_the_check_is_select_denied(pool: PgPool) {
    let source = Source::new(&pool).await;
    let target = db_url(&pool).await;
    let (role, as_role) = source.role().await;
    let mut c = source.connect().await;
    c.execute(
        format!(
            "GRANT SELECT, UPDATE ON ALL TABLES IN SCHEMA public TO {role};
             GRANT SELECT ON SEQUENCE label_id_seq TO {role}"
        )
        .as_str(),
    )
    .await
    .unwrap();
    let _ = c.close().await;
    source.wait_quiet().await;

    let pause = Arc::new(Pause::default());
    let mut o = options(&source, target.clone());
    o.source_url = as_role;
    o.hooks.pause_after_catalog = Some(Arc::clone(&pause));
    let run = tokio::spawn(run(o));
    pause.reached.notified().await;
    let mut c = source.connect().await;
    c.execute("ALTER TABLE label ENABLE ROW LEVEL SECURITY")
        .await
        .unwrap();
    let _ = c.close().await;
    source.others_gone().await;
    pause.resume.notify_one();
    let r = tokio::time::timeout(Duration::from_secs(20), run)
        .await
        .expect("ended")
        .unwrap()
        .expect_err("refused")
        .refusal;
    match &r {
        Refusal::SourceSelectDenied(d) => {
            assert_eq!(d.row_security, ["label"], "{r}");
            assert!(d.tables.is_empty() && !d.schema_usage && !d.sequence);
        }
        other => panic!("{other}"),
    }
    assert_eq!(r.exit_code(), 65);
    source.importer_gone().await;
    assert!(lock_free(&target).await);
    source.drop().await;
    drop_role(&role).await;
}

/// A helper whose `ACCESS SHARE` locks queue behind a waiting schema change
/// is refused, naming the waiter.
#[crate::testing::cairn_test(migrations = false)]
async fn a_helper_queued_behind_a_waiter_names_it(pool: PgPool) {
    let source = Source::new(&pool).await;
    let timing = LockTiming {
        lock_timeout: Duration::from_secs(2),
        budget: Duration::from_secs(6),
    };
    let mut src =
        super::source::Source::open(&source.url, "public", &super::source::nonce_name(), timing)
            .await
            .unwrap();
    let catalog = src.catalog().await.unwrap();
    let mut watch = src.open_watch().await.unwrap();
    let own = [src.conn.pid, watch.pid];
    let snapshot = src
        .lock_and_snapshot(&mut watch, &own, &catalog)
        .await
        .unwrap();
    let url = source.url.clone();
    let alter = tokio::spawn(async move {
        let mut c = PgConnection::connect(&url).await.unwrap();
        c.execute("ALTER TABLE label ADD COLUMN extra integer")
            .await
            .unwrap();
        let _ = c.close().await;
    });
    let mut a = admin().await;
    let mut alter_pid = None;
    for _ in 0..200 {
        alter_pid = sqlx::query_scalar(
            "SELECT l.pid FROM pg_locks l JOIN pg_database d ON d.oid = l.database
             WHERE d.datname = $1 AND NOT l.granted AND l.mode = 'AccessExclusiveLock'",
        )
        .bind(&source.name)
        .fetch_optional(&mut a)
        .await
        .unwrap();
        if alter_pid.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let _ = a.close().await;
    let alter_pid: i32 = alter_pid.expect("the change waits on the SHARE lock");
    let registry = super::watch::Registry::default();
    for pid in own {
        registry.add_source(pid);
    }
    let r = snapshot
        .helper(&registry)
        .await
        .expect_err("the helper's locks time out");
    match &r {
        Refusal::SourceLive(Live::HelperLock { waiters }) => {
            assert!(
                waiters
                    .iter()
                    .any(|w| w.pid == alter_pid && w.mode == "AccessExclusiveLock"),
                "{r}"
            );
            assert!(r.to_string().contains(&format!("pid {alter_pid}")), "{r}");
        }
        other => panic!("{other}"),
    }
    snapshot.end().await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), alter)
        .await
        .expect("the change completes once the snapshot ends")
        .unwrap();
    drop(watch);
    source.drop().await;
}

/// A `SQL_ASCII` source is read when every value is UTF-8, and refused,
/// naming each value that is not by table, key and column, when one is.
#[crate::testing::cairn_test(migrations = false)]
async fn a_sql_ascii_source_is_checked_value_by_value(pool: PgPool) {
    let source = Source::with_create(
        &pool,
        "ENCODING 'SQL_ASCII' LC_COLLATE 'C' LC_CTYPE 'C' TEMPLATE template0",
    )
    .await;
    let target = db_url(&pool).await;
    let o = run(options(&source, target.clone()))
        .await
        .expect("a SQL_ASCII source of UTF-8 values is read");
    assert_eq!(o.encoding, "SQL_ASCII");
    source.importer_gone().await;

    let mut c = source.connect().await;
    c.execute(
        "UPDATE label SET val = convert_from('\\xff'::bytea, 'SQL_ASCII') WHERE id = 3;
         UPDATE moderation_event SET comment = convert_from('\\xc328'::bytea, 'SQL_ASCII') WHERE id = 5;
         UPDATE moderation_event SET comment = convert_from('\\xc3a9'::bytea, 'SQL_ASCII') WHERE id = 6",
    )
    .await
    .unwrap();
    let _ = c.close().await;
    source.wait_quiet().await;
    let r = refused(options(&source, target.clone())).await;
    match &r {
        Refusal::SourceEncoding(bad) => {
            let got: Vec<(&str, &str, &str)> = bad
                .iter()
                .map(|b| (b.table.as_str(), b.key.as_str(), b.column.as_str()))
                .collect();
            assert_eq!(
                got,
                [
                    ("label", "id=3", "val"),
                    ("moderation_event", "id=5", "comment")
                ],
                "a valid two-byte value (id 6) is not listed"
            );
        }
        other => panic!("{other}"),
    }
    assert_eq!(r.exit_code(), 65);
    source.importer_gone().await;
    assert!(lock_free(&target).await);
    source.drop().await;
}

/// Set a server setting and reload, or reset it with `None`.
async fn server_setting(name: &str, value: Option<&str>) {
    let mut a = admin().await;
    let sql = match value {
        Some(v) => format!("ALTER SYSTEM SET {name} = '{v}'"),
        None => format!("ALTER SYSTEM RESET {name}"),
    };
    a.execute(sql.as_str()).await.unwrap();
    a.execute("SELECT pg_reload_conf()").await.unwrap();
    let _ = a.close().await;
}

/// A hot standby source is refused before any lock. It needs a standby
/// server, which the test server is not: run it with
/// `CAIRN_TEST_STANDBY_URL` naming a database on one.
#[crate::testing::cairn_test(migrations = false)]
#[ignore = "needs a hot standby server: set CAIRN_TEST_STANDBY_URL and run with --ignored"]
async fn a_standby_source_is_refused(pool: PgPool) {
    let standby = std::env::var("CAIRN_TEST_STANDBY_URL").expect("CAIRN_TEST_STANDBY_URL");
    let target = db_url(&pool).await;
    let mut o = Options::new(standby, "public".to_owned(), target.clone());
    o.dry_run = true;
    let r = refused(o).await;
    assert!(matches!(r, Refusal::SourceStandby), "{r}");
    assert_eq!(r.exit_code(), 65);
    assert!(lock_free(&target).await);
}

/// An autovacuum working on a source table when the `SHARE` lock is asked
/// for is cancelled, and the lock granted: the run is accepted. It changes
/// a server-wide setting and waits for autovacuum, so it runs alone.
#[crate::testing::cairn_test(migrations = false)]
#[ignore = "sets autovacuum_naptime server-wide and waits on autovacuum: run alone with --ignored"]
async fn an_autovacuum_in_the_way_of_the_lock_is_cancelled(pool: PgPool) {
    let source = Source::new(&pool).await;
    let target = db_url(&pool).await;
    let mut c = source.connect().await;
    c.execute(
        "ALTER TABLE label SET (autovacuum_vacuum_threshold = 0, autovacuum_vacuum_scale_factor = 0,
                                autovacuum_analyze_threshold = 1000000000,
                                autovacuum_vacuum_cost_delay = 100, autovacuum_vacuum_cost_limit = 1);
         INSERT INTO label (src, uri, cid, val, neg, cts)
             SELECT 'did:web:labeler.test', 'did:plc:b' || g, '', 'spam', false, '2026-01-01T00:00:00.000Z'
             FROM generate_series(1, 20000) g;
         DELETE FROM label WHERE id > 20",
    )
    .await
    .unwrap();
    let _ = c.close().await;
    source.wait_quiet().await;
    server_setting("autovacuum_naptime", Some("1s")).await;
    let mut a = admin().await;
    let mut vacuuming = false;
    for _ in 0..1200 {
        vacuuming = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_progress_vacuum WHERE datname = $1)",
        )
        .bind(&source.name)
        .fetch_one(&mut a)
        .await
        .unwrap();
        if vacuuming {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let _ = a.close().await;
    assert!(vacuuming, "autovacuum started on the source");
    let mut o = options(&source, target.clone());
    o.locks = LockTiming::default();
    let accepted = run(o).await;
    server_setting("autovacuum_naptime", None).await;
    accepted.expect("the autovacuum is cancelled and the lock granted");
    source.importer_gone().await;
    source.drop().await;
}

/// An anti-wraparound autovacuum that waits on a locked table is logged and
/// left waiting, not refused, when the role can see it is one. Forced by a
/// low `autovacuum_freeze_max_age` on one table and 100 001 transaction ids
/// spent elsewhere; it changes a server-wide setting, so it runs alone.
#[crate::testing::cairn_test(migrations = false)]
#[ignore = "sets autovacuum_naptime server-wide and spends 100 001 transaction ids: run alone with --ignored"]
async fn an_anti_wraparound_autovacuum_waiting_is_not_refused(pool: PgPool) {
    let source = Source::new(&pool).await;
    let target = db_url(&pool).await;
    let mut c = source.connect().await;
    c.execute("ALTER TABLE label SET (autovacuum_freeze_max_age = 100000)")
        .await
        .unwrap();
    let _ = c.close().await;
    source.wait_quiet().await;
    server_setting("autovacuum_naptime", Some("1s")).await;
    let mut o = options(&source, target.clone());
    o.quiet_window = Duration::from_secs(45);
    let mut run = tokio::spawn(run(o));
    locked(&source, &mut run).await;
    // Transaction ids are the cluster's: spent on the target's database,
    // never the source's, where a session would be refused.
    let mut spenders = Vec::new();
    for _ in 0..8 {
        let pool = pool.clone();
        spenders.push(tokio::spawn(async move {
            for _ in 0..12_501 {
                sqlx::query("SELECT pg_current_xact_id()")
                    .execute(&pool)
                    .await
                    .unwrap();
            }
        }));
    }
    for s in spenders {
        s.await.unwrap();
    }
    let mut a = admin().await;
    let mut seen = false;
    for _ in 0..600 {
        seen = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_locks l JOIN pg_stat_activity s ON s.pid = l.pid
                            WHERE s.datname = $1 AND s.backend_type = 'autovacuum worker'
                              AND NOT l.granted)",
        )
        .bind(&source.name)
        .fetch_one(&mut a)
        .await
        .unwrap();
        if seen {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let _ = a.close().await;
    let outcome = tokio::time::timeout(Duration::from_secs(90), run)
        .await
        .expect("ended")
        .unwrap();
    server_setting("autovacuum_naptime", None).await;
    assert!(
        seen,
        "an anti-wraparound autovacuum waited on a locked table"
    );
    outcome.expect("a waiting autovacuum worker is not refused");
    source.importer_gone().await;
    source.drop().await;
}
