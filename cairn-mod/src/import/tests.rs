//! The import's first steps against an Ozone-shaped source: a database of
//! its own on the test server, beside the test's target database.

use std::time::Duration;

use sqlx::{Connection, Executor, PgConnection, PgPool};

use super::refusal::{Live, Refusal};
use super::run::{Options, Outcome, run};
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
    "subjectDid" varchar NOT NULL, comment varchar);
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
        let target_db: String = sqlx::query_scalar("SELECT current_database()::text")
            .fetch_one(target)
            .await
            .unwrap();
        let name = format!("{target_db}_src");
        let mut a = admin().await;
        a.execute(format!("DROP DATABASE IF EXISTS {name:?} WITH (FORCE)").as_str())
            .await
            .unwrap();
        a.execute(format!("CREATE DATABASE {name:?}").as_str())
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

    /// The source's client sessions, other than `except`.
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
        for _ in 0..200 {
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
        let n: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_class WHERE relname = '_sqlx_migrations'",
        )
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
/// target, migrated but empty, is accepted.
#[crate::testing::cairn_test]
async fn a_quiet_source_is_read_and_left_as_it_was(pool: PgPool) {
    let source = Source::new(&pool).await;
    let target = db_url(&pool).await;
    let o: Outcome = run(options(&source, target.clone())).await.expect("accepted");
    assert_eq!(o.version.newest, OZONE_MIGRATIONS[55]);
    assert!(o.version.prefix && o.version.unknown.is_empty());
    assert_eq!(o.tables, 4);
    assert_eq!(o.encoding, "UTF8");
    assert_eq!((o.at_snapshot.event, o.at_snapshot.label), (Some(20), Some(20)));
    assert_eq!(o.at_snapshot.label_seq, Some((20, true)));
    assert_eq!(o.at_check.event, Some(20));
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
    let swapped = if host == "localhost" { "127.0.0.1" } else { "localhost" };
    other.set_host(Some(swapped)).unwrap();
    let r = refused(options(&source, other.to_string())).await;
    assert!(matches!(r, Refusal::TargetIsSource { .. }), "{r}");

    // A role without pg_read_all_stats, on the target side.
    let role = format!("cairn_imp_{}", &source.name[12..24]);
    let mut a = admin().await;
    a.execute(format!("DROP ROLE IF EXISTS {role}").as_str()).await.unwrap();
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
    a.execute(format!("DROP ROLE IF EXISTS {role}").as_str()).await.unwrap();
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
    assert!(matches!(&r, Refusal::SourceTooNew(n) if n == &["_20990101T000000000Z"]), "{r}");
    let mut o = options(&source, target.clone());
    o.allow_newer = true;
    let v = run(o).await.expect("accepted with --allow-newer").version;
    assert_eq!(v.unknown, ["_20990101T000000000Z"]);

    crate::auth::roles::add_member(&pool, "did:plc:adminzaaaaaaaaaaaaaaaaaa", crate::auth::roles::Role::Admin)
        .await
        .unwrap();
    let r = refused(options(&source, target.clone())).await;
    assert!(matches!(&r, Refusal::TargetNotEmpty(t) if t == "member"), "{r}");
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
    let run = tokio::spawn(run(o));
    source.wait_locked().await;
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
    assert!(!r.clients.iter().any(|b| own.contains(&b.pid)), "own sessions not counted");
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
    let run = tokio::spawn(run(o));
    source.wait_locked().await;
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
        let run = tokio::spawn(run(o));
        source.wait_locked().await;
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

/// A source role that cannot read a table, then one that can read but not
/// lock, each refused by name before any lock.
#[crate::testing::cairn_test(migrations = false)]
async fn a_source_role_without_the_grants_is_refused_by_name(pool: PgPool) {
    let source = Source::new(&pool).await;
    let target = db_url(&pool).await;
    let role = format!("cairn_imp_{}", &source.name[12..24]);
    let mut a = admin().await;
    a.execute(format!("DROP ROLE IF EXISTS {role}").as_str()).await.unwrap();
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
    assert!(matches!(&r, Refusal::SourceLockDenied(t) if t == "kysely_migration"), "{r}");
    source.importer_gone().await;
    assert!(lock_free(&target).await);
    source.drop().await;
    a.execute(format!("DROP ROLE IF EXISTS {role}").as_str()).await.unwrap();
    let _ = a.close().await;
}
