//! The database tests' databases: what `#[cairn_test]` runs.
//!
//! Every database test gets a fresh database of its own, as with
//! `#[sqlx::test]`, but cloned from a template instead of migrated:
//! `CREATE DATABASE <test db> TEMPLATE <template>`. The template is the
//! migrated schema, named after a hash of the migration set
//! ([`template_name`]), so a changed migration makes a new one. It is built
//! once per run: the first test of each test binary to need it takes a
//! session advisory lock on the server, builds it unless it is already
//! there, drops its own namespace's templates of other migration sets, and
//! releases the lock.
//! Copying a template is a file copy, much cheaper than applying every
//! migration.
//!
//! A test's database is named after the test's path. A leftover one from an
//! earlier run is dropped first; a passing test's is dropped at the end, a
//! failing test's is kept to look at. A `migrations = false` test's database
//! is empty (copied from `template1`, the server's default).
//!
//! Each test has its own pool of at most 5 connections, not a child of one
//! process-wide pool. `#[sqlx::test]`'s pools all drew on one master pool of
//! 20 connections, so under parallel load a test could time out waiting for
//! a connection before it started (`PoolTimedOut`). The scratch
//! Postgres must allow enough connections for every test thread's pool
//! (`max_connections=400`; see "Building and testing" in
//! `docs/architecture.md`).

use std::future::Future;
use std::str::FromStr;
use std::time::Duration;

use sha2::{Digest, Sha256};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{Connection, Executor, PgConnection, PgPool};
use tokio::sync::OnceCell;

/// The session advisory lock key the template build holds, in the
/// `DATABASE_URL` database: 8 ASCII bytes, `cairntpl`.
const TEMPLATE_LOCK: i64 = 0x6361_6972_6e74_706c;

/// The prefix of the templates of runs with `namespace`. Runs of two source
/// trees side by side have different migrations, so each keeps its own.
fn template_prefix(namespace: Option<&str>) -> String {
    match namespace.filter(|ns| !ns.is_empty()) {
        Some(ns) => format!(
            "cairn_tmplns_{}_",
            hex::encode(&Sha256::digest(ns.as_bytes())[..8])
        ),
        None => "cairn_tmpl_".to_owned(),
    }
}

/// The run's namespace, `CAIRN_TEST_DB_NAMESPACE`.
fn namespace() -> Option<String> {
    std::env::var("CAIRN_TEST_DB_NAMESPACE").ok()
}

/// A test's outcome: whether its database is dropped.
pub trait Termination {
    /// The test passed.
    fn is_success(&self) -> bool;
}

impl Termination for () {
    fn is_success(&self) -> bool {
        true
    }
}

impl<T, E> Termination for Result<T, E> {
    fn is_success(&self) -> bool {
        self.is_ok()
    }
}

/// A database test function, as `#[cairn_test]` takes it.
pub trait DbTestFn {
    /// The test's result.
    type Output;

    /// Run the test `test_path` on its own runtime and database, migrated
    /// unless `migrations` is false.
    fn run(self, test_path: &'static str, migrations: bool) -> Self::Output;
}

impl<Fut> DbTestFn for fn(PgPool) -> Fut
where
    Fut: Future,
    Fut::Output: Termination,
{
    type Output = Fut::Output;

    fn run(self, test_path: &'static str, migrations: bool) -> Fut::Output {
        run_test(test_path, migrations, |opts, connect| async move {
            let pool = opts
                .connect_with(connect)
                .await
                .expect("failed to connect test pool");
            let res = (self)(pool.clone()).await;
            if tokio::time::timeout(Duration::from_secs(10), pool.close())
                .await
                .is_err()
            {
                eprintln!("test {test_path} held onto Pool after exiting");
            }
            res
        })
    }
}

impl<Fut> DbTestFn for fn(PgPoolOptions, PgConnectOptions) -> Fut
where
    Fut: Future,
    Fut::Output: Termination,
{
    type Output = Fut::Output;

    fn run(self, test_path: &'static str, migrations: bool) -> Fut::Output {
        run_test(test_path, migrations, self)
    }
}

/// Run `test` on a current-thread runtime (as `#[sqlx::test]` did) with
/// the options of a pool on a fresh database.
fn run_test<F, Fut>(test_path: &'static str, migrations: bool, test: F) -> Fut::Output
where
    F: FnOnce(PgPoolOptions, PgConnectOptions) -> Fut,
    Fut: Future,
    Fut::Output: Termination,
{
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("failed to start Tokio runtime")
        .block_on(async move {
            let name = db_name(test_path);
            create_db(&name, migrations).await;
            let opts = PgPoolOptions::new()
                .max_connections(5)
                .idle_timeout(Some(Duration::from_secs(1)));
            let res = test(opts, server().database(&name)).await;
            if res.is_success() {
                let mut conn = admin().await;
                if let Err(e) = drop_db(&mut conn, &name).await {
                    eprintln!("failed to delete database {name:?}: {e}");
                }
                let _ = conn.close().await;
            }
            res
        })
}

/// The scratch server's `DATABASE_URL` database.
fn server() -> PgConnectOptions {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");
    PgConnectOptions::from_str(&url).expect("failed to parse DATABASE_URL")
}

/// A connection to the `DATABASE_URL` database, for creating and dropping.
async fn admin() -> PgConnection {
    PgConnection::connect_with(&server())
        .await
        .expect("failed to connect to DATABASE_URL")
}

/// The test's database name: a hash of its path, under Postgres's 63 bytes.
///
/// Two runs of the suite on one server at the same time would drop each
/// other's databases, since both name them after the same paths. A run that
/// sets `CAIRN_TEST_DB_NAMESPACE` hashes that in first, so runs with
/// different namespaces (two feature sets tested side by side) keep apart.
fn db_name(test_path: &str) -> String {
    namespaced_db_name(namespace().as_deref(), test_path)
}

fn namespaced_db_name(namespace: Option<&str>, test_path: &str) -> String {
    let mut h = Sha256::new();
    if let Some(ns) = namespace.filter(|ns| !ns.is_empty()) {
        h.update(ns.as_bytes());
        h.update([0]);
    }
    h.update(test_path.as_bytes());
    format!("_cairn_test_{}", hex::encode(&h.finalize()[..20]))
}

/// The template's name: the namespace's prefix and a hash of every
/// migration's version, description and checksum.
pub fn template_name() -> String {
    let mut h = Sha256::new();
    for m in crate::db::MIGRATOR.iter() {
        h.update(m.version.to_le_bytes());
        h.update(m.description.as_bytes());
        h.update(&*m.checksum);
    }
    let prefix = template_prefix(namespace().as_deref());
    format!("{prefix}{}", hex::encode(&h.finalize()[..8]))
}

/// The template, built once per process (and once per server, under the
/// lock).
static TEMPLATE: OnceCell<String> = OnceCell::const_new();

/// Create the test's database `name`, from the template or empty.
async fn create_db(name: &str, migrations: bool) {
    let template = if migrations {
        Some(TEMPLATE.get_or_init(build_template).await.as_str())
    } else {
        None
    };
    let mut conn = admin().await;
    drop_db(&mut conn, name)
        .await
        .expect("failed to drop a leftover test database");
    let sql = match template {
        Some(t) => format!("CREATE DATABASE {name:?} TEMPLATE {t:?}"),
        None => format!("CREATE DATABASE {name:?}"),
    };
    // Cloning fails while anything else is connected to the template; only
    // autovacuum could be, briefly.
    let mut tries = 0;
    loop {
        match conn.execute(sql.as_str()).await {
            Ok(_) => break,
            Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("55006") && tries < 50 => {
                tries += 1;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(e) => panic!("failed to create test database {name:?}: {e}"),
        }
    }
    let _ = conn.close().await;
}

async fn drop_db(conn: &mut PgConnection, name: &str) -> Result<(), sqlx::Error> {
    (&mut *conn)
        .execute(format!("DROP DATABASE IF EXISTS {name:?} WITH (FORCE)").as_str())
        .await
        .map(|_| ())
}

/// Build the template unless the server has it, and drop the namespace's
/// other templates.
/// A finished template is marked a template that allows no connections; one
/// without the mark is a build that did not finish, and is rebuilt.
async fn build_template() -> String {
    let name = template_name();
    let mut conn = admin().await;
    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(TEMPLATE_LOCK)
        .execute(&mut conn)
        .await
        .expect("failed to take the template lock");

    let state: Option<(bool, bool)> =
        sqlx::query_as("SELECT datistemplate, datallowconn FROM pg_database WHERE datname = $1")
            .bind(&name)
            .fetch_optional(&mut conn)
            .await
            .expect("failed to look up the template");
    if state != Some((true, false)) {
        if state.is_some() {
            unmark_and_drop(&mut conn, &name)
                .await
                .expect("failed to drop an unfinished template");
        }
        conn.execute(format!("CREATE DATABASE {name:?}").as_str())
            .await
            .expect("failed to create the template");
        let mut t = PgConnection::connect_with(&server().database(&name))
            .await
            .expect("failed to connect to the template");
        crate::db::MIGRATOR
            .run_direct(&mut t)
            .await
            .expect("failed to apply migrations");
        t.close().await.expect("failed to close the template");
        conn.execute(
            format!("ALTER DATABASE {name:?} WITH IS_TEMPLATE true ALLOW_CONNECTIONS false")
                .as_str(),
        )
        .await
        .expect("failed to mark the template");
    }

    let stale: Vec<String> = sqlx::query_scalar(
        "SELECT datname::text FROM pg_database
         WHERE starts_with(datname::text, $1) AND datname <> $2",
    )
    .bind(template_prefix(namespace().as_deref()))
    .bind(&name)
    .fetch_all(&mut conn)
    .await
    .expect("failed to list templates");
    for old in stale {
        if let Err(e) = unmark_and_drop(&mut conn, &old).await {
            eprintln!("could not drop stale template {old:?}: {e}");
        }
    }

    sqlx::query("SELECT pg_advisory_unlock($1)")
        .bind(TEMPLATE_LOCK)
        .execute(&mut conn)
        .await
        .expect("failed to release the template lock");
    let _ = conn.close().await;
    name
}

async fn unmark_and_drop(conn: &mut PgConnection, name: &str) -> Result<(), sqlx::Error> {
    (&mut *conn)
        .execute(
            format!("ALTER DATABASE {name:?} WITH IS_TEMPLATE false ALLOW_CONNECTIONS true")
                .as_str(),
        )
        .await?;
    drop_db(conn, name).await
}

#[cfg(test)]
mod tests {
    use super::{namespaced_db_name, template_prefix};

    #[test]
    fn a_namespace_gives_the_same_test_another_database() {
        let plain = namespaced_db_name(None, "a::b");
        assert_eq!(plain, namespaced_db_name(Some(""), "a::b"));
        let one = namespaced_db_name(Some("one"), "a::b");
        assert_ne!(plain, one);
        assert_ne!(one, namespaced_db_name(Some("two"), "a::b"));
        assert!(one.len() <= 63);
    }

    /// A run drops the templates its own prefix starts, so no prefix may start
    /// another's.
    #[test]
    fn a_namespace_keeps_its_own_templates() {
        let all = [None, Some("one"), Some("two")].map(template_prefix);
        assert_eq!(all[0], template_prefix(Some("")));
        for (i, a) in all.iter().enumerate() {
            for (j, b) in all.iter().enumerate() {
                assert_eq!(i == j, b.starts_with(a.as_str()), "{a} {b}");
            }
        }
    }
}
