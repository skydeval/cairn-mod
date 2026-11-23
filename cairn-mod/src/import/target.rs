//! The target: which database it is, whether it is the source, whether it
//! is empty, and whether cairn can use its server.
//!
//! - **Its URL** ([`url_env`]) comes from the variable `[database] url_env`
//!   names, as every command's does, read before anything else of the
//!   config: with no file at `--config`, `CAIRN_DATABASE_URL` (the name a
//!   generated config writes); with one, its `[database] url_env` under the
//!   loader's rule, the default when absent. A file that cannot be read or
//!   parsed, or a `url_env` the loader refuses, is `ImportConfigInvalid`
//!   before any connection: falling back to the default could reach another
//!   database than the config's.
//! - **The target-is-source test** ([`TargetConn::is_source`]): the source's
//!   main connection carries the run's `application_name` nonce; the
//!   target's server lists every backend of every database in
//!   `pg_stat_activity`, its pid, `application_name` and `datname` visible
//!   to every role. A row with the source session's pid and nonce under the
//!   target's `current_database()` means both URLs name one database. A
//!   second database on the source's server finds the session under another
//!   `datname` and is allowed. The readings that do not decide (the
//!   cluster's system identifier, the server address) are logged beside the
//!   result as `import_target_identity`.
//! - **Emptiness** ([`TargetConn::first_non_empty`]): no cairn migration
//!   applied, or every table cairn's import would write empty, each tested
//!   for existence first.

use std::path::Path;
use std::str::FromStr;

use sqlx::postgres::{PgConnectOptions, PgConnection};
use sqlx::{ConnectOptions, Executor};

use super::refusal::Refusal;
use crate::config::DEFAULT_DATABASE_URL_ENV;
use crate::db::{CONNECT_TIMEOUT, Unsupported};

/// The tables that must be empty, in the order they are tested.
pub const EMPTY_TABLES: [&str; 24] = [
    "moderation_event",
    "moderation_subject_status",
    "label",
    "report",
    "report_queue",
    "enforcement_outbox",
    "scheduled_action",
    "setting",
    "set_detail",
    "communication_template",
    "safelink_rule",
    "safelink_event",
    "label_definition",
    "report_reason",
    "inbox_notification",
    "subject_snapshot",
    "tracked_account",
    "verification",
    "cdn_invalidation",
    "labeler_identity",
    "member",
    "config_change",
    "import_run",
    "import_held_row",
];

/// The variable naming the target database's URL, by the rule above, with
/// one more case: a `--config` that a crashed run's files marker in
/// `config_dir` lists, and that the identity rule says is that run's own
/// file, reads as absent (`CAIRN_DATABASE_URL`, the name a generated
/// config writes), whether or not it parses, since the run removes it.
///
/// # Errors
///
/// `ImportConfigInvalid`: the config exists but cannot be read or parsed,
/// its `url_env` is not a variable name, or the marker cannot be read.
pub fn url_env(config: &Path, config_dir: &Path) -> Result<String, Refusal> {
    match std::fs::symlink_metadata(config) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(DEFAULT_DATABASE_URL_ENV.to_owned());
        }
        _ => {}
    }
    let marker = super::marker::Marker::read(config_dir).map_err(Refusal::ConfigInvalid)?;
    let listed = std::path::absolute(config).ok().and_then(|abs| {
        marker
            .as_ref()
            .and_then(|m| m.entry(&abs))
            .map(super::marker::Entry::removable)
    });
    if listed == Some(true) {
        return Ok(DEFAULT_DATABASE_URL_ENV.to_owned());
    }
    let text = std::fs::read_to_string(config).map_err(|e| {
        Refusal::ConfigInvalid(format!(
            "the config {} cannot be read: {}",
            config.display(),
            e.kind()
        ))
    })?;
    crate::config::database_url_env(&text)
        .map_err(|e| Refusal::ConfigInvalid(format!("the config {}: {e}", config.display())))
}

/// The target URL: the value of the variable [`url_env`] names.
///
/// # Errors
///
/// `ImportConfigInvalid`, or the variable unset or empty.
pub fn url(
    config: &Path,
    config_dir: &Path,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<String, Refusal> {
    let name = url_env(config, config_dir)?;
    env(&name).filter(|v| !v.is_empty()).ok_or_else(|| {
        Refusal::ConfigInvalid(format!(
            "the environment variable {name}, which names the target database, is not set"
        ))
    })
}

/// The import task's target data connection.
#[derive(Debug)]
pub struct TargetConn {
    /// The connection.
    pub conn: PgConnection,
    /// Its backend pid, on the target's server.
    pub pid: i32,
}

/// One side's readings that do not decide the target-is-source test.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Identity {
    /// `current_database()`.
    pub database: String,
    /// `inet_server_addr()`; none over a Unix socket.
    pub addr: Option<String>,
    /// `inet_server_port()`.
    pub port: Option<i32>,
    /// `pg_control_system()`'s system identifier, when the role may read it.
    pub system_identifier: Option<String>,
}

/// Read one side's [`Identity`]. Run outside any transaction: a denied
/// `pg_control_system()` is skipped.
///
/// # Errors
///
/// The connection failed.
pub async fn identity(conn: &mut PgConnection) -> Result<Identity, sqlx::Error> {
    let (database, addr, port): (String, Option<String>, Option<i32>) = sqlx::query_as(
        "SELECT current_database()::text, host(inet_server_addr()), inet_server_port()",
    )
    .fetch_one(&mut *conn)
    .await?;
    let system_identifier: Option<String> =
        sqlx::query_scalar("SELECT system_identifier::text FROM pg_control_system()")
            .fetch_one(&mut *conn)
            .await
            .ok();
    Ok(Identity {
        database,
        addr,
        port,
        system_identifier,
    })
}

impl TargetConn {
    /// Connect the data connection, with no statement, idle-in-transaction
    /// or (PostgreSQL 17 and later) transaction timeout.
    ///
    /// # Errors
    ///
    /// The connect or a setting failed (exit 70: the lock's connection to
    /// the same database has just succeeded).
    pub async fn connect(url: &str) -> Result<Self, Refusal> {
        let opts = PgConnectOptions::from_str(url)
            .map_err(|_| Refusal::TargetDatabase("the target URL is not usable".to_owned()))?;
        let mut conn = match tokio::time::timeout(CONNECT_TIMEOUT, opts.connect()).await {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => return Err(Refusal::target(&e)),
            Err(_) => return Err(Refusal::TargetDatabase("timed out".to_owned())),
        };
        let (pid, version): (i32, i32) =
            sqlx::query_as("SELECT pg_backend_pid(), current_setting('server_version_num')::int")
                .fetch_one(&mut conn)
                .await
                .map_err(|e| Refusal::target(&e))?;
        let mut settings = vec![
            "SET statement_timeout = 0",
            "SET idle_in_transaction_session_timeout = 0",
        ];
        if version >= 170_000 {
            settings.push("SET transaction_timeout = 0");
        }
        for s in settings {
            (&mut conn)
                .execute(s)
                .await
                .map_err(|e| Refusal::target(&e))?;
        }
        Ok(Self { conn, pid })
    }

    /// Whether the session `source_pid` named `app_name` is a backend of
    /// this database on this server.
    ///
    /// # Errors
    ///
    /// The query failed.
    pub async fn is_source(
        &mut self,
        source_pid: i32,
        app_name: &str,
    ) -> Result<bool, sqlx::Error> {
        let n: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity
             WHERE pid = $1 AND application_name = $2 AND datname = current_database()",
        )
        .bind(source_pid)
        .bind(app_name)
        .fetch_one(&mut self.conn)
        .await?;
        Ok(n == 1)
    }

    /// The first of [`EMPTY_TABLES`] that has a row, if the target has any
    /// cairn migration applied; `None` when the target is empty.
    ///
    /// # Errors
    ///
    /// A query failed.
    pub async fn first_non_empty(&mut self) -> Result<Option<String>, sqlx::Error> {
        let c = &mut self.conn;
        let migrations: bool =
            sqlx::query_scalar("SELECT to_regclass('_sqlx_migrations') IS NOT NULL")
                .fetch_one(&mut *c)
                .await?;
        if !migrations {
            return Ok(None);
        }
        let applied: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM _sqlx_migrations)")
            .fetch_one(&mut *c)
            .await?;
        if !applied {
            return Ok(None);
        }
        for table in EMPTY_TABLES {
            let exists: bool = sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
                .bind(table)
                .fetch_one(&mut *c)
                .await?;
            if !exists {
                continue;
            }
            let any: bool = sqlx::query_scalar(&format!(
                "SELECT EXISTS (SELECT 1 FROM {})",
                super::source::ident(table)
            ))
            .fetch_one(&mut *c)
            .await?;
            if any {
                return Ok(Some(table.to_owned()));
            }
        }
        Ok(None)
    }

    /// Whether cairn refuses this server or database ([`Unsupported`]).
    ///
    /// # Errors
    ///
    /// The query failed.
    pub async fn unsupported(&mut self) -> Result<Option<Unsupported>, sqlx::Error> {
        let (block_size, encoding): (i32, String) = sqlx::query_as(
            "SELECT current_setting('block_size')::int, current_setting('server_encoding')",
        )
        .fetch_one(&mut self.conn)
        .await?;
        Ok(Unsupported::of(block_size, &encoding))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_url_variable_follows_the_config_rule() {
        let dir = crate::testing::temp_path("url-env-dir");
        std::fs::create_dir_all(&dir).unwrap();
        let missing = dir.join("absent.toml");
        assert_eq!(url_env(&missing, &dir).unwrap(), "CAIRN_DATABASE_URL");

        let path = dir.join("cairn.toml");
        std::fs::write(&path, "[database]\nurl_env = \"OTHER_DB\"\n").unwrap();
        assert_eq!(url_env(&path, &dir).unwrap(), "OTHER_DB");
        std::fs::write(&path, "[service]\ndid = \"did:web:x\"\n").unwrap();
        assert_eq!(url_env(&path, &dir).unwrap(), "CAIRN_DATABASE_URL");
        for bad in [
            "[database]\nurl_env = \"lower\"\n",
            "[database]\nurl_env = 5\n",
            "not toml = = =\n",
        ] {
            std::fs::write(&path, bad).unwrap();
            assert!(
                matches!(url_env(&path, &dir), Err(Refusal::ConfigInvalid(_))),
                "{bad}"
            );
        }
        let env = |n: &str| (n == "OTHER_DB").then(|| "postgres://x/y".to_owned());
        std::fs::write(&path, "[database]\nurl_env = \"OTHER_DB\"\n").unwrap();
        assert_eq!(url(&path, &dir, &env).unwrap(), "postgres://x/y");
        std::fs::write(&path, "").unwrap();
        assert!(matches!(
            url(&path, &dir, &env),
            Err(Refusal::ConfigInvalid(_))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A config a crashed run's marker lists, still that run's own file,
    /// reads as absent, parse or not; one the operator has since replaced
    /// is read as an existing config.
    #[test]
    fn a_crashed_runs_listed_config_reads_as_absent() {
        use std::os::unix::fs::MetadataExt;
        let dir = std::path::absolute(crate::testing::temp_path("marker-url-dir")).unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cairn.toml");
        std::fs::write(&path, "not toml = = =\n").unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        let p = serde_json::to_string(path.to_str().unwrap()).unwrap();
        let marker = dir.join(super::super::marker::MARKER_NAME);
        std::fs::write(
            &marker,
            format!(
                "[\"path\",{p}]\n[\"id\",{p},{},{}]\n",
                meta.dev(),
                meta.ino()
            ),
        )
        .unwrap();
        assert_eq!(url_env(&path, &dir).unwrap(), "CAIRN_DATABASE_URL");

        // The operator's file at the listed path: made beside it while the
        // old one exists, so its inode differs, then moved over it.
        let replacement = dir.join("replacement.toml");
        std::fs::write(&replacement, "[database]\nurl_env = \"OTHER_DB\"\n").unwrap();
        std::fs::rename(&replacement, &path).unwrap();
        assert_ne!(std::fs::metadata(&path).unwrap().ino(), meta.ino());
        assert_eq!(url_env(&path, &dir).unwrap(), "OTHER_DB");

        // A marker that cannot be parsed refuses before any connection.
        std::fs::write(&marker, "garbage\n").unwrap();
        assert!(matches!(
            url_env(&path, &dir),
            Err(Refusal::ConfigInvalid(_))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
