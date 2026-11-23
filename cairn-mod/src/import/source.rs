//! Reading the source: its connections, its catalog, the `SHARE` locks and
//! the one snapshot every read is made in.
//!
//! - **Connections.** Every source connection ([`connect`]) is read-only by
//!   default (`default_transaction_read_only`), bounds every lock wait
//!   (`lock_timeout`, 10 s), never ends an idle transaction
//!   (`idle_in_transaction_session_timeout = 0`), and has `row_security =
//!   off`, so a table whose row-level security applies fails a read rather
//!   than filtering it. The main connection and the helpers have no
//!   statement timeout; the watch's statements time out at 5 s. On
//!   PostgreSQL 17 and later `transaction_timeout` is 0 too. Each carries
//!   the run's `application_name` nonce, which the target-is-source test
//!   looks up. sqlx's startup already sets `client_encoding` to UTF-8.
//! - **Catalog** ([`Source::catalog`]), before any read of a source table:
//!   the schema's ordinary and partitioned tables from `pg_class` (not the
//!   privilege-filtered `information_schema`), the standby test, the
//!   presence of `kysely_migration` and `moderation_event`, and the read
//!   privileges: `USAGE` on the schema, table-level `SELECT` on every listed
//!   table, `SELECT` on `label_id_seq` by OID, and no row-level security
//!   that applies to the role.
//! - **Shape by presence** ([`Shape`]): each table's columns from
//!   `pg_attribute`, so every Ozone version is read through one path: a
//!   missing table reads as empty, a missing column as its migration's
//!   default.
//! - **Locks and snapshot** ([`Source::lock_and_snapshot`]): `BEGIN
//!   ISOLATION LEVEL REPEATABLE READ READ ONLY`, one `LOCK TABLE … IN SHARE
//!   MODE` per listed table within a total budget, then the snapshot
//!   (`pg_export_snapshot()`, `clock_timestamp()`), inside which the table
//!   list, the applied migrations and the columns are read again; any
//!   difference refuses. A `SHARE` lock conflicts with every write, so
//!   nothing writes the source while the import reads it; it writes nothing
//!   itself and leaves nothing behind.
//! - **Helpers** ([`Snapshot::helper`]): further read-only connections on
//!   the same snapshot, each taking `ACCESS SHARE` on every listed table
//!   before its first read, so no read of theirs asks for a table lock
//!   later.
//! - **Reads** ([`Cursor`]): server-side cursors fetched [`FETCH_ROWS`] at a
//!   time.
//!
//! The importer never issues `INSERT`, `UPDATE`, `DELETE`, DDL, `LISTEN`,
//! `NOTIFY`, `nextval`, `setval` or an advisory lock on the source.

use std::collections::BTreeMap;
use std::str::FromStr;
use std::time::{Duration, Instant};

use sqlx::postgres::{PgConnectOptions, PgConnection, PgRow};
use sqlx::{ConnectOptions, Executor, Row};

use super::refusal::{Backend, BadValue, Holder, Live, Refusal, SelectDenied};
use crate::db::CONNECT_TIMEOUT;

/// Rows per cursor fetch.
pub const FETCH_ROWS: usize = 5_000;
/// The type OIDs of `text`, `varchar` and `jsonb` (fixed, built-in OIDs),
/// the columns a `SQL_ASCII` source's check reads. `varchar(n)` has
/// `varchar`'s OID.
pub const TEXT_TYPE_OIDS: [i64; 3] = [25, 1043, 3802];
/// The most helper connections a run opens.
pub const MAX_HELPERS: usize = 4;

/// The timings of the source's locks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockTiming {
    /// Every source session's `lock_timeout`, and so each table's.
    pub lock_timeout: Duration,
    /// The total budget for every `SHARE` lock.
    pub budget: Duration,
}

impl Default for LockTiming {
    fn default() -> Self {
        Self {
            lock_timeout: Duration::from_secs(10),
            budget: Duration::from_secs(30),
        }
    }
}

/// Which source connection: the settings differ only in the watch's
/// statement timeout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The main snapshot connection or a helper.
    Reader,
    /// The watch.
    Watch,
}

/// The `application_name` of a run's source connections: `cairn-import-`
/// and 32 random hex digits.
pub fn nonce_name() -> String {
    format!(
        "cairn-import-{}",
        hex::encode(proto_blue::crypto::random_bytes(16))
    )
}

/// Whether `schema` is a name Ozone accepts (`/^[a-z_]+$/i`).
pub fn schema_name_ok(schema: &str) -> bool {
    !schema.is_empty() && schema.bytes().all(|b| b.is_ascii_alphabetic() || b == b'_')
}

/// A quoted identifier.
pub fn ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// One source connection, with the settings above.
#[derive(Debug)]
pub struct Conn {
    /// The connection.
    pub conn: PgConnection,
    /// Its backend's process id.
    pub pid: i32,
    /// The server's `server_version_num`.
    pub server_version: i32,
}

/// Open one source connection of `kind`, in `schema`, named `app_name`.
///
/// # Errors
///
/// The source cannot be reached, or a setting failed:
/// `ImportSourceUnreachable`.
pub async fn connect(
    url: &str,
    schema: &str,
    app_name: &str,
    kind: Kind,
    timing: LockTiming,
) -> Result<Conn, Refusal> {
    let opts = PgConnectOptions::from_str(url)
        .map_err(|_| Refusal::SourceUnreachable("the source URL is not usable".to_owned()))?
        .application_name(app_name);
    let mut conn = match tokio::time::timeout(CONNECT_TIMEOUT, opts.connect()).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => return Err(Refusal::source(&e)),
        Err(_) => return Err(Refusal::SourceUnreachable("timed out".to_owned())),
    };
    let (pid, server_version): (i32, i32) =
        sqlx::query_as("SELECT pg_backend_pid(), current_setting('server_version_num')::int")
            .fetch_one(&mut conn)
            .await
            .map_err(|e| Refusal::source(&e))?;
    let mut settings = vec![
        "SET default_transaction_read_only = on".to_owned(),
        "SET idle_in_transaction_session_timeout = 0".to_owned(),
        format!("SET lock_timeout = '{}ms'", timing.lock_timeout.as_millis()),
        "SET row_security = off".to_owned(),
        match kind {
            Kind::Reader => "SET statement_timeout = 0".to_owned(),
            Kind::Watch => "SET statement_timeout = '5s'".to_owned(),
        },
        format!("SET search_path TO {}", ident(schema)),
    ];
    if server_version >= 170_000 {
        settings.push("SET transaction_timeout = 0".to_owned());
    }
    if kind == Kind::Watch && server_version >= 150_000 {
        settings.push("SET stats_fetch_consistency = none".to_owned());
    }
    for s in &settings {
        (&mut conn)
            .execute(s.as_str())
            .await
            .map_err(|e| Refusal::source(&e))?;
    }
    Ok(Conn {
        conn,
        pid,
        server_version,
    })
}

/// One column, as `pg_attribute` gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Column {
    /// Its name.
    pub name: String,
    /// Its position.
    pub attnum: i16,
    /// Its type's OID.
    pub type_oid: i64,
}

/// One table of the source schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Table {
    /// Its OID.
    pub oid: i64,
    /// Its columns, by position.
    pub columns: Vec<Column>,
}

/// The source schema's tables and columns: what the reader reads by
/// presence.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Shape {
    /// Every ordinary and partitioned table, by name.
    pub tables: BTreeMap<String, Table>,
}

impl Shape {
    /// Whether the source has `table`.
    pub fn has_table(&self, table: &str) -> bool {
        self.tables.contains_key(table)
    }

    /// Whether the source's `table` has `column`.
    pub fn has_column(&self, table: &str, column: &str) -> bool {
        self.tables
            .get(table)
            .is_some_and(|t| t.columns.iter().any(|c| c.name == column))
    }

    /// The first difference from `other`, if any, named.
    pub fn difference(&self, other: &Self) -> Option<String> {
        for (name, t) in &self.tables {
            match other.tables.get(name) {
                None => return Some(format!("the table {name} went")),
                Some(o) if o.oid != t.oid => {
                    return Some(format!("the table {name} was re-created"));
                }
                Some(o) if o.columns != t.columns => {
                    return Some(format!("the columns of {name} changed"));
                }
                Some(_) => {}
            }
        }
        other
            .tables
            .keys()
            .find(|n| !self.tables.contains_key(*n))
            .map(|n| format!("the table {n} appeared"))
    }
}

/// What the catalog reads found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Catalog {
    /// The source schema's OID.
    pub schema_oid: i64,
    /// The source database's OID.
    pub database_oid: i64,
    /// The source database's encoding.
    pub encoding: String,
    /// The tables and their columns.
    pub shape: Shape,
    /// The applied migration names.
    pub applied: Vec<String>,
}

/// A source connection before the snapshot: the main one.
#[derive(Debug)]
pub struct Source {
    /// The connection.
    pub conn: Conn,
    url: String,
    schema: String,
    app_name: String,
    timing: LockTiming,
}

impl Source {
    /// Open the main source connection.
    ///
    /// # Errors
    ///
    /// `ImportSourceUnreachable`.
    pub async fn open(
        url: &str,
        schema: &str,
        app_name: &str,
        timing: LockTiming,
    ) -> Result<Self, Refusal> {
        let conn = connect(url, schema, app_name, Kind::Reader, timing).await?;
        Ok(Self {
            conn,
            url: url.to_owned(),
            schema: schema.to_owned(),
            app_name: app_name.to_owned(),
            timing,
        })
    }

    /// The source schema.
    pub fn schema(&self) -> &str {
        &self.schema
    }

    /// The run's `application_name`.
    pub fn app_name(&self) -> &str {
        &self.app_name
    }

    /// Open the watch's connection.
    ///
    /// # Errors
    ///
    /// `ImportSourceUnreachable`.
    pub async fn open_watch(&self) -> Result<Conn, Refusal> {
        connect(
            &self.url,
            &self.schema,
            &self.app_name,
            Kind::Watch,
            self.timing,
        )
        .await
    }

    /// The catalog reads, before the snapshot and before any read of a
    /// source table (the version's included), then the version and the
    /// columns.
    ///
    /// # Errors
    ///
    /// `ImportSourceStandby`, `ImportSourceNotOzone`,
    /// `ImportSourceSelectDenied`, `ImportSourceMigrating`, or a failed read.
    pub async fn catalog(&mut self) -> Result<Catalog, Refusal> {
        let c = &mut self.conn.conn;
        let standby: bool = sqlx::query_scalar("SELECT pg_is_in_recovery()")
            .fetch_one(&mut *c)
            .await
            .map_err(|e| Refusal::source(&e))?;
        if standby {
            return Err(Refusal::SourceStandby);
        }
        let (database_oid, encoding): (i64, String) = sqlx::query_as(
            "SELECT oid::bigint, pg_encoding_to_char(encoding)::text FROM pg_database
             WHERE datname = current_database()",
        )
        .fetch_one(&mut *c)
        .await
        .map_err(|e| Refusal::source(&e))?;
        let schema_oid: Option<(i64, bool)> = sqlx::query_as(
            "SELECT oid::bigint, has_schema_privilege(oid, 'USAGE') FROM pg_namespace
             WHERE nspname = $1",
        )
        .bind(&self.schema)
        .fetch_optional(&mut *c)
        .await
        .map_err(|e| Refusal::source(&e))?;
        let Some((schema_oid, usage)) = schema_oid else {
            return Err(Refusal::SourceNotOzone(format!(
                "there is no schema {}",
                self.schema
            )));
        };
        let tables: Vec<(String, bool, bool)> = sqlx::query_as(
            "SELECT c.relname::text, has_table_privilege(c.oid, 'SELECT'),
                    row_security_active(c.oid)
             FROM pg_class c
             WHERE c.relnamespace = $1::oid AND c.relkind IN ('r', 'p')
             ORDER BY c.relname",
        )
        .bind(schema_oid)
        .fetch_all(&mut *c)
        .await
        .map_err(|e| Refusal::source(&e))?;
        for needed in ["kysely_migration", "moderation_event"] {
            if !tables.iter().any(|(n, _, _)| n == needed) {
                return Err(Refusal::SourceNotOzone(format!(
                    "the schema {} has no {needed} table",
                    self.schema
                )));
            }
        }
        let sequence: Option<bool> = sqlx::query_scalar(
            "SELECT has_sequence_privilege(s.oid, 'SELECT') FROM pg_class s
             WHERE s.relname = 'label_id_seq' AND s.relkind = 'S' AND s.relnamespace = $1::oid",
        )
        .bind(schema_oid)
        .fetch_optional(&mut *c)
        .await
        .map_err(|e| Refusal::source(&e))?;
        let denied = SelectDenied {
            schema_usage: !usage,
            tables: tables
                .iter()
                .filter(|(_, select, _)| !select)
                .map(|(n, _, _)| n.clone())
                .collect(),
            row_security: tables
                .iter()
                .filter(|(_, _, rls)| *rls)
                .map(|(n, _, _)| n.clone())
                .collect(),
            sequence: sequence == Some(false),
        };
        if denied.any() {
            return Err(Refusal::SourceSelectDenied(denied));
        }
        if tables.iter().any(|(n, _, _)| n == "kysely_migration_lock") {
            let locked: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM kysely_migration_lock WHERE is_locked <> 0)",
            )
            .fetch_one(&mut *c)
            .await
            .map_err(|e| Refusal::source(&e))?;
            if locked {
                return Err(Refusal::SourceMigrating);
            }
        }
        let applied = applied(c).await.map_err(|e| Refusal::source(&e))?;
        let shape = shape(c, schema_oid)
            .await
            .map_err(|e| Refusal::source(&e))?;
        Ok(Catalog {
            schema_oid,
            database_oid,
            encoding,
            shape,
            applied,
        })
    }

    /// Begin the snapshot transaction, take every `SHARE` lock, take the
    /// snapshot and read the catalog again inside it. `watch` names the
    /// holders when a lock times out (the main connection's transaction is
    /// then aborted).
    ///
    /// # Errors
    ///
    /// `ImportSourceLive` (a lock not granted in time, the budget spent, a
    /// deadlock, or a read inside the snapshot that differs from
    /// `before`), `ImportSourceLockDenied`, or a failed read.
    pub async fn lock_and_snapshot(
        mut self,
        watch: &mut Conn,
        importer_pids: &[i32],
        before: &Catalog,
    ) -> Result<Snapshot, Refusal> {
        let c = &mut self.conn.conn;
        (&mut *c)
            .execute("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .await
            .map_err(|e| Refusal::source(&e))?;
        let start = Instant::now();
        for (name, table) in &before.shape.tables {
            let left = self.timing.budget.saturating_sub(start.elapsed());
            if left.is_zero() {
                return Err(Refusal::SourceLive(Live::LockBudget {
                    table: name.clone(),
                }));
            }
            let wait = left.min(self.timing.lock_timeout);
            let budget_binds = wait < self.timing.lock_timeout;
            (&mut *c)
                .execute(
                    format!("SET LOCAL lock_timeout = '{}ms'", wait.as_millis().max(1)).as_str(),
                )
                .await
                .map_err(|e| Refusal::source(&e))?;
            let sql = format!(
                "LOCK TABLE {}.{} IN SHARE MODE",
                ident(&self.schema),
                ident(name)
            );
            if let Err(e) = (&mut *c).execute(sql.as_str()).await {
                let code = match &e {
                    sqlx::Error::Database(d) => d.code().map(|c| c.into_owned()),
                    _ => None,
                };
                return Err(match code.as_deref() {
                    Some("55P03") if budget_binds => Refusal::SourceLive(Live::LockBudget {
                        table: name.clone(),
                    }),
                    Some("55P03") => {
                        let holders = holders(&mut watch.conn, table.oid, importer_pids)
                            .await
                            .unwrap_or_default();
                        Refusal::SourceLive(Live::LockTimeout {
                            table: name.clone(),
                            holders,
                        })
                    }
                    Some("42501") => Refusal::SourceLockDenied(name.clone()),
                    Some("40P01") => Refusal::SourceLive(Live::Deadlock(name.clone())),
                    _ => Refusal::source(&e),
                });
            }
        }
        (&mut *c)
            .execute(
                format!(
                    "SET LOCAL lock_timeout = '{}ms'",
                    self.timing.lock_timeout.as_millis()
                )
                .as_str(),
            )
            .await
            .map_err(|e| Refusal::source(&e))?;
        let locked_in = start.elapsed();
        let (id, taken_at): (String, chrono::DateTime<chrono::Utc>) =
            sqlx::query_as("SELECT pg_export_snapshot(), clock_timestamp()")
                .fetch_one(&mut *c)
                .await
                .map_err(|e| Refusal::source(&e))?;
        // Inside the snapshot: the table list, the applied migrations and the
        // columns again.
        let shape_now = shape(c, before.schema_oid)
            .await
            .map_err(|e| Refusal::source(&e))?;
        if let Some(d) = before.shape.difference(&shape_now) {
            return Err(Refusal::SourceLive(Live::Changed(d)));
        }
        let mut applied_now = applied(c).await.map_err(|e| Refusal::source(&e))?;
        let mut applied_before = before.applied.clone();
        applied_now.sort();
        applied_before.sort();
        if applied_now != applied_before {
            return Err(Refusal::SourceLive(Live::Changed(
                "the applied Ozone migrations".to_owned(),
            )));
        }
        tracing::info!(
            event = "import_source_locked",
            tables = before.shape.tables.len(),
            locked_ms = u64::try_from(locked_in.as_millis()).unwrap_or(u64::MAX),
            snapshot = %id,
        );
        Ok(Snapshot {
            conn: self.conn,
            id,
            taken_at,
            url: self.url,
            schema: self.schema,
            schema_oid: before.schema_oid,
            app_name: self.app_name,
            timing: self.timing,
            tables: before.shape.tables.keys().cloned().collect(),
        })
    }
}

/// The applied migration names.
async fn applied(c: &mut PgConnection) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT name::text FROM kysely_migration ORDER BY name")
        .fetch_all(c)
        .await
}

/// Every listed table's columns, from `pg_attribute`.
async fn shape(c: &mut PgConnection, schema_oid: i64) -> Result<Shape, sqlx::Error> {
    // Table, OID, then the column's name, position and type (none for a
    // table without columns).
    type Row = (String, i64, Option<String>, Option<i16>, Option<i64>);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT c.relname::text, c.oid::bigint, a.attname::text, a.attnum, a.atttypid::bigint
         FROM pg_class c
         LEFT JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
         WHERE c.relnamespace = $1::oid AND c.relkind IN ('r', 'p')
         ORDER BY c.relname, a.attnum",
    )
    .bind(schema_oid)
    .fetch_all(c)
    .await?;
    let mut shape = Shape::default();
    for (table, oid, name, attnum, type_oid) in rows {
        let t = shape.tables.entry(table).or_insert_with(|| Table {
            oid,
            columns: Vec::new(),
        });
        if let (Some(name), Some(attnum), Some(type_oid)) = (name, attnum, type_oid) {
            t.columns.push(Column {
                name,
                attnum,
                type_oid,
            });
        }
    }
    Ok(shape)
}

/// The backends holding a lock on relation `oid` of this database, other
/// than the importer's.
async fn holders(
    c: &mut PgConnection,
    oid: i64,
    importer_pids: &[i32],
) -> Result<Vec<Holder>, sqlx::Error> {
    type Row = (
        i32,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT l.pid, l.mode, a.usename::text, a.application_name, host(a.client_addr),
                a.state, a.backend_type, left(a.query, 200)
         FROM pg_locks l
         LEFT JOIN pg_stat_activity a ON a.pid = l.pid
         WHERE l.locktype = 'relation' AND l.granted AND l.relation = $1::oid
           AND l.database = (SELECT oid FROM pg_database WHERE datname = current_database())
           AND NOT (l.pid = ANY($2))
         ORDER BY l.pid",
    )
    .bind(oid)
    .bind(importer_pids)
    .fetch_all(c)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(pid, mode, usename, application_name, client_addr, state, backend_type, query)| {
                Holder {
                    pid,
                    mode,
                    backend: Some(Backend {
                        pid,
                        usename,
                        application_name,
                        client_addr,
                        state,
                        backend_start: None,
                        query,
                        backend_type,
                    }),
                }
            },
        )
        .collect())
}

/// The source transaction, its `SHARE` locks held, on the main connection.
#[derive(Debug)]
pub struct Snapshot {
    conn: Conn,
    /// The exported snapshot's id.
    pub id: String,
    /// `clock_timestamp()` at the snapshot: `S`.
    pub taken_at: chrono::DateTime<chrono::Utc>,
    url: String,
    schema: String,
    schema_oid: i64,
    app_name: String,
    timing: LockTiming,
    tables: Vec<String>,
}

impl Snapshot {
    /// The main connection's backend pid.
    pub fn pid(&self) -> i32 {
        self.conn.pid
    }

    /// The source server's `server_version_num`.
    pub fn server_version(&self) -> i32 {
        self.conn.server_version
    }

    /// The main connection, inside the snapshot.
    pub fn conn(&mut self) -> &mut PgConnection {
        &mut self.conn.conn
    }

    /// The source schema.
    pub fn schema(&self) -> &str {
        &self.schema
    }

    /// The run's `application_name`.
    pub fn app_name(&self) -> &str {
        &self.app_name
    }

    /// Open a helper on this snapshot, in `registry`: announced before its
    /// connect (its backend exists before its pid is known, and the watch
    /// must not take it for another session), and registered with its pid
    /// before it asks for any lock, so the watch can end it. The
    /// registry's other source backends are left out of the waiters a
    /// timed out lock names.
    ///
    /// # Errors
    ///
    /// `ImportSourceLive` when its `ACCESS SHARE` locks were not granted in
    /// time (it queued behind a waiter, which the refusal names), or a
    /// failed connect or statement.
    pub async fn helper(&self, registry: &super::watch::Registry) -> Result<Helper, Refusal> {
        registry.connecting();
        let opened = connect(
            &self.url,
            &self.schema,
            &self.app_name,
            Kind::Reader,
            self.timing,
        )
        .await;
        registry.connected(opened.as_ref().ok().map(|c| c.pid));
        let mut conn = opened?;
        let own = registry.source();
        let c = &mut conn.conn;
        (&mut *c)
            .execute("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .await
            .map_err(|e| Refusal::source(&e))?;
        (&mut *c)
            .execute(format!("SET TRANSACTION SNAPSHOT '{}'", self.id.replace('\'', "''")).as_str())
            .await
            .map_err(|e| Refusal::source(&e))?;
        let list: Vec<String> = self
            .tables
            .iter()
            .map(|t| format!("{}.{}", ident(&self.schema), ident(t)))
            .collect();
        let sql = format!("LOCK TABLE {} IN ACCESS SHARE MODE", list.join(", "));
        if let Err(e) = (&mut *c).execute(sql.as_str()).await {
            let timed_out =
                matches!(&e, sqlx::Error::Database(d) if d.code().as_deref() == Some("55P03"));
            if !timed_out {
                return Err(Refusal::source(&e));
            }
            // The aborted transaction ends here, and with it this helper's
            // own request; what is still waiting is what it queued behind.
            let waiters = match (&mut *c).execute("ROLLBACK").await {
                Ok(_) => {
                    // `own` holds this helper's pid too.
                    match super::watch::reading(&mut conn.conn, self.schema_oid, &own).await {
                        Ok(r) => r.waiters.into_iter().chain(r.autovacuum).collect(),
                        Err(_) => Vec::new(),
                    }
                }
                Err(_) => Vec::new(),
            };
            return Err(Refusal::SourceLive(Live::HelperLock { waiters }));
        }
        Ok(Helper { conn })
    }

    /// The values of every `text`, `varchar` and `jsonb` column that are
    /// not UTF-8, read as bytes inside the snapshot. For a `SQL_ASCII`
    /// source only: there the server neither converts nor checks a value,
    /// and `convert_to(… , 'SQL_ASCII')` returns its bytes unchanged. Every
    /// such value is listed, by table, key and column.
    ///
    /// # Errors
    ///
    /// A read failed.
    pub async fn invalid_utf8(&mut self, shape: &Shape) -> Result<Vec<BadValue>, Refusal> {
        let mut bad = Vec::new();
        let schema = self.schema.clone();
        for (name, table) in &shape.tables {
            let columns: Vec<&Column> = table
                .columns
                .iter()
                .filter(|c| TEXT_TYPE_OIDS.contains(&c.type_oid))
                .collect();
            if columns.is_empty() {
                continue;
            }
            let c = &mut self.conn.conn;
            let key: Vec<String> = sqlx::query_scalar(
                "SELECT a.attname::text
                 FROM pg_index i
                 JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY (i.indkey)
                 WHERE i.indrelid = $1::oid AND i.indisprimary
                 ORDER BY array_position(i.indkey::int2[], a.attnum)",
            )
            .bind(table.oid)
            .fetch_all(&mut *c)
            .await
            .map_err(|e| Refusal::source_read(&e, name))?;
            let (key_name, key_expr) = if key.is_empty() {
                ("ctid".to_owned(), "ctid::text".to_owned())
            } else {
                (
                    key.join(","),
                    format!(
                        "concat_ws(',', {})",
                        key.iter()
                            .map(|k| format!("{}::text", ident(k)))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                )
            };
            let select = format!(
                "SELECT convert_to({key_expr}, 'SQL_ASCII'), {} FROM {}.{}",
                columns
                    .iter()
                    .map(|col| format!("convert_to({}::text, 'SQL_ASCII')", ident(&col.name)))
                    .collect::<Vec<_>>()
                    .join(", "),
                ident(&schema),
                ident(name)
            );
            let mut cur = Cursor::declare(c, "utf8_check", &select)
                .await
                .map_err(|e| Refusal::source_read(&e, name))?;
            loop {
                let rows = cur
                    .next(c)
                    .await
                    .map_err(|e| Refusal::source_read(&e, name))?;
                if rows.is_empty() {
                    break;
                }
                for row in &rows {
                    let key_bytes: Option<Vec<u8>> =
                        row.try_get(0).map_err(|e| Refusal::source(&e))?;
                    for (i, col) in columns.iter().enumerate() {
                        let v: Option<Vec<u8>> =
                            row.try_get(i + 1).map_err(|e| Refusal::source(&e))?;
                        if v.as_deref()
                            .is_some_and(|b| std::str::from_utf8(b).is_err())
                        {
                            bad.push(BadValue {
                                table: name.clone(),
                                key: format!(
                                    "{key_name}={}",
                                    String::from_utf8_lossy(
                                        key_bytes.as_deref().unwrap_or_default()
                                    )
                                ),
                                column: col.name.clone(),
                            });
                        }
                    }
                }
            }
            cur.close(c).await.map_err(|e| Refusal::source(&e))?;
        }
        Ok(bad)
    }

    /// End the source transaction, which releases its locks.
    ///
    /// # Errors
    ///
    /// The source connection failed.
    pub async fn end(mut self) -> Result<(), sqlx::Error> {
        (&mut self.conn.conn).execute("ROLLBACK").await.map(|_| ())
    }
}

/// A helper connection on the run's snapshot.
#[derive(Debug)]
pub struct Helper {
    conn: Conn,
}

impl Helper {
    /// Its backend pid.
    pub fn pid(&self) -> i32 {
        self.conn.pid
    }

    /// Its connection, inside the snapshot.
    pub fn conn(&mut self) -> &mut PgConnection {
        &mut self.conn.conn
    }
}

/// A server-side cursor over one read.
#[derive(Debug)]
pub struct Cursor {
    name: String,
    done: bool,
}

impl Cursor {
    /// `DECLARE <name> NO SCROLL CURSOR FOR <select>` on `conn`, which must
    /// be inside the snapshot's transaction.
    ///
    /// # Errors
    ///
    /// The declare failed.
    pub async fn declare(
        conn: &mut PgConnection,
        name: &str,
        select: &str,
    ) -> Result<Self, sqlx::Error> {
        conn.execute(format!("DECLARE {} NO SCROLL CURSOR FOR {select}", ident(name)).as_str())
            .await?;
        Ok(Self {
            name: name.to_owned(),
            done: false,
        })
    }

    /// The next batch of at most [`FETCH_ROWS`] rows; empty once the read
    /// is done.
    ///
    /// # Errors
    ///
    /// The fetch failed.
    pub async fn next(&mut self, conn: &mut PgConnection) -> Result<Vec<PgRow>, sqlx::Error> {
        if self.done {
            return Ok(Vec::new());
        }
        // A plain statement (the simple protocol), not a prepared one: a
        // prepared `FETCH` describes no columns, so its rows could not be
        // read by position.
        let rows = conn
            .fetch_all(format!("FETCH {FETCH_ROWS} FROM {}", ident(&self.name)).as_str())
            .await?;
        if rows.len() < FETCH_ROWS {
            self.done = true;
        }
        Ok(rows)
    }

    /// `CLOSE` the cursor, so its name can be declared again.
    ///
    /// # Errors
    ///
    /// The close failed.
    pub async fn close(self, conn: &mut PgConnection) -> Result<(), sqlx::Error> {
        conn.execute(format!("CLOSE {}", ident(&self.name)).as_str())
            .await
            .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_names_are_ozones() {
        for ok in ["public", "ozone", "Ozone_DB", "_"] {
            assert!(schema_name_ok(ok), "{ok}");
        }
        for bad in ["", "ozone1", "a-b", "a\"b", "pg catalog"] {
            assert!(!schema_name_ok(bad), "{bad}");
        }
        assert_eq!(ident("a\"b"), "\"a\"\"b\"");
    }

    fn table(oid: i64, cols: &[&str]) -> Table {
        Table {
            oid,
            columns: cols
                .iter()
                .enumerate()
                .map(|(i, n)| Column {
                    name: (*n).to_owned(),
                    attnum: i16::try_from(i + 1).unwrap(),
                    type_oid: 25,
                })
                .collect(),
        }
    }

    #[test]
    fn a_shape_difference_is_named() {
        let mut a = Shape::default();
        a.tables.insert("label".into(), table(1, &["id", "val"]));
        let b = a.clone();
        assert_eq!(a.difference(&b), None);
        assert!(a.has_column("label", "val") && !a.has_column("label", "sig"));
        let mut c = a.clone();
        c.tables
            .insert("label".into(), table(1, &["id", "val", "sig"]));
        assert_eq!(
            a.difference(&c).as_deref(),
            Some("the columns of label changed")
        );
        let mut d = a.clone();
        d.tables.insert("member".into(), table(2, &["did"]));
        assert_eq!(
            a.difference(&d).as_deref(),
            Some("the table member appeared")
        );
        assert_eq!(d.difference(&a).as_deref(), Some("the table member went"));
        let mut e = a.clone();
        e.tables.insert("label".into(), table(3, &["id", "val"]));
        assert_eq!(
            a.difference(&e).as_deref(),
            Some("the table label was re-created")
        );
    }
}
