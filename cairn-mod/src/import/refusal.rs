//! Why an import stops: every refusal, with its name (the `Import…` the
//! operator sees and the logs carry) and its exit code.
//!
//! The exit codes are the command's: 64 a bad argument, 65 refused, 69 a
//! needed service unreachable, 70 a target database error or the instance
//! lock lost. No refusal names a credential: a database is named by host,
//! port and name only.

use std::fmt;

use crate::db::Unsupported;
use crate::db::instance::LockLost;

/// Exit 64: a bad argument.
pub const EXIT_BAD_ARGUMENT: u8 = 64;
/// Exit 65: refused.
pub const EXIT_REFUSED: u8 = 65;
/// Exit 69: a needed service unreachable.
pub const EXIT_UNREACHABLE: u8 = 69;
/// Exit 70: a target database error, or the instance lock lost.
pub const EXIT_TARGET: u8 = 70;

/// Where a database is, for a message: never its credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    /// The host (or socket directory) the URL names.
    pub host: String,
    /// The port the URL names.
    pub port: u16,
    /// The database the URL names (the server's default when it names
    /// none).
    pub database: String,
}

impl Endpoint {
    /// The endpoint a database URL names, or `None` for a URL that does not
    /// parse.
    pub fn of(url: &str) -> Option<Self> {
        use std::str::FromStr;
        let o = sqlx::postgres::PgConnectOptions::from_str(url).ok()?;
        Some(Self {
            host: o.get_host().to_owned(),
            port: o.get_port(),
            database: o
                .get_database()
                .map_or_else(|| o.get_username().to_owned(), str::to_owned),
        })
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "database {} on {}:{}",
            self.database, self.host, self.port
        )
    }
}

/// A source backend that is not the importer's, as `pg_stat_activity`
/// shows it to the importer's role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Backend {
    /// The backend's process id.
    pub pid: i32,
    /// Its role, when visible.
    pub usename: Option<String>,
    /// Its `application_name`.
    pub application_name: Option<String>,
    /// Its client address, when visible.
    pub client_addr: Option<String>,
    /// Its state, when visible.
    pub state: Option<String>,
    /// When it started, when visible.
    pub backend_start: Option<String>,
    /// The start of its last query, when visible.
    pub query: Option<String>,
    /// Its `backend_type`, when visible.
    pub backend_type: Option<String>,
}

impl fmt::Display for Backend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let show = |v: &Option<String>| v.clone().unwrap_or_else(|| "?".to_owned());
        write!(
            f,
            "pid {} (role {}, application {:?}, client {}, state {}, started {}",
            self.pid,
            show(&self.usename),
            self.application_name.as_deref().unwrap_or(""),
            show(&self.client_addr),
            show(&self.state),
            show(&self.backend_start),
        )?;
        if let Some(q) = &self.query {
            write!(f, ", query {q:?}")?;
        }
        write!(f, ")")
    }
}

/// A lock request on a relation of the source schema, not granted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Waiter {
    /// The waiting backend.
    pub pid: i32,
    /// The relation it waits on.
    pub relation: String,
    /// The mode it asks for.
    pub mode: String,
    /// Its `backend_type`, when visible.
    pub backend_type: Option<String>,
}

impl fmt::Display for Waiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "pid {} waits for {} on {} ({})",
            self.pid,
            self.mode,
            self.relation,
            self.backend_type
                .as_deref()
                .unwrap_or("backend type not visible")
        )
    }
}

/// A lock on a source relation that another backend holds, as the
/// refusal of a `LOCK` that timed out names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holder {
    /// The holding backend.
    pub pid: i32,
    /// The mode it holds.
    pub mode: String,
    /// The backend, as far as it is visible.
    pub backend: Option<Backend>,
}

impl fmt::Display for Holder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.backend {
            Some(b) => write!(f, "{} holding {}", b, self.mode),
            None => write!(f, "pid {} holding {}", self.pid, self.mode),
        }
    }
}

/// Why the source is taken to be live (`ImportSourceLive`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Live {
    /// A table's `SHARE` lock was not granted within `lock_timeout`.
    LockTimeout {
        /// The table.
        table: String,
        /// The backends holding a lock on it.
        holders: Vec<Holder>,
    },
    /// The `SHARE` locks were not all granted within their total budget.
    LockBudget {
        /// The table whose lock the budget ran out on.
        table: String,
    },
    /// A helper's `ACCESS SHARE` locks were not granted within
    /// `lock_timeout`: it queued behind a waiter.
    HelperLock {
        /// The waiters on the source schema when it gave up.
        waiters: Vec<Waiter>,
    },
    /// A lock request on the source schema waits, from a backend that is
    /// not the importer's (not an autovacuum worker).
    Waiters(Vec<Waiter>),
    /// A client backend of the source database that is not the importer's.
    ClientBackends(Vec<Backend>),
    /// The watch could not read the source's lock table twice in a row.
    WatchFailed,
    /// A catalog or version read inside the snapshot differs from the same
    /// read before it.
    Changed(String),
    /// A deadlock between the importer's locks and another transaction.
    Deadlock(String),
}

impl fmt::Display for Live {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let list = |f: &mut fmt::Formatter<'_>, items: &[String]| {
            for i in items {
                write!(f, "\n  {i}")?;
            }
            Ok(())
        };
        match self {
            Self::LockTimeout { table, holders } => {
                write!(
                    f,
                    "the SHARE lock on {table} was not granted in time: another transaction holds a conflicting lock (an open Ozone write, or a vacuum). Holders:"
                )?;
                if holders.is_empty() {
                    write!(f, "\n  none visible")?;
                }
                list(
                    f,
                    &holders.iter().map(ToString::to_string).collect::<Vec<_>>(),
                )?;
                if holders.iter().any(|h| {
                    h.backend
                        .as_ref()
                        .and_then(|b| b.backend_type.as_deref())
                        .is_none_or(|t| t == "autovacuum worker")
                }) {
                    write!(
                        f,
                        "\nA holder may be an anti-wraparound autovacuum, which is not cancelled: run again once it has finished. With a source deadlock_timeout of 10 s or more an ordinary autovacuum is not cancelled before the lock gives up either; lower it for the run."
                    )?;
                }
                Ok(())
            }
            Self::LockBudget { table } => write!(
                f,
                "the SHARE locks were not all granted within their 30 s budget (still waiting on {table})"
            ),
            Self::HelperLock { waiters } => {
                write!(
                    f,
                    "a reader's ACCESS SHARE locks were not granted in time: it queued behind a waiting lock request"
                )?;
                list(
                    f,
                    &waiters.iter().map(ToString::to_string).collect::<Vec<_>>(),
                )
            }
            Self::Waiters(w) => {
                write!(
                    f,
                    "something tried to write the source while the import held its locks:"
                )?;
                list(f, &w.iter().map(ToString::to_string).collect::<Vec<_>>())?;
                if w.iter().any(|w| w.backend_type.is_none()) {
                    write!(
                        f,
                        "\nA waiter whose backend type is not visible may be an anti-wraparound autovacuum: run again once it has finished, or as a role with pg_read_all_stats."
                    )?;
                }
                Ok(())
            }
            Self::ClientBackends(b) => {
                write!(
                    f,
                    "other sessions are connected to the source database (a running Ozone, or a tool left open); stop or close them:"
                )?;
                list(f, &b.iter().map(ToString::to_string).collect::<Vec<_>>())
            }
            Self::WatchFailed => write!(
                f,
                "the watch could not read the source's lock table, so the import cannot show the source quiet"
            ),
            Self::Changed(what) => write!(
                f,
                "the source changed while the import took its locks: {what}"
            ),
            Self::Deadlock(table) => write!(
                f,
                "taking the SHARE lock on {table} deadlocked with another transaction"
            ),
        }
    }
}

/// The grants a source role lacks to be read (`ImportSourceSelectDenied`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SelectDenied {
    /// `USAGE` on the schema is missing.
    pub schema_usage: bool,
    /// Tables without table-level `SELECT`.
    pub tables: Vec<String>,
    /// Tables whose row-level security applies to the role.
    pub row_security: Vec<String>,
    /// `SELECT` on `label_id_seq` is missing.
    pub sequence: bool,
}

impl SelectDenied {
    /// Whether anything is missing.
    pub fn any(&self) -> bool {
        self.schema_usage
            || self.sequence
            || !self.tables.is_empty()
            || !self.row_security.is_empty()
    }
}

/// A source value that is not UTF-8, in a `SQL_ASCII` database: where it
/// is, never what it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BadValue {
    /// The table.
    pub table: String,
    /// The row's key, as `column=value` (the primary key's columns, or
    /// `ctid` for a table without one).
    pub key: String,
    /// The column.
    pub column: String,
}

impl fmt::Display for BadValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({}), column {}", self.table, self.key, self.column)
    }
}

/// Every reason an import stops before it has done its work.
#[derive(Debug, thiserror::Error)]
pub enum Refusal {
    /// A bad argument (exit 64).
    #[error("{0}")]
    BadArgument(String),
    /// `--owner` is not a DID or a handle (exit 64).
    #[error("{0}")]
    OwnerInvalid(String),
    /// The configuration cannot be used (exit 65).
    #[error("{0}")]
    ConfigInvalid(String),
    /// The target database could not be reached when the instance lock was
    /// taken (exit 69).
    #[error(
        "the target database could not be reached to take the instance lock, so whether a cairn serve holds it is unknown: {0}"
    )]
    TargetUnreachable(String),
    /// The instance lock is held (exit 65).
    #[error(
        "the instance lock is held: a cairn serve or another import runs on the target database; stop it first"
    )]
    InstanceBusy,
    /// The instance lock's session failed a poll (exit 70).
    #[error(
        "the instance lock's session was lost ({0}), so another process may hold the lock: a cairn serve may have started meanwhile; stop it. Nothing was committed"
    )]
    InstanceLockLost(LockLost),
    /// The source database could not be reached, or a read of it failed
    /// (exit 69).
    #[error("the source database: {0}")]
    SourceUnreachable(String),
    /// The target database is the source database (exit 65).
    #[error(
        "the target database is the source database: the source is {source_db}, the target {target_db}, and the target's server lists the source session in the target database. The target must be a database of its own"
    )]
    TargetIsSource {
        /// The source URL's endpoint.
        source_db: Endpoint,
        /// The target URL's endpoint.
        target_db: Endpoint,
    },
    /// The target holds cairn data (exit 65).
    #[error(
        "the target database is not empty: {0} has rows. The import writes only into an empty database; recovery is to drop and re-create it"
    )]
    TargetNotEmpty(String),
    /// The target server or database is one cairn refuses (exit 65).
    #[error("{0}")]
    TargetUnsupported(Unsupported),
    /// A target database error (exit 70).
    #[error("the target database: {0}")]
    TargetDatabase(String),
    /// The source is a hot standby (exit 65).
    #[error(
        "the source is a hot standby: it cannot take the locks, and its primary may be live. Point the import at the primary, stopped"
    )]
    SourceStandby,
    /// The source role cannot take a `SHARE` lock (exit 65).
    #[error(
        "the source role may not lock {0} in SHARE mode: grant it MAINTAIN on the source's tables (PostgreSQL 17 and later), else UPDATE, or run as Ozone's own role"
    )]
    SourceLockDenied(String),
    /// The source role cannot read what the import reads (exit 65).
    #[error("{}", select_denied_message(.0))]
    SourceSelectDenied(SelectDenied),
    /// Ozone's migration lock is set (exit 65).
    #[error(
        "the source's kysely_migration_lock is set: an Ozone migration is in progress or was interrupted"
    )]
    SourceMigrating,
    /// The source is not an Ozone database (exit 65).
    #[error("the source schema is not an Ozone database: {0}")]
    SourceNotOzone(String),
    /// The source has migrations this build does not know (exit 65).
    #[error(
        "the source has Ozone migrations this build does not know ({}); it is a newer Ozone. Run with --allow-newer to import what this build knows",
        .0.join(", ")
    )]
    SourceTooNew(Vec<String>),
    /// The source is live (exit 65).
    #[error("{0}")]
    SourceLive(Live),
    /// The source database is `SQL_ASCII` and holds values that are not
    /// UTF-8 (exit 65).
    #[error("{}", encoding_message(.0))]
    SourceEncoding(Vec<BadValue>),
    /// `OZONE_SIGNING_KEY_HEX` is not a secp256k1 key (exit 64).
    #[error("{0}")]
    KeyInvalid(String),
    /// A DID the run needs did not resolve (exit 69).
    #[error("{0}")]
    ResolveFailed(String),
    /// `OZONE_DID_PLC_URL` names a directory cairn does not resolve against
    /// (exit 65).
    #[error("{0}")]
    PlcUnsupported(String),
    /// `OZONE_SERVER_DID` is outside the DID methods cairn serves (exit 65).
    #[error("{0}")]
    ServiceDidUnsupported(String),
    /// An enforcement target's DID is outside the subject-DID bound (exit
    /// 65).
    #[error("{0}")]
    TargetDidUnsupported(String),
    /// The PDS and the AppView would be one target (exit 65).
    #[error("{0}")]
    TargetDidShared(String),
    /// The DID document's label key is not the env's (exit 65).
    #[error("{0}")]
    KeyMismatch(String),
    /// The DID document cannot be served as cairn serves it (exit 65).
    #[error("{0}")]
    DocumentMismatch(String),
    /// An existing config names another labeler than the env (exit 65).
    #[error("{0}")]
    LabelerMismatch(String),
    /// A file the run would create exists, or cannot be made (exit 65).
    #[error("{0}")]
    PathExists(String),
    /// The kryphocron twin cannot be cairn's (exit 65).
    #[error("{0}")]
    KryphocronTwinInvalid(String),
    /// A source row no Ozone writer produces (exit 65): the row is named.
    #[error("the source holds a row the import cannot carry: {0}")]
    SourceInvalid(String),
    /// An event type outside the ones cairn knows (exit 65).
    #[error(
        "the source has an event of type {0}, which this build does not know; it is a newer Ozone's"
    )]
    UnknownEventType(String),
    /// An instance setting cairn's validator refuses (exit 65).
    #[error("{0}")]
    SettingInvalid(String),
    /// The write pass disagreed with the plan pass, or the chain did not
    /// verify: a bug; nothing is committed (exit 70).
    #[error("the import's own check failed, so nothing was committed: {0}")]
    SelfCheck(String),
}

fn encoding_message(bad: &[BadValue]) -> String {
    let mut msg = format!(
        "the source database's encoding is SQL_ASCII and {} value(s) in it are not UTF-8, which cairn stores only:",
        bad.len()
    );
    for b in bad {
        msg.push_str(&format!("\n  {b}"));
    }
    msg.push_str(
        "\nRe-encode them in a copy of the source database, never in Ozone's own, and import from the copy",
    );
    msg
}

fn select_denied_message(d: &SelectDenied) -> String {
    let mut parts = Vec::new();
    if d.schema_usage {
        parts.push("USAGE on the source schema".to_owned());
    }
    if !d.tables.is_empty() {
        parts.push(format!("SELECT on {}", d.tables.join(", ")));
    }
    if d.sequence {
        parts.push("SELECT on the sequence label_id_seq".to_owned());
    }
    let mut msg = String::from("the source role cannot read the source");
    if !parts.is_empty() {
        msg.push_str(&format!("; grant it {}", parts.join(", and ")));
    }
    if !d.row_security.is_empty() {
        msg.push_str(&format!(
            "; row-level security applies to it on {}: run as the tables' owner (Ozone's role), grant it BYPASSRLS, or disable row-level security in a copy",
            d.row_security.join(", ")
        ));
    }
    msg
}

impl Refusal {
    /// The refusal's name.
    pub fn name(&self) -> &'static str {
        match self {
            Self::BadArgument(_) => "ImportBadArgument",
            Self::OwnerInvalid(_) => "ImportOwnerInvalid",
            Self::ConfigInvalid(_) => "ImportConfigInvalid",
            Self::TargetUnreachable(_) => "ImportTargetUnreachable",
            Self::InstanceBusy => "ImportInstanceBusy",
            Self::InstanceLockLost(_) => "ImportInstanceLockLost",
            Self::SourceUnreachable(_) => "ImportSourceUnreachable",
            Self::TargetIsSource { .. } => "ImportTargetIsSource",
            Self::TargetNotEmpty(_) => "ImportTargetNotEmpty",
            Self::TargetUnsupported(_) => "ImportTargetUnsupported",
            Self::TargetDatabase(_) => "ImportTargetDatabase",
            Self::SourceStandby => "ImportSourceStandby",
            Self::SourceLockDenied(_) => "ImportSourceLockDenied",
            Self::SourceSelectDenied(_) => "ImportSourceSelectDenied",
            Self::SourceMigrating => "ImportSourceMigrating",
            Self::SourceNotOzone(_) => "ImportSourceNotOzone",
            Self::SourceTooNew(_) => "ImportSourceTooNew",
            Self::SourceLive(_) => "ImportSourceLive",
            Self::SourceEncoding(_) => "ImportSourceEncoding",
            Self::KeyInvalid(_) => "ImportKeyInvalid",
            Self::ResolveFailed(_) => "ImportResolveFailed",
            Self::PlcUnsupported(_) => "ImportPlcUnsupported",
            Self::ServiceDidUnsupported(_) => "ImportServiceDidUnsupported",
            Self::TargetDidUnsupported(_) => "ImportTargetDidUnsupported",
            Self::TargetDidShared(_) => "ImportTargetDidShared",
            Self::KeyMismatch(_) => "ImportKeyMismatch",
            Self::DocumentMismatch(_) => "ImportDocumentMismatch",
            Self::LabelerMismatch(_) => "ImportLabelerMismatch",
            Self::PathExists(_) => "ImportPathExists",
            Self::KryphocronTwinInvalid(_) => "ImportTwinInvalid",
            Self::SourceInvalid(_) => "ImportSourceInvalid",
            Self::UnknownEventType(_) => "ImportUnknownEventType",
            Self::SettingInvalid(_) => "ImportSettingInvalid",
            Self::SelfCheck(_) => "ImportSelfCheckFailed",
        }
    }

    /// The process exit code.
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::BadArgument(_) | Self::OwnerInvalid(_) | Self::KeyInvalid(_) => EXIT_BAD_ARGUMENT,
            Self::TargetUnreachable(_) | Self::SourceUnreachable(_) | Self::ResolveFailed(_) => {
                EXIT_UNREACHABLE
            }
            Self::InstanceLockLost(_) | Self::TargetDatabase(_) | Self::SelfCheck(_) => EXIT_TARGET,
            Self::SourceInvalid(_) | Self::UnknownEventType(_) | Self::SettingInvalid(_) => {
                EXIT_REFUSED
            }
            Self::ConfigInvalid(_)
            | Self::InstanceBusy
            | Self::TargetIsSource { .. }
            | Self::TargetNotEmpty(_)
            | Self::TargetUnsupported(_)
            | Self::SourceStandby
            | Self::SourceLockDenied(_)
            | Self::SourceSelectDenied(_)
            | Self::SourceMigrating
            | Self::SourceNotOzone(_)
            | Self::SourceTooNew(_)
            | Self::SourceLive(_)
            | Self::SourceEncoding(_)
            | Self::PlcUnsupported(_)
            | Self::ServiceDidUnsupported(_)
            | Self::TargetDidUnsupported(_)
            | Self::TargetDidShared(_)
            | Self::KeyMismatch(_)
            | Self::DocumentMismatch(_)
            | Self::LabelerMismatch(_)
            | Self::PathExists(_)
            | Self::KryphocronTwinInvalid(_) => EXIT_REFUSED,
        }
    }

    /// A source read that failed, as a refusal.
    pub(crate) fn source(e: &sqlx::Error) -> Self {
        Self::SourceUnreachable(crate::db::describe_connect_error(e))
    }

    /// A read of the source table `table` that failed. Under `row_security
    /// = off` a table whose row-level security applies to the role fails a
    /// read with 42501 instead of filtering it: a policy enabled after the
    /// catalog check. That is `ImportSourceSelectDenied` naming the table,
    /// never an empty or partial table.
    pub(crate) fn source_read(e: &sqlx::Error, table: &str) -> Self {
        let code = match e {
            sqlx::Error::Database(d) => d.code().map(std::borrow::Cow::into_owned),
            _ => None,
        };
        if code.as_deref() == Some("42501") {
            Self::SourceSelectDenied(SelectDenied {
                row_security: vec![table.to_owned()],
                ..SelectDenied::default()
            })
        } else {
            Self::source(e)
        }
    }

    /// A target query that failed, as a refusal.
    pub(crate) fn target(e: &sqlx::Error) -> Self {
        Self::TargetDatabase(crate::db::describe_connect_error(e))
    }
}

/// An import that stopped: its refusal, and anything its cleanup could not
/// do (a source backend still present after its termination, say).
#[derive(Debug)]
pub struct Failure {
    /// Why it stopped.
    pub refusal: Refusal,
    /// What the cleanup could not do, one line each.
    pub notes: Vec<String>,
}

impl From<Refusal> for Failure {
    fn from(refusal: Refusal) -> Self {
        Self {
            refusal,
            notes: Vec::new(),
        }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.refusal, self.refusal.name())?;
        for n in &self.notes {
            write!(f, "\n{n}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_follow_the_command() {
        assert_eq!(Refusal::BadArgument(String::new()).exit_code(), 64);
        assert_eq!(Refusal::OwnerInvalid(String::new()).exit_code(), 64);
        assert_eq!(Refusal::InstanceBusy.exit_code(), 65);
        assert_eq!(Refusal::SourceEncoding(Vec::new()).exit_code(), 65);
        assert_eq!(
            Refusal::TargetIsSource {
                source_db: Endpoint::of("postgres://a@h/d").unwrap(),
                target_db: Endpoint::of("postgres://a@h/d").unwrap(),
            }
            .exit_code(),
            65
        );
        assert_eq!(Refusal::TargetUnreachable(String::new()).exit_code(), 69);
        assert_eq!(Refusal::SourceUnreachable(String::new()).exit_code(), 69);
        assert_eq!(Refusal::InstanceLockLost(LockLost::Gone).exit_code(), 70);
        assert_eq!(Refusal::SourceLive(Live::WatchFailed).exit_code(), 65);
        assert_eq!(Refusal::KeyInvalid(String::new()).exit_code(), 64);
        assert_eq!(Refusal::ResolveFailed(String::new()).exit_code(), 69);
        for r in [
            Refusal::PlcUnsupported(String::new()),
            Refusal::ServiceDidUnsupported(String::new()),
            Refusal::TargetDidUnsupported(String::new()),
            Refusal::TargetDidShared(String::new()),
            Refusal::KeyMismatch(String::new()),
            Refusal::DocumentMismatch(String::new()),
            Refusal::LabelerMismatch(String::new()),
            Refusal::PathExists(String::new()),
            Refusal::KryphocronTwinInvalid(String::new()),
        ] {
            assert_eq!(r.exit_code(), 65, "{}", r.name());
        }
    }

    #[test]
    fn an_endpoint_never_carries_a_credential() {
        let e = Endpoint::of("postgres://ozone:s3cret@db.example:5433/ozone").unwrap();
        assert_eq!(e.to_string(), "database ozone on db.example:5433");
        let r = Refusal::TargetIsSource {
            source_db: e.clone(),
            target_db: e,
        };
        assert!(!r.to_string().contains("s3cret"), "{r}");
    }
}
