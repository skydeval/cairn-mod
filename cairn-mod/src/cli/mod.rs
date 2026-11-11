//! The command line: `cairn serve`, `cairn migrate`, `cairn admin …` and
//! `cairn publish-service-record`.
//!
//! `admin` holds the operator commands; each lands with the issue that
//! builds what it drives.

pub mod admin;
pub mod key;
#[cfg(feature = "probe")]
pub mod probe;
pub mod publish_service_record;
pub mod restore_replay;
pub mod serve;
#[cfg(feature = "stubs")]
pub mod stubs;

use std::net::SocketAddr;
use std::path::Path;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use crate::error::exit;
use crate::{config, db};

/// cairn: ATProto moderation for kryphocron and public communities.
#[derive(Debug, Parser)]
#[command(name = "cairn", version, about)]
pub struct Cli {
    /// The configuration file.
    #[arg(long, global = true, default_value = crate::config::DEFAULT_CONFIG_PATH)]
    pub config: std::path::PathBuf,

    /// The subcommand to run.
    #[command(subcommand)]
    pub command: Command,
}

/// The four top-level subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the moderation service.
    Serve {
        /// The address to listen on.
        #[arg(long, default_value = serve::DEFAULT_LISTEN)]
        listen: SocketAddr,
    },
    /// Apply the database migrations.
    Migrate {
        /// Run  contract step instead: drop the old
        /// single-labeler uniqueness and validate the new foreign keys,
        /// while the new `cairn serve` serves. Refused until its first start
        /// has backfilled and every  index is ready.
        #[arg(long)]
        contract: bool,
    },
    /// Operator commands.
    Admin {
        /// The admin command to run.
        #[command(subcommand)]
        command: admin::AdminCommand,
    },
    /// Publish the labelers' service records (the public one for the
    /// current mode).
    PublishServiceRecord {
        /// The service account's app password, in a file with mode 0600.
        #[arg(long, default_value = publish_service_record::DEFAULT_PASSWORD_FILE)]
        password_file: std::path::PathBuf,
        /// The private labeler account's app password, in a file with mode
        /// 0600.
        #[arg(long, default_value = publish_service_record::DEFAULT_PRIVATE_PASSWORD_FILE)]
        private_password_file: std::path::PathBuf,
        /// Which labelers' records to write: public, private or both (the
        /// primary pair; with both, the private one first), or any
        /// identity's DID (signed in with --password-file).
        #[arg(long, default_value = "both", value_parser = publish_service_record::Which::parse)]
        labeler: publish_service_record::Which,
    },
    /// verification probes (built with the `probe` feature only).
    #[cfg(feature = "probe")]
    Probe {
        /// The probe to run.
        #[command(subcommand)]
        command: Box<probe::ProbeCommand>,
    },
    /// verification stubs (built with the `stubs` feature only).
    #[cfg(feature = "stubs")]
    Stubs {
        /// The first port's address; the stubs take consecutive ports.
        #[arg(long, default_value = "127.0.0.1:7100")]
        base: SocketAddr,
        /// Where to write the TLS media source's test CA certificate (PEM),
        /// for `[dev] media_root_ca`. Default `cairn-stub-ca.pem` in the
        /// system temp directory.
        #[arg(long)]
        tls_ca_out: Option<std::path::PathBuf>,
        /// Plaintext bytes per TLS record on the TLS media source.
        #[arg(long, default_value_t = crate::stubs::tls::RECORD_BYTES)]
        tls_record_bytes: usize,
    },
}

/// Run a parsed command line and return the process exit code.
pub fn run(cli: Cli) -> ExitCode {
    match cli.command {
        Command::Serve { listen } => serve::run(&cli.config, listen),
        Command::Migrate { contract: false } => migrate(&cli.config),
        Command::Migrate { contract: true } => match load_config(&cli.config) {
            Ok(loaded) => runtime().block_on(contract_loaded(&loaded)),
            Err(code) => code,
        },
        Command::Admin { command } => admin::run(command, &cli.config),
        Command::PublishServiceRecord {
            password_file,
            private_password_file,
            labeler,
        } => publish_service_record::run(
            &cli.config,
            publish_service_record::PasswordFiles {
                public: &password_file,
                private: &private_password_file,
            },
            &labeler,
        ),
        #[cfg(feature = "probe")]
        Command::Probe { command } => probe::run(*command),
        #[cfg(feature = "stubs")]
        Command::Stubs {
            base,
            tls_ca_out,
            tls_record_bytes,
        } => stubs::run(base, tls_ca_out, tls_record_bytes),
    }
}

/// Load the config file, or the exit-78 answer.
pub(crate) fn load_config(path: &Path) -> Result<config::Loaded, ExitCode> {
    config::load_file(path).map_err(|e| {
        tracing::error!(event = "config_invalid", error = %e);
        eprintln!("cairn: {e}");
        ExitCode::from(e.exit_code())
    })
}

/// A runtime for a one-shot command.
pub(crate) fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime")
}

/// Connect to the configured database, or the exit-70 answer.
pub(crate) async fn connect(loaded: &config::Loaded) -> Result<sqlx::PgPool, ExitCode> {
    db::connect(&loaded.config.database.url.0)
        .await
        .map_err(|e| {
            let what = db::describe_connect_error(&e);
            tracing::error!(event = "database_unreachable", error = %what);
            eprintln!("cairn: cannot connect to the database: {what}");
            ExitCode::from(exit::DATABASE)
        })
}

/// `cairn migrate`: apply the migrations not yet applied.
fn migrate(config_path: &Path) -> ExitCode {
    let loaded = match load_config(config_path) {
        Ok(l) => l,
        Err(code) => return code,
    };
    runtime().block_on(migrate_loaded(&loaded))
}

/// `cairn migrate --contract`: exit 0 when done (or
/// already done), 65 when a precondition refuses it (nothing changed), 70
/// for a database error (the next run resumes).
async fn contract_loaded(loaded: &config::Loaded) -> ExitCode {
    use crate::db::contract::{ContractError, contract};
    let pool = match connect(loaded).await {
        Ok(p) => p,
        Err(code) => return code,
    };
    match contract(&pool).await {
        Ok(done) => {
            tracing::info!(
                event = "labelers_contracted",
                dropped = done.dropped.len(),
                validated = done.validated.len(),
                parent_uris = done.parent_uris_dropped
            );
            if done.is_noop() {
                println!("cairn migrate --contract: already done; nothing changed");
            } else {
                println!(
                    "cairn migrate --contract: dropped {} old uniqueness(es), validated {} foreign key(s){}",
                    done.dropped.len(),
                    done.validated.len(),
                    if done.parent_uris_dropped {
                        ", dropped enforcement_outbox.parent_uris"
                    } else {
                        ""
                    }
                );
            }
            ExitCode::SUCCESS
        }
        Err(e @ (ContractError::NotBackfilled | ContractError::IndexesNotReady(_))) => {
            tracing::error!(event = "labelers_contract_refused", error = %e);
            eprintln!("cairn migrate --contract: refused: {e}");
            ExitCode::from(65)
        }
        Err(e) => {
            tracing::error!(event = "labelers_contract_failed", error = %e);
            eprintln!("cairn migrate --contract: {e}; run it again to resume");
            ExitCode::from(exit::DATABASE)
        }
    }
}

async fn migrate_loaded(loaded: &config::Loaded) -> ExitCode {
    let pool = match connect(loaded).await {
        Ok(p) => p,
        Err(code) => return code,
    };
    if let Err(e) = db::migrate(&pool).await {
        // A migration error names the migration, never a row value.
        tracing::error!(event = "migration_failed", error = %e);
        eprintln!("cairn migrate: {e}");
        return ExitCode::from(exit::DATABASE);
    }
    tracing::info!(event = "migrations_applied");
    // : the indexes the sqlx set cannot build, on
    // every run, resuming after a failed one.
    if let Err(e) = db::indexes::build(&pool).await {
        tracing::error!(event = "labelers_index_failed", index = e.index, error = %crate::error::Error::from(e.source));
        eprintln!(
            "cairn migrate: building index {} failed; run cairn migrate again to resume",
            e.index
        );
        return ExitCode::from(exit::DATABASE);
    }
    // : the derived `modTool` columns of earlier rows.
    match db::audit::backfill_mod_tool(&pool).await {
        Ok(n) => tracing::info!(event = "mod_tool_backfill_done", rows = n),
        Err(e) => {
            tracing::error!(event = "mod_tool_backfill_failed", error = %crate::error::Error::from(e));
            eprintln!("cairn migrate: modTool backfill failed");
            return ExitCode::from(exit::DATABASE);
        }
    }
    // : materialize every report event not yet a ticket, with
    // the router's own batches, so `serve` starts with no backlog.
    match crate::workers::report_router::drain(&pool, loaded.config.service.did.as_str()).await {
        Ok(d) => {
            tracing::info!(
                event = "report_backfill_done",
                batches = d.batches,
                inserted = d.inserted,
                skipped = d.skipped,
                cursor = d.cursor
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            tracing::error!(event = "report_backfill_failed", error = %e);
            eprintln!("cairn migrate: report backfill failed: {e}");
            ExitCode::from(exit::DATABASE)
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn help_lists_the_four_subcommands() {
        let help = Cli::command().render_help().to_string();
        let names: Vec<_> = Cli::command()
            .get_subcommands()
            .map(|c| c.get_name().to_owned())
            // `probe` and `stubs` exist only in feature builds.
            .filter(|n| n != "help" && n != "probe" && n != "stubs")
            .collect();
        assert_eq!(
            names,
            ["serve", "migrate", "admin", "publish-service-record"]
        );
        for name in &names {
            assert!(help.contains(name.as_str()), "help lacks {name}: {help}");
        }
    }

    #[test]
    fn subcommands_parse() {
        for args in [
            &["cairn", "serve"][..],
            &["cairn", "migrate"],
            &["cairn", "publish-service-record"],
            &["cairn", "admin", "status"],
        ] {
            Cli::try_parse_from(args).unwrap_or_else(|e| panic!("{args:?}: {e}"));
        }
        assert!(Cli::try_parse_from(["cairn"]).is_err());
        assert!(Cli::try_parse_from(["cairn", "admin"]).is_err());
    }

    /// A default or release build has no `prism-aud --prism-url` loopback
    /// relaxation. `HttpClient::PROBE_PRISM_URL_BUILT` is an inherent
    /// constant of the probe module, which the `probe` feature alone
    /// compiles; an inherent constant wins over a trait's, so if that module
    /// were ever built without the feature this sees `true` and fails (the
    /// #69 pattern). The command line has no `probe` subcommand either.
    #[cfg(not(feature = "probe"))]
    #[test]
    #[allow(clippy::assertions_on_constants)]
    fn a_build_without_the_probe_feature_has_no_prism_url_relaxation() {
        use crate::clients::http::{FetchPolicy, HttpClient};
        trait Absent {
            const PROBE_PRISM_URL_BUILT: bool = false;
        }
        impl Absent for HttpClient {}
        assert!(
            !HttpClient::PROBE_PRISM_URL_BUILT,
            "the --prism-url relaxation is compiled into a build without the probe feature"
        );
        assert!(!cfg!(feature = "probe"));
        assert!(
            Cli::try_parse_from([
                "cairn",
                "probe",
                "prism-aud",
                "--service-did",
                "did:web:mod.example",
                "--key",
                "/k",
                "--prism-url",
                "http://127.0.0.1:3030",
            ])
            .is_err()
        );
        assert_eq!(HttpClient::new().policy(), FetchPolicy::STRICT);
    }

    /// A config whose database URL points at the test's own database.
    pub(crate) async fn config_for(pool: &sqlx::PgPool) -> config::Loaded {
        let db: String = sqlx::query_scalar("SELECT current_database()::text")
            .fetch_one(pool)
            .await
            .unwrap();
        let mut url =
            url::Url::parse(&std::env::var("DATABASE_URL").expect("DATABASE_URL")).unwrap();
        url.set_path(&db);
        let text = r#"
[service]
did = "did:web:mod.example"
public_url = "https://mod.example"
signing_key_path = "/etc/cairn/label.key"
[private_labeler]
did = "did:web:labels-private.mod.example"
public_url = "https://labels-private.mod.example"
signing_key_path = "/etc/cairn/private-label.key"
[prism]
did = "did:web:prism.example"
[ui]
oauth_key_path = "/etc/cairn/oauth.key"
"#;
        let url = url.to_string();
        config::load(text, &|n| (n == "CAIRN_DATABASE_URL").then(|| url.clone())).unwrap()
    }

    #[sqlx::test(migrations = false)]
    async fn migrate_command_applies_and_is_idempotent(pool: sqlx::PgPool) {
        let loaded = config_for(&pool).await;
        assert_eq!(migrate_loaded(&loaded).await, ExitCode::SUCCESS);
        assert_eq!(migrate_loaded(&loaded).await, ExitCode::SUCCESS);
        let has_event_table: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM information_schema.tables
                            WHERE table_name = 'moderation_event')",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(has_event_table);
        let applied: i64 = sqlx::query_scalar("SELECT count(*) FROM _sqlx_migrations")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(applied, db::MIGRATOR.iter().count() as i64);
    }

    /// ,: `cairn migrate` materializes the report events
    /// it finds, with their original times, leaves the cursor at the highest
    /// report event id, and is idempotent.
    #[sqlx::test(migrations = false)]
    async fn migrate_materializes_existing_reports(pool: sqlx::PgPool) {
        use crate::testing::fixtures::{EventFixture, TestSubject};
        let loaded = config_for(&pool).await;
        assert_eq!(migrate_loaded(&loaded).await, ExitCode::SUCCESS);
        let mut last = 0;
        for i in 0..120 {
            last = EventFixture::new(
                "modEventReport",
                &TestSubject::private_post("did:plc:a", &i.to_string()),
            )
            .report_type("tools.ozone.report.defs#reasonMisleadingSpam")
            .insert(&pool)
            .await;
        }
        sqlx::query(
            "UPDATE moderation_event SET created_at = created_at - interval '40 days'
             WHERE id % 2 = 0",
        )
        .execute(&pool)
        .await
        .unwrap();
        for _ in 0..2 {
            assert_eq!(migrate_loaded(&loaded).await, ExitCode::SUCCESS);
            let (n, same): (i64, bool) = sqlx::query_as(
                "SELECT count(*), bool_and(r.created_at = e.created_at)
                 FROM report r JOIN moderation_event e ON e.id = r.event_id",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!((n, same), (120, true));
            let cursor: i64 = sqlx::query_scalar(
                "SELECT (value->>'event_id')::bigint FROM service_state
                 WHERE key = 'report_router_cursor'",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(cursor, last);
        }
    }

    #[tokio::test]
    async fn migrate_against_an_unreachable_database_exits_70() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let url = format!("postgres://u:pw@127.0.0.1:{port}/x");
        let text = r#"
[service]
did = "did:web:mod.example"
public_url = "https://mod.example"
signing_key_path = "/k"
[private_labeler]
did = "did:web:labels-private.mod.example"
public_url = "https://labels-private.mod.example"
signing_key_path = "/pk"
[prism]
did = "did:web:prism.example"
[ui]
oauth_key_path = "/o"
"#;
        let loaded =
            config::load(text, &|n| (n == "CAIRN_DATABASE_URL").then(|| url.clone())).unwrap();
        assert_eq!(migrate_loaded(&loaded).await, ExitCode::from(70));
    }
}
