//! The command line: `cairn serve`, `cairn migrate`, `cairn admin …`,
//! `cairn import …` and `cairn publish-service-record`.
//!
//! `admin` holds the operator commands. `import` reads another service's database into an
//! empty cairn.

pub mod admin;
pub mod import;
pub mod key;
#[cfg(feature = "probe")]
pub mod probe;
pub mod publish_service_record;
pub mod restore_replay;
pub mod serve;
pub mod setup;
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

/// The five top-level subcommands.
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
        /// Run the multi-labeler upgrade's contract step instead: drop the old
        /// single-labeler uniqueness and validate the new foreign keys,
        /// while the new `cairn serve` serves. Refused until its first start
        /// has backfilled and every multi-labeler index is ready.
        #[arg(long, conflicts_with = "owner")]
        contract: bool,
        /// The owner, named at install time: the DID (or
        /// handle) of the account installing cairn. Required on an empty database; on an
        /// upgrade it names an owner as `cairn admin member add <did> owner
        /// --instance` does.
        #[arg(long)]
        owner: Option<String>,
    },
    /// Operator commands.
    Admin {
        /// The admin command to run.
        #[command(subcommand)]
        command: admin::AdminCommand,
    },
    /// Import another moderation service's database into an empty cairn
    /// (offline, with the source stopped).
    Import {
        /// The import to run.
        #[command(subcommand)]
        command: import::ImportCommand,
    },
    /// Publish the labelers' service records (the public one for the
    /// current mode).
    PublishServiceRecord {
        /// The service account's app password, in a file with mode 0600.
        #[arg(long, default_value = publish_service_record::DEFAULT_PASSWORD_FILE)]
        password_file: std::path::PathBuf,
        /// The kryphocron twin account's app password, in a file with mode
        /// 0600.
        #[arg(long, default_value = publish_service_record::DEFAULT_KRYPHOCRON_PASSWORD_FILE)]
        kryphocron_password_file: std::path::PathBuf,
        /// Which labelers' records to write: public, kryphocron or both (the
        /// primary pair; `kryphocron` is the kryphocron twin,
        /// here and in --kryphocron-password-file; with both, the kryphocron
        /// one first), or any identity's DID (signed in with --password-file).
        #[arg(long, default_value = "both", value_parser = publish_service_record::Which::parse)]
        labeler: publish_service_record::Which,
    },
    /// First-run probes (built with the `probe` feature only).
    #[cfg(feature = "probe")]
    Probe {
        /// The probe to run.
        #[command(subcommand)]
        command: Box<probe::ProbeCommand>,
    },
    /// Test stubs (built with the `stubs` feature only).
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
        /// The https front's address (`did:web` documents, and Bunny's and
        /// CloudFront's API hosts by name). Default: `--base` plus 16.
        #[arg(long)]
        https: Option<SocketAddr>,
        /// A DNS name the https front's certificate names (repeatable),
        /// besides `localhost` and the two API hosts.
        #[arg(long = "tls-name")]
        tls_names: Vec<String>,
    },
}

/// Run a parsed command line and return the process exit code.
pub fn run(mut cli: Cli) -> ExitCode {
    // With no file at `--config`, the configuration first-run setup wrote.
    cli.config = setup::config_path(&cli.config);
    match cli.command {
        Command::Serve { listen } => serve::run(&cli.config, listen),
        Command::Migrate {
            contract: false,
            owner,
        } => migrate(&cli.config, owner.as_deref()),
        Command::Migrate { contract: true, .. } => match load_config(&cli.config) {
            Ok(loaded) => runtime().block_on(contract_loaded(&loaded)),
            Err(code) => code,
        },
        Command::Admin { command } => admin::run(command, &cli.config),
        Command::Import { command } => import::run(command, &cli.config),
        Command::PublishServiceRecord {
            password_file,
            kryphocron_password_file,
            labeler,
        } => publish_service_record::run(
            &cli.config,
            publish_service_record::PasswordFiles {
                public: &password_file,
                kryphocron: &kryphocron_password_file,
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
            https,
            tls_names,
        } => stubs::run(stubs::Options {
            base,
            tls_ca_out,
            tls_record_bytes,
            https,
            tls_names,
        }),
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
fn migrate(config_path: &Path, owner: Option<&str>) -> ExitCode {
    let loaded = match load_config(config_path) {
        Ok(l) => l,
        Err(code) => return code,
    };
    runtime().block_on(migrate_loaded(&loaded, owner))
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
                parent_uris = done.parent_uris_dropped,
                member_role = done.member_role_dropped
            );
            if done.is_noop() {
                println!("cairn migrate --contract: already done; nothing changed");
            } else {
                println!(
                    "cairn migrate --contract: dropped {} old uniqueness(es), validated {} foreign key(s){}{}",
                    done.dropped.len(),
                    done.validated.len(),
                    if done.parent_uris_dropped {
                        ", dropped enforcement_outbox.parent_uris"
                    } else {
                        ""
                    },
                    if done.member_role_dropped {
                        ", dropped member.role"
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

/// The message of `cairn migrate` on an empty database without `--owner`.
pub const NO_OWNER_MESSAGE: &str = "cairn migrate: this database has no members yet; name its owner with --owner <did> (the DID of the account installing cairn)";

/// Whether the database is empty: no cairn migration applied
/// (no `_sqlx_migrations` table, or no row in it), or an empty `member`
/// table.
async fn database_empty(pool: &sqlx::PgPool) -> Result<bool, sqlx::Error> {
    let migrations: bool = sqlx::query_scalar("SELECT to_regclass('_sqlx_migrations') IS NOT NULL")
        .fetch_one(pool)
        .await?;
    if !migrations {
        return Ok(true);
    }
    let applied: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM _sqlx_migrations)")
        .fetch_one(pool)
        .await?;
    if !applied {
        return Ok(true);
    }
    let member: bool = sqlx::query_scalar("SELECT to_regclass('member') IS NOT NULL")
        .fetch_one(pool)
        .await?;
    if !member {
        return Ok(true);
    }
    crate::model::team::roster_empty(pool).await
}

/// On an upgrade, before labeler 1 is imported, `--owner` names only a DID
/// already on the roster, so the outgoing binary never reads a
/// roster row without a `member.role`.
async fn owner_allowed_on_upgrade(pool: &sqlx::PgPool, did: &str) -> Result<bool, sqlx::Error> {
    let identities: bool = sqlx::query_scalar("SELECT to_regclass('labeler_identity') IS NOT NULL")
        .fetch_one(pool)
        .await?;
    if identities {
        let imported: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM labeler_identity WHERE labeler_id = 1)",
        )
        .fetch_one(pool)
        .await?;
        if imported {
            return Ok(true);
        }
    }
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM member WHERE did = $1)")
        .bind(did)
        .fetch_one(pool)
        .await
}

/// A DID, or a handle resolved over DNS TXT then HTTPS and checked both ways,
/// as an account: the CLI's DID inputs.
///
/// # Errors
///
/// The handle did not resolve both ways, or the input is neither.
pub(crate) async fn account_of(
    input: &str,
) -> Result<crate::clients::handle::Account, crate::clients::handle::HandleError> {
    let http = crate::clients::http::HttpClient::new();
    let dids = crate::clients::did::DidResolver::new(http.clone());
    let handles = crate::clients::handle::HandleResolver::new(http);
    crate::clients::handle::account_of(&handles, &dids, input).await
}

/// The one-time re-link of the audit chain into one chain per labeler
/// ([`db::audit::relink_per_labeler`]), for `cairn migrate` and `cairn
/// serve` (`who`): exit 65 when the old chain does not verify (nothing was
/// changed), 70 on a database error.
pub(crate) async fn relink_chains(pool: &sqlx::PgPool, who: &str) -> Result<(), ExitCode> {
    use db::audit::{RelinkError, relink_per_labeler};
    match relink_per_labeler(pool).await {
        Ok(None) => Ok(()),
        Ok(Some(r)) => {
            tracing::info!(
                event = "audit_chain_relinked",
                rows = r.rows,
                relinked = r.changed,
                chains = r.chains
            );
            println!(
                "{who}: re-linked the audit chain into {} per-labeler chain(s): {} rows, {} rewritten",
                r.chains, r.rows, r.changed
            );
            Ok(())
        }
        Err(e @ RelinkError::Broken { .. }) => {
            tracing::error!(event = "audit_chain_relink_refused", error = %e);
            eprintln!("{who}: {e}");
            Err(ExitCode::from(65))
        }
        Err(e) => {
            tracing::error!(event = "audit_chain_relink_failed", error = %e);
            eprintln!("{who}: re-linking the audit chain failed: {e}; run it again to resume");
            Err(ExitCode::from(exit::DATABASE))
        }
    }
}

async fn migrate_loaded(loaded: &config::Loaded, owner: Option<&str>) -> ExitCode {
    // `--owner` is checked before anything is applied: a DID, or a
    // handle resolved both ways.
    let owner_account = match owner {
        None => None,
        Some(input) if input.trim().starts_with("did:") => Some(crate::clients::handle::Account {
            did: input.trim().to_owned(),
            handle: None,
        }),
        Some(input) => match account_of(input).await {
            Ok(a) => Some(a),
            Err(e) => {
                eprintln!(
                    "cairn migrate: --owner {input:?} is not a DID or a handle that resolves: {e}"
                );
                return ExitCode::from(admin::BAD_ARGUMENT);
            }
        },
    };
    let owner = owner_account.as_ref().map(|a| a.did.as_str());
    if let Some(did) = owner {
        let well_formed = (did.starts_with("did:plc:") || did.starts_with("did:web:"))
            && config::Did::parse(did).is_some();
        if !well_formed {
            eprintln!("cairn migrate: --owner {did:?} is not a did:plc: or did:web: DID");
            return ExitCode::from(admin::BAD_ARGUMENT);
        }
        if did == loaded.config.kryphocron_labeler.did.as_str() {
            eprintln!(
                "cairn migrate: --owner cannot be the [kryphocron_labeler] did: a twin is never a member"
            );
            return ExitCode::from(admin::BAD_ARGUMENT);
        }
    }
    let pool = match connect(loaded).await {
        Ok(p) => p,
        Err(code) => return code,
    };
    // The server's page size and the database's encoding, before anything
    // is applied, so a refused database is never left half-migrated.
    match db::server_unsupported(&pool).await {
        Ok(None) => {}
        Ok(Some(why)) => {
            tracing::error!(event = why.event(), detail = %why);
            eprintln!("cairn migrate: {why}");
            return ExitCode::from(exit::CONFIG);
        }
        Err(e) => {
            eprintln!("cairn migrate: {}", db::describe_connect_error(&e));
            return ExitCode::from(exit::DATABASE);
        }
    }
    let empty = match database_empty(&pool).await {
        Ok(e) => e,
        Err(e) => {
            eprintln!("cairn migrate: {}", db::describe_connect_error(&e));
            return ExitCode::from(exit::DATABASE);
        }
    };
    if empty && owner.is_none() {
        tracing::error!(event = "migrate_needs_owner");
        eprintln!("{NO_OWNER_MESSAGE}");
        return ExitCode::from(admin::BAD_ARGUMENT);
    }
    if let (Some(did), false) = (owner, empty) {
        match owner_allowed_on_upgrade(&pool, did).await {
            Ok(true) => {}
            Ok(false) => {
                eprintln!(
                    "cairn migrate: {did} is not on the roster; before cairn serve has imported labeler 1, --owner names only an existing member"
                );
                return ExitCode::from(admin::BAD_ARGUMENT);
            }
            Err(e) => {
                eprintln!("cairn migrate: {}", db::describe_connect_error(&e));
                return ExitCode::from(exit::DATABASE);
            }
        }
    }
    if let Err(e) = db::migrate(&pool).await {
        // A migration error names the migration, never a row value.
        tracing::error!(event = "migration_failed", error = %e);
        eprintln!("cairn migrate: {e}");
        return ExitCode::from(exit::DATABASE);
    }
    tracing::info!(event = "migrations_applied");
    // Every built-in role back on its own Ozone token, on every run.
    match crate::model::team::reassert_builtin_tokens(&pool).await {
        Ok(restored) => {
            for r in restored {
                tracing::warn!(
                    event = "builtin_token_restored",
                    built_in = %r.built_in,
                    role = %r.name,
                    old_token = %r.old_token,
                    defaults_cleared = ?r.cleared,
                    default_restored = ?r.restored,
                );
                println!(
                    "cairn migrate: the built-in role {} carried {}; it carries its own Ozone token again",
                    r.name, r.old_token
                );
            }
        }
        Err(e) => {
            tracing::error!(event = "builtin_token_restore_failed", error = %crate::error::Error::from(e));
            eprintln!("cairn migrate: restoring the built-in roles' tokens failed");
            return ExitCode::from(exit::DATABASE);
        }
    }
    // The multi-labeler indexes the sqlx set cannot build, on
    // every run, resuming after a failed one.
    if let Err(e) = db::indexes::build(&pool).await {
        tracing::error!(event = "labelers_index_failed", index = e.index, error = %crate::error::Error::from(e.source));
        eprintln!(
            "cairn migrate: building index {} failed; run cairn migrate again to resume",
            e.index
        );
        return ExitCode::from(exit::DATABASE);
    }
    // The one global audit chain re-linked into one chain
    // per labeler, once, after checking it.
    if let Err(code) = relink_chains(&pool, "cairn migrate").await {
        return code;
    }
    // The derived `modTool` columns of earlier rows.
    match db::audit::backfill_mod_tool(&pool).await {
        Ok(n) => tracing::info!(event = "mod_tool_backfill_done", rows = n),
        Err(e) => {
            tracing::error!(event = "mod_tool_backfill_failed", error = %crate::error::Error::from(e));
            eprintln!("cairn migrate: modTool backfill failed");
            return ExitCode::from(exit::DATABASE);
        }
    }
    // Materialize every report event not yet a ticket, with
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
        }
        Err(e) => {
            tracing::error!(event = "report_backfill_failed", error = %e);
            eprintln!("cairn migrate: report backfill failed: {e}");
            return ExitCode::from(exit::DATABASE);
        }
    }
    // The owner, in one transaction with its audit row.
    // If it fails the roster is as it was, so a fresh install is still
    // empty and still needs --owner.
    if let Some(account) = &owner_account {
        let did = account.did.as_str();
        match crate::model::team::name_owner(&pool, did).await {
            Ok(()) => {
                if let Some(h) = &account.handle {
                    let _ = sqlx::query("UPDATE member SET handle = $2 WHERE did = $1")
                        .bind(did)
                        .bind(h)
                        .execute(&pool)
                        .await;
                }
                tracing::info!(event = "owner_named", did);
                println!("{} is the owner", account.label());
            }
            Err(e) => {
                tracing::error!(event = "owner_naming_failed", error = %e.message());
                eprintln!("cairn migrate: naming the owner failed: {}", e.message());
                return match e {
                    crate::model::team::TeamError::Refused(_) => {
                        ExitCode::from(admin::BAD_ARGUMENT)
                    }
                    crate::model::team::TeamError::Tx(_) => ExitCode::from(exit::DATABASE),
                };
            }
        }
    }
    ExitCode::SUCCESS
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
    fn help_lists_the_five_subcommands() {
        let help = Cli::command().render_help().to_string();
        let names: Vec<_> = Cli::command()
            .get_subcommands()
            .map(|c| c.get_name().to_owned())
            // `probe` and `stubs` exist only in feature builds.
            .filter(|n| n != "help" && n != "probe" && n != "stubs")
            .collect();
        assert_eq!(
            names,
            [
                "serve",
                "migrate",
                "admin",
                "import",
                "publish-service-record"
            ]
        );
        let import = Cli::command()
            .find_subcommand("import")
            .expect("import")
            .get_subcommands()
            .map(|c| c.get_name().to_owned())
            .filter(|n| n != "help")
            .collect::<Vec<_>>();
        assert_eq!(import, ["ozone"]);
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
            &[
                "cairn",
                "import",
                "ozone",
                "--env-file",
                "/etc/ozone.env",
                "--owner",
                "owner.example.com",
                "--prism-did",
                "did:web:prism.example",
            ],
            &[
                "cairn",
                "import",
                "ozone",
                "--env-file",
                "/e",
                "--owner",
                "did:plc:ownerzaaaaaaaaaaaaaaaaaa",
                "--prism-did",
                "did:web:prism.example",
                "--config-dir",
                "/etc/cairn",
                "--source-db",
                "postgres://o@pg/ozone",
                "--source-schema",
                "ozone",
                "--allow-newer",
                "--quiet-window",
                "90",
                "--dry-run",
                "--config",
                "/c.toml",
            ],
        ] {
            Cli::try_parse_from(args).unwrap_or_else(|e| panic!("{args:?}: {e}"));
        }
        assert!(Cli::try_parse_from(["cairn"]).is_err());
        assert!(Cli::try_parse_from(["cairn", "admin"]).is_err());
        assert!(Cli::try_parse_from(["cairn", "import", "ozone"]).is_err());
        assert!(
            Cli::try_parse_from(["cairn", "import", "ozone", "--env-file", "/e"]).is_err(),
            "--owner and --prism-did are required"
        );
    }

    /// A default or release build has no `prism-aud --prism-url` loopback
    /// relaxation. `HttpClient::PROBE_PRISM_URL_BUILT` is an inherent
    /// constant of the probe module, which the `probe` feature alone
    /// compiles; an inherent constant wins over a trait's, so if that module
    /// were ever built without the feature this sees `true` and fails.
    /// The command line has no `probe` subcommand either.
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
[kryphocron_labeler]
did = "did:web:labels-kryphocron.mod.example"
public_url = "https://labels-kryphocron.mod.example"
signing_key_path = "/etc/cairn/kryphocron-label.key"
[prism]
did = "did:web:prism.example"
[ui]
oauth_key_path = "/etc/cairn/oauth.key"
"#;
        let url = url.to_string();
        config::load(text, &|n| (n == "CAIRN_DATABASE_URL").then(|| url.clone())).unwrap()
    }

    const OWNER: &str = "did:web:owner.example";

    async fn nothing_applied(pool: &sqlx::PgPool) -> bool {
        sqlx::query_scalar(
            "SELECT to_regclass('_sqlx_migrations') IS NULL AND to_regclass('member') IS NULL
                    AND NOT EXISTS (SELECT 1 FROM information_schema.tables
                                    WHERE table_schema = 'public')",
        )
        .fetch_one(pool)
        .await
        .unwrap()
    }

    /// On an empty database `--owner` is required, and a bad
    /// one refused, before anything is applied.
    #[crate::testing::cairn_test(migrations = false)]
    async fn migrate_on_an_empty_database_needs_an_owner(pool: sqlx::PgPool) {
        let loaded = config_for(&pool).await;
        for owner in [
            None,
            Some("not-a-did"),
            Some("did:key:z6Mkx"),
            Some("did:plc:"),
            Some("did:web:labels-kryphocron.mod.example"),
        ] {
            assert_eq!(
                migrate_loaded(&loaded, owner).await,
                ExitCode::from(admin::BAD_ARGUMENT),
                "{owner:?}"
            );
            assert!(nothing_applied(&pool).await, "{owner:?}: nothing applied");
        }
        assert_eq!(
            migrate_loaded(&loaded, Some(OWNER)).await,
            ExitCode::SUCCESS
        );
        let (did, role, owner_role, roles): (String, Option<String>, String, i64) = sqlx::query_as(
            "SELECT m.did, m.role, r.built_in,
                    (SELECT count(*) FROM member_role WHERE member_did = m.did)
             FROM member m JOIN role r ON r.id = m.instance_role_id",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            (did.as_str(), role, owner_role.as_str(), roles),
            (OWNER, None, "owner", 0)
        );
        let rows: Vec<(String, String)> =
            sqlx::query_as("SELECT kind, actor FROM config_change ORDER BY id")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(rows, [("owner_named".to_owned(), "operator".to_owned())]);
        assert!(db::audit::verify(&pool).await.unwrap().is_clean());
        // No longer empty: --owner is not needed again.
        assert_eq!(migrate_loaded(&loaded, None).await, ExitCode::SUCCESS);
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM member")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(n, 1);
    }

    /// Owners after an upgrade: before the import, `--owner` names
    /// only a DID already on the roster; the import keeps that owner.
    #[crate::testing::cairn_test]
    async fn migrate_owner_on_an_upgrade_names_only_a_roster_did(pool: sqlx::PgPool) {
        let loaded = config_for(&pool).await;
        crate::auth::roles::add_member(
            &pool,
            "did:plc:adminzaaaaaaaaaaaaaaaaaa",
            crate::auth::roles::Role::Admin,
        )
        .await
        .unwrap();
        assert_eq!(
            migrate_loaded(&loaded, Some("did:plc:strangerzaaaaaaaaaaaaaaa")).await,
            ExitCode::from(admin::BAD_ARGUMENT)
        );
        assert_eq!(
            migrate_loaded(&loaded, Some("did:plc:adminzaaaaaaaaaaaaaaaaaa")).await,
            ExitCode::SUCCESS
        );
        let owner: Option<String> = sqlx::query_scalar(
            "SELECT r.built_in FROM member m JOIN role r ON r.id = m.instance_role_id
             WHERE m.did = 'did:plc:adminzaaaaaaaaaaaaaaaaaa'",
        )
        .fetch_optional(&pool)
        .await
        .unwrap();
        assert_eq!(owner.as_deref(), Some("owner"));
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM member")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(n, 1, "the refused DID was not added");
    }

    #[crate::testing::cairn_test(migrations = false)]
    async fn migrate_command_applies_and_is_idempotent(pool: sqlx::PgPool) {
        let loaded = config_for(&pool).await;
        assert_eq!(
            migrate_loaded(&loaded, Some(OWNER)).await,
            ExitCode::SUCCESS
        );
        assert_eq!(migrate_loaded(&loaded, None).await, ExitCode::SUCCESS);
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

    /// `cairn migrate` materializes the report events
    /// it finds, with their original times, leaves the cursor at the highest
    /// report event id, and is idempotent.
    #[crate::testing::cairn_test(migrations = false)]
    async fn migrate_materializes_existing_reports(pool: sqlx::PgPool) {
        use crate::testing::fixtures::{EventFixture, TestSubject};
        let loaded = config_for(&pool).await;
        assert_eq!(
            migrate_loaded(&loaded, Some(OWNER)).await,
            ExitCode::SUCCESS
        );
        let mut last = 0;
        for i in 0..120 {
            last = EventFixture::new(
                "modEventReport",
                &TestSubject::kryphocron_post("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", &i.to_string()),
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
            assert_eq!(migrate_loaded(&loaded, None).await, ExitCode::SUCCESS);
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
[kryphocron_labeler]
did = "did:web:labels-kryphocron.mod.example"
public_url = "https://labels-kryphocron.mod.example"
signing_key_path = "/pk"
[prism]
did = "did:web:prism.example"
[ui]
oauth_key_path = "/o"
"#;
        let loaded =
            config::load(text, &|n| (n == "CAIRN_DATABASE_URL").then(|| url.clone())).unwrap();
        assert_eq!(migrate_loaded(&loaded, None).await, ExitCode::from(70));
    }
}
