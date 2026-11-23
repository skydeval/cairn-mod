//! `cairn import ozone`: operator tier, direct database, offline.
//!
//! The target database is the one the variable `[database] url_env` names
//! (default `CAIRN_DATABASE_URL`), read before anything else of
//! `--config` (a config that a crashed run's files marker in
//! `--config-dir` lists as its own reads as absent); the source is
//! `--source-db`, else the env file's `OZONE_DB_POSTGRES_URL`, in
//! `--source-schema`, else `OZONE_DB_POSTGRES_SCHEMA`, else `public`.
//! `--owner` (a DID or a handle) and `--prism-did` are required and checked
//! for form.
//!
//! Exit codes: 0 done; 64 a bad argument; 65 refused; 69 a needed service
//! unreachable (the source database, the target when the instance lock is
//! taken); 70 a target database error, or the instance lock lost.
//!
//! This build runs the import's checks and its read of the source: the
//! instance lock, the target-is-source and emptiness tests, the source's
//! catalog, version, locks and snapshot, the liveness watch over the quiet
//! window and the pre-commit check. It writes nothing; a run without
//! `--dry-run` says so and exits 70.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, Subcommand};

use crate::import::env::EnvFile;
use crate::import::refusal::{EXIT_TARGET, Failure, Refusal};
use crate::import::run::{self, MIN_QUIET_WINDOW, Options, Outcome, Owner};
use crate::import::source::schema_name_ok;

/// The import subcommands.
#[derive(Debug, Subcommand)]
pub enum ImportCommand {
    /// Import an Ozone install's database into an empty cairn database.
    Ozone(OzoneArgs),
}

/// `cairn import ozone`'s arguments.
#[derive(Debug, Args)]
pub struct OzoneArgs {
    /// Ozone's env file (KEY=VALUE lines).
    #[arg(long)]
    pub env_file: PathBuf,
    /// The account that owns the cairn: a DID, or a handle.
    #[arg(long)]
    pub owner: String,
    /// The DID of the prism cairn runs beside.
    #[arg(long)]
    pub prism_did: String,
    /// Where generated key and secret files go. Default: the config's
    /// directory.
    #[arg(long)]
    pub config_dir: Option<PathBuf>,
    /// The source database URL. Default: OZONE_DB_POSTGRES_URL from the env
    /// file.
    #[arg(long)]
    pub source_db: Option<String>,
    /// The source schema. Default: OZONE_DB_POSTGRES_SCHEMA, else public.
    #[arg(long)]
    pub source_schema: Option<String>,
    /// Accept an Ozone schema newer than this build knows.
    #[arg(long)]
    pub allow_newer: bool,
    /// The least time, in seconds, the source locks are held and watched
    /// (at least 65).
    #[arg(long, default_value_t = 75)]
    pub quiet_window: u64,
    /// Read and check everything, write nothing.
    #[arg(long)]
    pub dry_run: bool,
}

/// Run an import command.
pub fn run(command: ImportCommand, config: &Path) -> ExitCode {
    match command {
        ImportCommand::Ozone(args) => ozone(&args, config),
    }
}

fn ozone(args: &OzoneArgs, config: &Path) -> ExitCode {
    let opts = match options(args, config, &|n| std::env::var(n).ok()) {
        Ok(o) => o,
        Err(r) => return refused(&r.into()),
    };
    let dry_run = opts.dry_run;
    match super::runtime().block_on(run::run(opts)) {
        Ok(outcome) => {
            print_outcome(&outcome);
            if dry_run {
                ExitCode::SUCCESS
            } else {
                println!(
                    "cairn import ozone: nothing was written: this build reads and checks the source, and has no write steps yet"
                );
                ExitCode::from(EXIT_TARGET)
            }
        }
        Err(f) => refused(&f),
    }
}

/// The run's options from the arguments, the env file and the process
/// environment `env` (for the target URL).
fn options(
    args: &OzoneArgs,
    config: &Path,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Options, Refusal> {
    if args.quiet_window < MIN_QUIET_WINDOW.as_secs() {
        return Err(Refusal::BadArgument(format!(
            "--quiet-window is at least {} seconds",
            MIN_QUIET_WINDOW.as_secs()
        )));
    }
    let owner = Owner::parse(&args.owner)?;
    let prism_did = crate::config::Did::parse(args.prism_did.trim()).ok_or_else(|| {
        Refusal::BadArgument(format!("--prism-did {:?} is not a DID", args.prism_did))
    })?;
    let file = EnvFile::read(&args.env_file).map_err(Refusal::BadArgument)?;
    let source_url = match &args.source_db {
        Some(u) => u.clone(),
        None => file
            .get("OZONE_DB_POSTGRES_URL")
            .ok_or_else(|| {
                Refusal::BadArgument(
                    "the env file sets no OZONE_DB_POSTGRES_URL; name the source with --source-db"
                        .to_owned(),
                )
            })?
            .to_owned(),
    };
    let schema = args
        .source_schema
        .clone()
        .or_else(|| file.get("OZONE_DB_POSTGRES_SCHEMA").map(str::to_owned))
        .unwrap_or_else(|| "public".to_owned());
    if !schema_name_ok(&schema) {
        return Err(Refusal::BadArgument(
            "the source schema must be letters and underscores only, as Ozone requires".to_owned(),
        ));
    }
    let config_dir = match &args.config_dir {
        Some(d) => d.clone(),
        None => std::path::absolute(config)
            .ok()
            .and_then(|c| c.parent().map(Path::to_path_buf))
            .ok_or_else(|| {
                Refusal::BadArgument(format!(
                    "--config {} has no directory; name one with --config-dir",
                    config.display()
                ))
            })?,
    };
    let target_url = crate::import::target::url(config, &config_dir, env)?;
    let mut opts = Options::new(source_url, schema, target_url);
    opts.owner = Some(owner);
    opts.prism_did = Some(prism_did);
    opts.allow_newer = args.allow_newer;
    opts.dry_run = args.dry_run;
    opts.quiet_window = Duration::from_secs(args.quiet_window);
    Ok(opts)
}

fn refused(f: &Failure) -> ExitCode {
    tracing::error!(event = "import_refused", refusal = f.refusal.name(), detail = %f);
    eprintln!("cairn import ozone: refused: {f}");
    ExitCode::from(f.refusal.exit_code())
}

fn print_outcome(o: &Outcome) {
    println!(
        "cairn import ozone: the source is quiet: Ozone version {}{}{}, {} tables, encoding {}, snapshot at {}",
        o.version.newest,
        if o.version.prefix {
            ""
        } else {
            " (its applied migrations are not a prefix of the known list)"
        },
        if o.version.unknown.is_empty() {
            String::new()
        } else {
            format!(
                " ({} migration(s) this build does not know)",
                o.version.unknown.len()
            )
        },
        o.tables,
        o.encoding,
        o.snapshot_at.to_rfc3339()
    );
    let w = |m: &run::Watermarks| {
        format!(
            "event {:?}, label {:?}, label_id_seq {:?}, job_cursor {:?}, xact_commit {:?}, sessions {:?}",
            m.event, m.label, m.label_seq, m.job_cursors, m.xact_commit, m.sessions
        )
    };
    println!("  watermarks at the snapshot: {}", w(&o.at_snapshot));
    println!(
        "  watermarks at the pre-commit check (xact_commit and sessions include autovacuum's and the importer's own work): {}",
        w(&o.at_check)
    );
    let age = |a: Option<chrono::TimeDelta>| {
        a.map_or_else(
            || "none".to_owned(),
            |d| format!("{} s before the snapshot", d.num_seconds()),
        )
    };
    println!(
        "  Ozone's last strike-expiry run: {}; today's last report statistics: {} (a cleanly stopped Ozone has recent ones)",
        age(o.ages.strike_expiry),
        age(o.ages.report_stat)
    );
    if o.hidden_backends > 0 {
        println!(
            "  {} source session(s) were not visible to the source role and were not counted; grant it pg_read_all_stats, or run as Ozone's role, to see every Ozone process",
            o.hidden_backends
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(env_file: PathBuf) -> OzoneArgs {
        OzoneArgs {
            env_file,
            owner: "did:plc:ownerzaaaaaaaaaaaaaaaaaa".to_owned(),
            prism_did: "did:web:prism.example".to_owned(),
            config_dir: None,
            source_db: None,
            source_schema: None,
            allow_newer: false,
            quiet_window: 75,
            dry_run: true,
        }
    }

    #[test]
    fn the_options_come_from_the_flags_then_the_env_file() {
        let env_file = crate::testing::temp_path("ozone.env");
        std::fs::write(
            &env_file,
            "OZONE_DB_POSTGRES_URL=postgres://o:p@pg/ozone\nOZONE_DB_POSTGRES_SCHEMA=ozone\n",
        )
        .unwrap();
        let config = crate::testing::temp_path("absent.toml");
        let env = |n: &str| (n == "CAIRN_DATABASE_URL").then(|| "postgres://c@db/cairn".to_owned());
        let o = options(&args(env_file.clone()), &config, &env).unwrap();
        assert_eq!(
            (
                o.source_url.as_str(),
                o.source_schema.as_str(),
                o.target_url.as_str()
            ),
            ("postgres://o:p@pg/ozone", "ozone", "postgres://c@db/cairn")
        );
        assert_eq!(o.quiet_window, Duration::from_secs(75));
        assert_eq!(
            o.owner,
            Some(Owner::Did("did:plc:ownerzaaaaaaaaaaaaaaaaaa".to_owned()))
        );
        assert_eq!(
            o.prism_did.as_ref().map(crate::config::Did::as_str),
            Some("did:web:prism.example")
        );

        // --owner: a DID of a method cairn serves, or a handle; else 64.
        let mut a = args(env_file.clone());
        a.owner = "@Owner.Example.com".to_owned();
        assert_eq!(
            options(&a, &config, &env).unwrap().owner,
            Some(Owner::Handle("owner.example.com".to_owned()))
        );
        for bad in ["did:key:z6Mk", "did:plc:", "not a handle", ""] {
            a.owner = bad.to_owned();
            let r = options(&a, &config, &env).unwrap_err();
            assert!(matches!(r, Refusal::OwnerInvalid(_)), "{bad}: {r}");
            assert_eq!(r.exit_code(), 64);
        }
        let mut a = args(env_file.clone());
        a.prism_did = "prism".to_owned();
        assert!(matches!(
            options(&a, &config, &env),
            Err(Refusal::BadArgument(_))
        ));

        let mut a = args(env_file.clone());
        a.source_db = Some("postgres://x/y".to_owned());
        a.source_schema = Some("other".to_owned());
        let o = options(&a, &config, &env).unwrap();
        assert_eq!(
            (o.source_url.as_str(), o.source_schema.as_str()),
            ("postgres://x/y", "other")
        );

        let mut a = args(env_file.clone());
        a.quiet_window = 64;
        assert!(matches!(
            options(&a, &config, &env),
            Err(Refusal::BadArgument(_))
        ));
        let mut a = args(env_file.clone());
        a.source_schema = Some("bad-name".to_owned());
        assert!(matches!(
            options(&a, &config, &env),
            Err(Refusal::BadArgument(_))
        ));
        let no_target = |_: &str| None;
        assert!(matches!(
            options(&args(env_file.clone()), &config, &no_target),
            Err(Refusal::ConfigInvalid(_))
        ));
        std::fs::write(&env_file, "OTHER=1\n").unwrap();
        let o = options(&args(env_file.clone()), &config, &env);
        assert!(matches!(o, Err(Refusal::BadArgument(_))));
        let mut a = args(env_file.clone());
        a.source_db = Some("postgres://x/y".to_owned());
        assert_eq!(options(&a, &config, &env).unwrap().source_schema, "public");
        let _ = std::fs::remove_file(&env_file);
    }
}
