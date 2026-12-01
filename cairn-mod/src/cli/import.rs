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
//! `--rebase` rewrites the env's values before anything reads them. The
//! identities, keys and configuration come from the env and the flags, or,
//! when `--config` exists, from it: `--config-dir` (default the config's
//! directory) gets the generated key and secret files, `--key-dir` is the
//! generated `[labelers] key_dir`, `--kryphocron-host` names the generated
//! twin's host, and `--pds-url` (with `--repo-key`), `--repo-key` and
//! `--handle` complete a did:web document cairn serves.
//!
//! A run makes the import's checks, its read of the source and its
//! identity, key and config steps: the instance lock, the target-is-source
//! and emptiness tests, a crashed run's files, the source's catalog,
//! version, locks and snapshot, the DID document and the owner, the config
//! loaded with cairn's loader, the files, the liveness watch over the quiet
//! window and the pre-commit check; then the plan pass over the source, the
//! target's schema and the one data transaction, committed after the
//! pre-commit check. `--dry-run` stops after the plan pass and writes
//! nothing.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, Subcommand};

use crate::import::env::{EnvFile, Rebase};
use crate::import::refusal::{EXIT_TARGET, Failure, Refusal};
use crate::import::run::{self, MIN_QUIET_WINDOW, Options, Outcome, Owner};
use crate::import::setup::Inputs;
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
    /// The generated config's `[labelers] key_dir` (created mode 0700 when
    /// absent).
    #[arg(long, default_value = DEFAULT_KEY_DIR)]
    pub key_dir: PathBuf,
    /// Rewrite a container host (`postgres=127.0.0.1:5432`) or a URL prefix
    /// (`http://pds:3000=https://pds.example.com`) in every env value but
    /// OZONE_PDS_HEADERS. Repeatable.
    #[arg(long)]
    pub rebase: Vec<String>,
    /// Serve at a new origin (default OZONE_PUBLIC_URL; a did:web service
    /// DID keeps its host).
    #[arg(long)]
    pub public_url: Option<String>,
    /// The generated kryphocron twin's host. Default: the public host with `-kryphocron` before its first dot.
    #[arg(long)]
    pub kryphocron_host: Option<String>,
    /// For a did:web document cairn serves that names no PDS: the PDS of
    /// the labeler's repo (needs --repo-key).
    #[arg(long)]
    pub pds_url: Option<String>,
    /// For such a document: the repo's `#atproto` key, a did:key.
    #[arg(long)]
    pub repo_key: Option<String>,
    /// For such a document: the account's handle.
    #[arg(long)]
    pub handle: Option<String>,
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

/// The default `--key-dir`.
pub const DEFAULT_KEY_DIR: &str = "/var/lib/cairn/labeler-keys";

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
            match (&outcome.committed, dry_run) {
                (_, true) => ExitCode::SUCCESS,
                (Some(c), false) => {
                    println!(
                        "cairn import ozone: committed: import run {}, report sha256 {}",
                        c.run_id,
                        hex::encode(c.report_sha256)
                    );
                    ExitCode::SUCCESS
                }
                (None, false) => {
                    println!(
                        "cairn import ozone: nothing was committed; the files it made were removed"
                    );
                    ExitCode::from(EXIT_TARGET)
                }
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
    let rebases = args
        .rebase
        .iter()
        .map(|r| Rebase::parse(r))
        .collect::<Result<Vec<_>, _>>()
        .map_err(Refusal::BadArgument)?;
    let pds_url = args
        .pds_url
        .as_deref()
        .map(|u| {
            crate::config::NormalizedUrl::https(u)
                .map_err(|_| Refusal::BadArgument("--pds-url is not an https URL".into()))
        })
        .transpose()?;
    if pds_url.is_some() && args.repo_key.is_none() {
        return Err(Refusal::BadArgument(
            "--pds-url needs --repo-key: a did:web document cairn serves names its repo's #atproto key"
                .into(),
        ));
    }
    let repo_key = match args.repo_key.as_deref().map(str::trim) {
        None => None,
        Some(k) if k.starts_with("did:key:z") && k.len() > "did:key:z".len() => Some(k.to_owned()),
        Some(_) => return Err(Refusal::BadArgument("--repo-key is not a did:key".into())),
    };
    let handle = args
        .handle
        .as_deref()
        .map(|h| {
            crate::clients::handle::normalize(h)
                .map_err(|_| Refusal::BadArgument(format!("--handle {h:?} is not a handle")))
        })
        .transpose()?;
    let file = EnvFile::read(&args.env_file)
        .map_err(Refusal::BadArgument)?
        .rebased(&rebases);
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
    let absolute = |p: &Path, what: &str| {
        std::path::absolute(p).map_err(|_| {
            Refusal::BadArgument(format!("{what} {} has no absolute form", p.display()))
        })
    };
    let config_dir = absolute(&config_dir, "--config-dir")?;
    let target_url = crate::import::target::url(config, &config_dir, env)?;
    let mut opts = Options::new(source_url, schema, target_url);
    opts.setup = Some(Inputs {
        env: file,
        config: absolute(config, "--config")?,
        config_dir,
        key_dir: absolute(&args.key_dir, "--key-dir")?,
        owner: owner.clone(),
        prism_did: prism_did.clone(),
        public_url: args.public_url.clone(),
        kryphocron_host: args.kryphocron_host.clone(),
        pds_url,
        repo_key,
        handle,
    });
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
    for (i, l) in outcome_lines(o).iter().enumerate() {
        if i == 0 {
            println!("cairn import ozone: {l}");
        } else {
            println!("  {l}");
        }
    }
}

/// The report a run prints, one line each, without the command's prefix:
/// the command prints them, and the setup wizard shows them.
pub(crate) fn outcome_lines(o: &Outcome) -> Vec<String> {
    let mut out = vec![format!(
        "the source is quiet: Ozone version {}{}{}, {} tables, encoding {}, snapshot at {}",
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
    )];
    let w = |m: &run::Watermarks| {
        format!(
            "event {:?}, label {:?}, label_id_seq {:?}, job_cursor {:?}, xact_commit {:?}, sessions {:?}",
            m.event, m.label, m.label_seq, m.job_cursors, m.xact_commit, m.sessions
        )
    };
    out.push(format!("watermarks at the snapshot: {}", w(&o.at_snapshot)));
    out.push(format!(
        "watermarks at the pre-commit check (xact_commit and sessions include autovacuum's and the importer's own work): {}",
        w(&o.at_check)
    ));
    let age = |a: Option<chrono::TimeDelta>| {
        a.map_or_else(
            || "none".to_owned(),
            |d| format!("{} s before the snapshot", d.num_seconds()),
        )
    };
    out.push(format!(
        "Ozone's last strike-expiry run: {}; today's last report statistics: {} (a cleanly stopped Ozone has recent ones)",
        age(o.ages.strike_expiry),
        age(o.ages.report_stat)
    ));
    if o.hidden_backends > 0 {
        out.push(format!(
            "{} source session(s) were not visible to the source role and were not counted; grant it pg_read_all_stats, or run as Ozone's role, to see every Ozone process",
            o.hidden_backends
        ));
    }
    if let Some(r) = &o.recovered {
        out.push(format!(
            "a crashed import's files marker: {} of its files {}",
            r.removed.len(),
            if o.dry_run {
                "would be removed"
            } else {
                "removed"
            }
        ));
        for p in &r.left {
            out.push(format!(
                "left {}: a crashed import listed it, and another file is there now",
                p.display()
            ));
        }
    }
    if let Some(p) = &o.plan {
        out.push(format!(
            "identity: {}, its DID document {}{}; the kryphocron twin {}; the owner {}",
            p.service_did,
            if p.fetched { "fetched" } else { "built" },
            if p.completed.is_empty() {
                String::new()
            } else {
                format!(" and completed with {}", p.completed.join(", "))
            },
            p.kryphocron_twin_did,
            p.owner
        ));
        out.push(format!(
            "configuration: {}",
            if p.generated {
                "generated, and loaded by cairn's loader"
            } else {
                "the existing --config, loaded by cairn's loader"
            }
        ));
        let verb = if o.dry_run { "would write" } else { "wrote" };
        for f in &p.files {
            out.push(format!("{verb} {}", f.display()));
        }
        for i in &p.items {
            out.push(format!("item {i}"));
        }
    }
    // The write pass's counts when it ran, else the plan pass's.
    let tally = o
        .committed
        .as_ref()
        .map(|c| &c.tally)
        .or_else(|| o.plan.as_ref().and_then(|p| p.planned.as_ref()));
    if let Some(t) = tally {
        out.extend(tally_lines(t, o.committed.is_some()));
    }
    out.extend(o.files_left.iter().cloned());
    out
}

/// The data's counts as printed: one line per table with a row read,
/// written or held back, then one per item reason. `written` is false for a
/// plan that wrote nothing.
fn tally_lines(t: &crate::import::items::Tally, written: bool) -> Vec<String> {
    let verb = if written { "wrote" } else { "would write" };
    let mut out = Vec::new();
    for (table, c) in &t.tables {
        if c.read == 0 && c.written == 0 && c.skipped == 0 {
            continue;
        }
        let held = if c.skipped == 0 {
            String::new()
        } else {
            format!(", held back or skipped {}", c.skipped)
        };
        out.push(format!(
            "rows {table}: read {}, {verb} {}{held}",
            c.read, c.written
        ));
    }
    for (reason, n) in &t.reasons {
        out.push(format!(
            "rows noted {reason}: {n} (each is a row of import_item)"
        ));
    }
    out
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
            key_dir: DEFAULT_KEY_DIR.into(),
            rebase: Vec::new(),
            public_url: None,
            kryphocron_host: None,
            pds_url: None,
            repo_key: None,
            handle: None,
            source_db: None,
            source_schema: None,
            allow_newer: false,
            quiet_window: 75,
            dry_run: true,
        }
    }

    #[test]
    fn the_counts_are_printed_per_table_and_per_reason() {
        let mut t = crate::import::items::Tally::default();
        t.read("label", 11);
        t.written("label", 11);
        t.written("member_role", 7);
        t.read("report", 3);
        t.written("report", 2);
        t.skipped("report", 1);
        t.read("label_sig_history", 0);
        *t.reasons.entry("undefined_value_in_history").or_default() += 5;
        assert_eq!(
            tally_lines(&t, false),
            [
                "rows label: read 11, would write 11",
                "rows member_role: read 0, would write 7",
                "rows report: read 3, would write 2, held back or skipped 1",
                "rows noted undefined_value_in_history: 5 (each is a row of import_item)",
            ]
        );
        assert_eq!(tally_lines(&t, true)[0], "rows label: read 11, wrote 11");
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

        // --rebase reaches the source URL; --pds-url needs --repo-key; bad
        // account flags are 64.
        std::fs::write(
            &env_file,
            "OZONE_DB_POSTGRES_URL=postgresql://o:p@postgres:5432/ozone\n",
        )
        .unwrap();
        let mut a = args(env_file.clone());
        a.rebase = vec!["postgres=127.0.0.1:5433".to_owned()];
        let o = options(&a, &config, &env).unwrap();
        assert_eq!(o.source_url, "postgresql://o:p@127.0.0.1:5433/ozone");
        let s = o.setup.unwrap();
        assert!(s.config.is_absolute() && s.config_dir.is_absolute() && s.key_dir.is_absolute());
        for (pds, key, handle) in [
            (Some("https://pds.example"), None, None),
            (Some("http://pds.example"), Some("did:key:zQ3sh"), None),
            (None, Some("zQ3sh"), None),
            (None, None, Some("not a handle")),
        ] {
            let mut a = args(env_file.clone());
            a.pds_url = pds.map(str::to_owned);
            a.repo_key = key.map(str::to_owned);
            a.handle = handle.map(str::to_owned);
            let r = options(&a, &config, &env).unwrap_err();
            assert_eq!(r.exit_code(), 64, "{pds:?} {key:?} {handle:?}: {r}");
        }
        let mut a = args(env_file.clone());
        a.rebase = vec!["nothing".to_owned()];
        assert_eq!(options(&a, &config, &env).unwrap_err().exit_code(), 64);
        let _ = std::fs::remove_file(&env_file);
    }
}
