//! The setup wizard's import from an existing Ozone install.
//!
//! - **Where it is.** The operator names the Ozone install's directory (or
//!   its env file) as cairn's container sees it, optionally Ozone's
//!   database URL in place of the env's, and `--rebase`-style rewrites. The
//!   env is read and the database reached at once; what was found is shown
//!   before the wizard goes on.
//! - **The check.** `cairn import ozone --dry-run`'s run, in the
//!   background (it holds the source quiet for the quiet window), its report
//!   shown on the review page.
//! - **The import.** The same run without `--dry-run`, as setup's finish:
//!   the importer writes the configuration under the pending name and the
//!   keys into the setup folder, migrates the target and names the owner;
//!   the configuration is renamed into place once it committed.
//!
//! Every refusal is shown as the importer words it.

use std::path::{Path, PathBuf};
use std::time::Duration;

use super::{Answers, PENDING_FILE, Setup};
use crate::cli::import::{DEFAULT_KEY_DIR, outcome_lines};
use crate::import::env::{EnvFile, Rebase};
use crate::import::refusal::{Endpoint, Refusal};
use crate::import::run::{self, Options, Owner};
use crate::import::setup::Inputs;
use crate::import::source::{self, LockTiming, Source, schema_name_ok};
use crate::import::version::SourceVersion;

/// Where the shipped compose file mounts the Ozone install.
pub const MOUNT: &str = "/import/ozone";
/// The env file names looked for in a directory, in order.
const ENV_NAMES: [&str; 2] = ["ozone.env", ".env"];
/// In a `stubs` build: the `[dev]` lines the import's resolvers use.
#[cfg(feature = "stubs")]
pub const DEV_ENV: &str = "CAIRN_SETUP_DEV";
/// How long the source step waits for Ozone's database.
const PROBE_TIMEOUT: Duration = Duration::from_secs(15);

/// The Ozone install the wizard imports.
#[derive(Debug, Clone, Default)]
pub(super) struct OzoneSource {
    /// The path as typed.
    pub path_input: String,
    /// Ozone's database URL as typed; empty: the env's.
    pub db_input: String,
    /// The rewrites as typed, one per line.
    pub rebase_input: String,
    /// The env file found.
    pub env_path: PathBuf,
    /// What was found, for the page.
    pub found: Vec<(&'static str, String)>,
}

/// The wizard's state of the import run.
#[derive(Debug, Clone, Default)]
pub(super) enum Job {
    /// No run yet, or the answers changed since.
    #[default]
    Idle,
    /// A run is going.
    Running {
        /// A dry run.
        dry: bool,
    },
    /// A run ended.
    Done {
        /// It was a dry run.
        dry: bool,
        /// It passed (a dry run) or committed.
        ok: bool,
        /// Its report, or its refusal.
        lines: Vec<String>,
    },
}

impl Job {
    pub(super) fn running(&self) -> bool {
        matches!(self, Self::Running { .. })
    }

    /// A dry run passed, so the import may run.
    pub(super) fn checked(&self) -> bool {
        matches!(
            self,
            Self::Done {
                dry: true,
                ok: true,
                ..
            }
        )
    }

    /// The template's name for it.
    pub(super) fn stage(&self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Running { dry: true } => "checking",
            Self::Running { dry: false } => "importing",
            Self::Done {
                dry: true,
                ok: true,
                ..
            } => "checked",
            Self::Done { dry: true, .. } => "check-failed",
            Self::Done { ok: true, .. } => "imported",
            Self::Done { .. } => "import-failed",
        }
    }

    pub(super) fn lines(&self) -> Vec<String> {
        match self {
            Self::Done { lines, .. } => lines.clone(),
            _ => Vec::new(),
        }
    }
}

/// The message for a path cairn's container does not see.
pub(super) fn not_visible(input: &str) -> String {
    format!(
        "cairn cannot see {input} from inside its container. In docker-compose.yml, under the cairn service's volumes, uncomment the line \"# - /srv/ozone:{MOUNT}:ro\" and put your Ozone directory in place of /srv/ozone; run docker compose up -d (cairn restarts and prints a new setup key), then enter {MOUNT} here."
    )
}

/// The env file `input` names: the file itself, or the first of
/// [`ENV_NAMES`] in the directory.
fn env_file_of(input: &str) -> Result<PathBuf, String> {
    let p = Path::new(input);
    if input.is_empty() || !p.is_absolute() {
        return Err(format!(
            "Name the Ozone directory as an absolute path, as cairn's container sees it ({MOUNT} with the shipped compose file)."
        ));
    }
    if !p.exists() {
        return Err(not_visible(input));
    }
    if p.is_file() {
        return Ok(p.to_owned());
    }
    ENV_NAMES
        .iter()
        .map(|n| p.join(n))
        .find(|f| f.is_file())
        .ok_or_else(|| {
            format!(
                "{input} has no {} file. Name Ozone's env file itself (the file of OZONE_ variables its compose file reads).",
                ENV_NAMES.join(" or ")
            )
        })
}

/// The rewrites typed, one per line.
fn rebases(input: &str) -> Result<Vec<Rebase>, String> {
    input
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(Rebase::parse)
        .collect()
}

/// The env, rewritten, and the source URL and schema it gives.
fn source_of(src: &OzoneSource) -> Result<(EnvFile, String, String), Refusal> {
    let rebases = rebases(&src.rebase_input).map_err(Refusal::BadArgument)?;
    let file = EnvFile::read(&src.env_path)
        .map_err(Refusal::BadArgument)?
        .rebased(&rebases);
    let url = if src.db_input.is_empty() {
        file.get("OZONE_DB_POSTGRES_URL")
            .ok_or_else(|| {
                Refusal::BadArgument(
                    "the env file sets no OZONE_DB_POSTGRES_URL; give Ozone's database URL"
                        .to_owned(),
                )
            })?
            .to_owned()
    } else {
        src.db_input.clone()
    };
    let schema = file
        .get("OZONE_DB_POSTGRES_SCHEMA")
        .unwrap_or("public")
        .to_owned();
    if !schema_name_ok(&schema) {
        return Err(Refusal::BadArgument(
            "the source schema must be letters and underscores only, as Ozone requires".to_owned(),
        ));
    }
    Ok((file, url, schema))
}

impl Setup {
    /// The source step: read the env, reach the database, and say what was
    /// found. The error is the page's message.
    pub(super) async fn probe(
        &self,
        path: &str,
        db: &str,
        rewrites: &str,
    ) -> Result<OzoneSource, String> {
        let mut src = OzoneSource {
            path_input: path.to_owned(),
            db_input: db.to_owned(),
            rebase_input: rewrites.to_owned(),
            env_path: env_file_of(path)?,
            found: Vec::new(),
        };
        let (file, url, schema) = source_of(&src).map_err(|r| r.to_string())?;
        let Some(at) = Endpoint::of(&url) else {
            return Err("Ozone's database URL does not parse as a Postgres URL.".to_owned());
        };
        if Endpoint::of(&self.db_url).is_some_and(|t| t.host == at.host) {
            return Err(format!(
                "Ozone's database is named by the host {}, which is also cairn's own database here. Give Ozone's database address by its container name (docker ps shows it), or add a rewrite such as {}=ozone-postgres-1:{}.",
                at.host, at.host, at.port
            ));
        }
        let read = async {
            let mut s =
                Source::open(&url, &schema, &source::nonce_name(), LockTiming::default()).await?;
            s.catalog().await
        };
        let catalog = match tokio::time::timeout(PROBE_TIMEOUT, read).await {
            Ok(Ok(c)) => c,
            Ok(Err(r)) => {
                return Err(format!(
                    "cairn could not read Ozone's {at}: {r}. cairn's container must reach it: attach cairn to Ozone's compose network (docker-compose.yml, the lines marked \"Moving from Ozone\"), or give an address cairn reaches."
                ));
            }
            Err(_) => {
                return Err(format!(
                    "cairn could not reach Ozone's {at} within {} s. cairn's container must reach it: attach cairn to Ozone's compose network (docker-compose.yml, the lines marked \"Moving from Ozone\"), or give an address cairn reaches.",
                    PROBE_TIMEOUT.as_secs()
                ));
            }
        };
        let version = SourceVersion::of(&catalog.applied).map_or_else(
            || "none: its kysely_migration holds no applied migration".to_owned(),
            |v| {
                if v.unknown.is_empty() {
                    v.newest
                } else {
                    format!(
                        "{} ({} migration(s) this cairn does not know; the import refuses it)",
                        v.newest,
                        v.unknown.len()
                    )
                }
            },
        );
        let env = |k: &str| file.get(k).unwrap_or("not set").to_owned();
        src.found = vec![
            ("Env file", src.env_path.display().to_string()),
            ("Ozone's service DID", env("OZONE_SERVER_DID")),
            ("Ozone's address", env("OZONE_PUBLIC_URL")),
            ("cairn's address", format!("https://{}", self.domain)),
            ("Database", format!("{at}, schema {schema}")),
            ("Ozone version", version),
            ("Tables", catalog.shape.tables.len().to_string()),
        ];
        Ok(src)
    }

    /// A `stubs` build's resolvers for the run: [`DEV_ENV`] holds a `[dev]`
    /// table's lines (`stub_origins`, `plc_url`), as an existing
    /// configuration's `[dev]` gives `cairn import ozone` its resolvers.
    /// For tests that must not reach a public service.
    #[cfg(feature = "stubs")]
    fn dev_net(&self, a: &Answers) -> Option<crate::import::setup::Net> {
        let dev = std::env::var(DEV_ENV)
            .ok()
            .filter(|v| !v.trim().is_empty())?;
        let text = format!("{}\n[dev]\n{dev}\n", self.config_text(a));
        let loaded = match crate::config::load(&text, &self.env()) {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!(event = "setup_dev_ignored", error = %e);
                return None;
            }
        };
        let http = crate::cli::serve::upstream_http(&loaded);
        Some(crate::import::setup::Net {
            dids: crate::cli::serve::upstream_resolver(&loaded, http.clone()),
            handles: crate::clients::handle::HandleResolver::new(http),
        })
    }

    /// The run's options for `a`.
    fn import_options(&self, a: &Answers, dry_run: bool) -> Result<Options, Refusal> {
        let src = a
            .ozone
            .as_ref()
            .ok_or_else(|| Refusal::BadArgument("name the Ozone install first".to_owned()))?;
        let (file, url, schema) = source_of(src)?;
        let owner = Owner::parse(if a.owner_input.is_empty() {
            &a.owner_did
        } else {
            &a.owner_input
        })?;
        let prism_did = crate::config::Did::parse(&a.prism_did).ok_or_else(|| {
            Refusal::BadArgument(format!("prism's DID {:?} is not a DID", a.prism_did))
        })?;
        let twin = if a.twin.is_empty() {
            self.default_twin()
        } else {
            a.twin.clone()
        };
        let mut opts = Options::new(url, schema, self.db_url.clone());
        opts.setup = Some(Inputs {
            env: file,
            config: self.dir.join(PENDING_FILE),
            config_dir: self.dir.clone(),
            key_dir: self
                .key_dir
                .clone()
                .unwrap_or_else(|| PathBuf::from(DEFAULT_KEY_DIR)),
            owner: owner.clone(),
            prism_did: prism_did.clone(),
            public_url: Some(format!("https://{}", self.domain)),
            kryphocron_host: Some(twin),
            pds_url: None,
            repo_key: None,
            handle: None,
        });
        opts.owner = Some(owner);
        opts.prism_did = Some(prism_did);
        opts.dry_run = dry_run;
        #[cfg(feature = "stubs")]
        {
            opts.net = self.dev_net(a);
        }
        Ok(opts)
    }

    /// One run of the importer for `a`: its report, or its refusal, as
    /// lines. `Ok` when a dry run passed or an import committed.
    pub(super) async fn import(
        &self,
        a: &Answers,
        dry_run: bool,
    ) -> Result<Vec<String>, Vec<String>> {
        #[cfg(test)]
        if let Some(r) = self.fake_import.lock().unwrap().clone() {
            // As a committed run leaves it: the configuration under the
            // pending name.
            if !dry_run && r.is_ok() {
                std::fs::write(self.dir.join(PENDING_FILE), "# imported\n").unwrap();
            }
            return r;
        }
        let opts = self.import_options(a, dry_run).map_err(|r| {
            vec![format!(
                "refused: {}",
                crate::import::refusal::Failure::from(r)
            )]
        })?;
        if !dry_run {
            std::fs::create_dir_all(&self.dir).map_err(|e| {
                vec![format!(
                    "cairn could not make the setup folder: {}",
                    e.kind()
                )]
            })?;
        }
        tracing::info!(event = "setup_import_started", dry_run);
        match run::run(opts).await {
            Ok(o) => {
                let mut lines = outcome_lines(&o);
                match (&o.committed, dry_run) {
                    (_, true) => Ok(lines),
                    (Some(c), false) => {
                        lines.push(format!(
                            "committed: import run {}, report sha256 {}",
                            c.run_id,
                            hex::encode(c.report_sha256)
                        ));
                        Ok(lines)
                    }
                    (None, false) => {
                        lines.push(
                            "nothing was committed; the files it made were removed".to_owned(),
                        );
                        Err(lines)
                    }
                }
            }
            Err(f) => {
                tracing::warn!(event = "setup_import_refused", refusal = f.refusal.name());
                Err(format!("refused: {f}").lines().map(str::to_owned).collect())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_env_file_is_found_in_the_directory_or_named() {
        let dir = std::env::temp_dir().join(format!("cairn-setup-ozone-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let d = dir.to_string_lossy().into_owned();
        // Relative, absent, and a directory with no env file are refused.
        assert!(env_file_of("ozone").unwrap_err().contains("absolute"));
        let absent = dir.join("absent").to_string_lossy().into_owned();
        assert!(env_file_of(&absent).unwrap_err().contains(MOUNT));
        assert!(env_file_of(&d).unwrap_err().contains("ozone.env"));
        std::fs::write(dir.join(".env"), "A=1\n").unwrap();
        assert_eq!(env_file_of(&d).unwrap(), dir.join(".env"));
        std::fs::write(dir.join("ozone.env"), "A=1\n").unwrap();
        assert_eq!(env_file_of(&d).unwrap(), dir.join("ozone.env"));
        let named = dir.join(".env").to_string_lossy().into_owned();
        assert_eq!(env_file_of(&named).unwrap(), dir.join(".env"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_source_comes_from_the_env_then_the_typed_url() {
        let dir =
            std::env::temp_dir().join(format!("cairn-setup-ozone-src-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let env = dir.join("ozone.env");
        std::fs::write(
            &env,
            "OZONE_DB_POSTGRES_URL=postgresql://o:p@postgres:5432/ozone\n",
        )
        .unwrap();
        let mut src = OzoneSource {
            env_path: env.clone(),
            rebase_input: "postgres=ozone-pg:5432\n\n".to_owned(),
            ..OzoneSource::default()
        };
        let (_, url, schema) = source_of(&src).unwrap();
        assert_eq!(url, "postgresql://o:p@ozone-pg:5432/ozone");
        assert_eq!(schema, "public");
        src.db_input = "postgres://x/y".to_owned();
        assert_eq!(source_of(&src).unwrap().1, "postgres://x/y");
        src.rebase_input = "nothing".to_owned();
        assert!(matches!(source_of(&src), Err(Refusal::BadArgument(_))));
        std::fs::write(&env, "OTHER=1\n").unwrap();
        src.rebase_input.clear();
        src.db_input.clear();
        assert!(matches!(source_of(&src), Err(Refusal::BadArgument(_))));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
