//! `cairn admin key …`: the
//! operator-tier key commands, against the database and `[labelers]
//! key_dir` directly, so an identity that cannot sign (the primary
//! included) can be fixed without the UI and before `cairn serve` starts.
//!
//! - `list [--identity <did>]`: every identity's key rows, its verdict
//!   (unable to sign and why), the newer key files the database does not
//!   know, orphans, and the lost or forgotten identities `key_dir`'s
//!   sidecars name;
//! - `adopt <did> <file>`: make a `key_dir` file the identity's active key
//!   (asks for `--yes` when its sidecar does not record it as last
//!   `active`);
//! - `dismiss <did> <file>`: record a newer key file as `dismissed`, so it
//!   no longer blocks after a restart; the file is kept;
//! - `forget <did>`: mark a lost identity's sidecar `forgotten`; its host
//!   keeps answering `404`.
//!
//! A `<file>` is a name in `key_dir` (`<identity uuid>-<n>.key`), or a path
//! to one there.

use std::path::Path;
use std::process::ExitCode;

use clap::Subcommand;

use crate::config::Loaded;
use crate::error::exit;
use crate::model::labeler::keyring::{TomlKeys, evaluate};
use crate::model::labeler::keys::{self, Access, KeyDir, KeyError, TOML_MARKER};

/// `cairn admin key …`.
#[derive(Debug, Subcommand)]
pub enum KeyCommand {
    /// Every identity's keys and whether it can sign; the newer key files
    /// and orphans; the lost identities key_dir's sidecars name.
    List {
        /// Only this identity.
        #[arg(long)]
        identity: Option<String>,
    },
    /// Make a key_dir file the identity's active key (after a restore, or
    /// for an identity with no active key): its row is written, or a
    /// discarded or dismissed one reused; any other active key is retired
    /// and a pending one discarded.
    Adopt {
        /// The identity's DID.
        did: String,
        /// The key file, in key_dir.
        file: String,
        /// Adopt even though the sidecar does not record the file as last
        /// active.
        #[arg(long)]
        yes: bool,
    },
    /// Record a key_dir file as dismissed, so it no longer blocks the
    /// identity after a restart. The file is kept.
    Dismiss {
        /// The identity's DID.
        did: String,
        /// The key file, in key_dir.
        file: String,
    },
    /// Mark a lost identity (a sidecar whose DID this database does not
    /// know) forgotten: the status header stops naming it, and its host
    /// keeps answering 404.
    Forget {
        /// The lost identity's DID.
        did: String,
    },
}

/// A refused key command.
pub const KEY_REFUSED: u8 = 65;

/// Run one key command.
pub fn run(command: KeyCommand, config_path: &Path) -> ExitCode {
    let loaded = match super::load_config(config_path) {
        Ok(l) => l,
        Err(code) => return code,
    };
    super::runtime().block_on(run_loaded(&loaded, command))
}

fn refused(e: &KeyError) -> ExitCode {
    eprintln!("cairn admin key: {e}");
    match e {
        KeyError::Tx(_) => ExitCode::from(exit::DATABASE),
        KeyError::NoIdentity(_) => ExitCode::from(super::admin::BAD_ARGUMENT),
        _ => ExitCode::from(KEY_REFUSED),
    }
}

/// The bare file name of `arg`: a name, or a path whose directory is
/// `key_dir` (cairn loads a generated key only from `key_dir`).
fn file_name(dir: &KeyDir, arg: &str) -> Result<String, KeyError> {
    if !arg.contains('/') {
        return Ok(arg.to_owned());
    }
    let path = Path::new(arg);
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| KeyError::Refused(format!("{arg} names no file")))?;
    let parent = path.parent().and_then(|p| p.canonicalize().ok());
    let key_dir = dir.path().and_then(|p| p.canonicalize().ok());
    if parent.is_none() || parent != key_dir {
        return Err(KeyError::Refused(format!(
            "{arg} is not in [labelers] key_dir; cairn loads a generated key only from there"
        )));
    }
    Ok(name.to_owned())
}

/// Run `command` against `loaded`'s database and key directory.
pub async fn run_loaded(loaded: &Loaded, command: KeyCommand) -> ExitCode {
    let pool = match super::connect(loaded).await {
        Ok(p) => p,
        Err(code) => return code,
    };
    let dir = KeyDir::open(loaded.config.labelers.key_dir.as_deref());
    let result = match command {
        KeyCommand::List { identity } => list(&pool, loaded, &dir, identity.as_deref()).await,
        KeyCommand::Adopt { did, file, yes } => adopt(&pool, &dir, &did, &file, yes).await,
        KeyCommand::Dismiss { did, file } => match file_name(&dir, &file) {
            Ok(name) => keys::dismiss(&pool, &dir, &did, &name, "operator")
                .await
                .map(|()| {
                    println!(
                        "dismissed {name} for {did}: it no longer blocks the identity; the file is kept"
                    );
                    ExitCode::SUCCESS
                }),
            Err(e) => Err(e),
        },
        KeyCommand::Forget { did } => keys::forget(&pool, &dir, &did).await.map(|s| {
            println!(
                "forgot {did} (host {}): the status header no longer names it, and its host keeps answering 404. Delete its sidecar and key files only once the host is gone from DNS and the proxy.",
                s.host
            );
            ExitCode::SUCCESS
        }),
    };
    result.unwrap_or_else(|e| refused(&e))
}

async fn adopt(
    pool: &sqlx::PgPool,
    dir: &KeyDir,
    did: &str,
    file: &str,
    yes: bool,
) -> Result<ExitCode, KeyError> {
    let name = file_name(dir, file)?;
    let plan = keys::plan_adopt(pool, dir, did, &name).await?;
    if plan.already_active {
        println!("{name} is already the active key of {did}; nothing to do");
        return Ok(ExitCode::SUCCESS);
    }
    if let Some(warning) = &plan.warning {
        eprintln!("cairn admin key adopt: warning: {warning}");
        if !yes {
            eprintln!("cairn admin key adopt: run it again with --yes to adopt {name} anyway");
            return Ok(ExitCode::from(KEY_REFUSED));
        }
    }
    let done = keys::adopt(pool, dir, &plan, "operator").await?;
    println!(
        "adopted {name} as the active key of {did} ({})",
        plan.public_key
    );
    for f in &done.retired {
        println!("  retired {f}");
    }
    for f in &done.discarded {
        println!("  discarded the pending key {f}");
    }
    Ok(ExitCode::SUCCESS)
}

fn access_line(dir: &KeyDir) -> String {
    let path = dir
        .path()
        .map_or_else(|| "(not set)".to_owned(), |p| p.display().to_string());
    match dir.access() {
        Access::Unset => "key_dir: not set".to_owned(),
        Access::Usable => format!("key_dir: {path} (usable)"),
        Access::ReadOnly(why) => format!("key_dir: {path} (read only: {why})"),
        Access::Unreadable(why) => format!("key_dir: {path} (cannot be read: {why})"),
    }
}

/// The TOML keys as `loaded` names them, each loaded or why not.
fn toml_keys(loaded: &Loaded) -> TomlKeys {
    TomlKeys {
        public: super::serve::try_key_file(
            loaded.config.service.signing_key_path.as_deref(),
            "service",
        )
        .map(std::sync::Arc::new),
        kryphocron: super::serve::try_key_file(
            loaded.config.kryphocron_labeler.signing_key_path.as_deref(),
            "kryphocron_labeler",
        )
        .map(std::sync::Arc::new),
    }
}

/// An identity's loaded active key, or why it did not load.
pub type ActiveKey = Result<std::sync::Arc<crate::auth::key::SigningKey>, String>;

/// Identity `did`'s active key, loaded as the key ring loads it, for an
/// operator command that signs as it (`cairn admin labeler
/// probe`): `None` for a DID no identity has, `Some(Err(why))` when its
/// active key does not load.
///
/// # Errors
///
/// A database error.
pub async fn active_key(
    pool: &sqlx::PgPool,
    loaded: &Loaded,
    did: &str,
) -> Result<Option<ActiveKey>, sqlx::Error> {
    let mut conn = pool.acquire().await?;
    let Some(identity) = keys::identity_by_did(&mut conn, did).await? else {
        return Ok(None);
    };
    let rows = keys::key_rows(&mut conn, identity.id).await?;
    let dir = KeyDir::open(loaded.config.labelers.key_dir.as_deref());
    let v = evaluate(&identity, &rows, &[], &dir, &toml_keys(loaded), None);
    Ok(Some(match v.key {
        Some(k) => Ok(k),
        None => Err(v.active_error.unwrap_or_default()),
    }))
}

async fn list(
    pool: &sqlx::PgPool,
    loaded: &Loaded,
    dir: &KeyDir,
    only: Option<&str>,
) -> Result<ExitCode, KeyError> {
    let toml = toml_keys(loaded);
    let mut conn = pool.acquire().await?;
    let identities = keys::identities(&mut conn).await?;
    let rows = keys::all_key_rows(&mut conn).await?;
    drop(conn);
    let files = if dir.readable() {
        dir.key_files()?
    } else {
        Vec::new()
    };
    let sidecars = if dir.readable() {
        dir.sidecars()?
    } else {
        Vec::new()
    };
    println!("{}", access_line(dir));
    let mut shown = 0;
    for identity in identities
        .iter()
        .filter(|i| only.is_none_or(|d| d == i.did))
    {
        shown += 1;
        let own: Vec<_> = rows
            .iter()
            .filter(|r| r.identity_id == identity.id)
            .cloned()
            .collect();
        let v = evaluate(identity, &own, &files, dir, &toml, None);
        println!(
            "{} (labeler {}, {}, uuid {}, host {})",
            identity.did,
            identity.labeler_id,
            identity.side.slug(),
            identity.uuid,
            identity.host
        );
        match &v.blocked {
            None => println!("  can sign"),
            Some(b) => println!("  unable to sign ({}): {}", b.error_name(), b.why()),
        }
        let sidecar = sidecars.iter().find(|s| s.uuid == identity.uuid);
        for r in &own {
            let file = if r.file == TOML_MARKER {
                "(the TOML signing_key_path)"
            } else {
                r.file.as_str()
            };
            let what = if r.state == "generating" {
                " (an orphan: delete it from the Keys screen)"
            } else {
                ""
            };
            println!(
                "  key n={} {} {} {}{}",
                r.n,
                file,
                r.state,
                r.public_key.as_deref().unwrap_or("-"),
                what
            );
        }
        for f in &v.newer {
            let state = sidecar
                .and_then(|s| s.state_of(f))
                .map_or("state unknown", |s| s);
            println!(
                "  newer key file {f} (the sidecar's last state: {state}): adopt or dismiss it"
            );
        }
        if sidecar.is_none() && dir.readable() {
            println!("  no sidecar in key_dir");
        }
    }
    if only.is_none() {
        for s in sidecars.iter().filter(|s| {
            !identities
                .iter()
                .any(|i| i.did == s.did || i.uuid == s.uuid)
        }) {
            let own: Vec<String> = files
                .iter()
                .filter(|f| f.uuid == s.uuid)
                .map(keys::KeyFileName::file)
                .collect();
            println!(
                "{} (lost{}: a sidecar this database does not know; uuid {}, host {} answers 404)",
                s.did,
                if s.forgotten { ", forgotten" } else { "" },
                s.uuid,
                s.host
            );
            println!(
                "  sidecar {}{}; key files: {}",
                s.uuid,
                keys::SIDECAR_SUFFIX,
                if own.is_empty() {
                    "none".to_owned()
                } else {
                    own.join(", ")
                }
            );
        }
    } else if shown == 0 {
        return Err(KeyError::NoIdentity(only.unwrap_or_default().to_owned()));
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
#[path = "key_tests.rs"]
mod tests;
