//! `cairn admin …`: the operator commands. They run against
//! the database directly or through cairn's admin XRPC, and never take the
//! instance lock.

use std::path::Path;
use std::process::ExitCode;

use clap::Subcommand;

use crate::auth::roles;
use crate::db::audit;
use crate::error::exit;
use crate::model::labels::current_labels;
use crate::model::labels::identity::{kind_for_subject, labeler_did};
use crate::model::subject::Subject;

/// The admin subcommands.
#[derive(Debug, Subcommand)]
pub enum AdminCommand {
    /// Show holds, frozen outbox rows and the effective mode.
    Status,
    /// The audit chain.
    Audit {
        /// The audit command to run.
        #[command(subcommand)]
        command: AuditCommand,
    },
    /// Team members.
    Member {
        /// The member command to run.
        #[command(subcommand)]
        command: MemberCommand,
    },
    /// A subject's current labels and their labeler, from the database:
    /// the latest row per (cid, val), active or not, with exp.
    Labels {
        /// An account DID or a record AT-URI.
        subject: String,
    },
    /// Prove relay versions stored before verification existed, from the
    /// author's PDS (`com.atproto.sync.getRecord`, after the account check):
    /// each `not_checked` relay version that is still its URI's current
    /// version is raised to `verified` with a proof row when the signed repo
    /// holds it. Proves presence only; changes nothing else.
    RelayProofBackfill,
    /// Retry a `dead` or `reconcile_failed` outbox row: clears both
    /// flags and their counters; a `reconcile_failed` row is reconciled
    /// again. Refuses a `restore_frozen` row (`unfreeze` releases it), and,
    /// within 7 days of `cairn admin restored`, a row whose desired state is
    /// `applied = false` unless `--force`.
    Retry {
        /// The outbox row id (as the Outbox screen lists it).
        #[arg(required_unless_present = "target", conflicts_with = "target")]
        row: Option<i64>,
        /// Retry every failed row of this target DID instead.
        #[arg(long)]
        target: Option<String>,
        /// Inside the restore window, retry rows that would lift a takedown.
        #[arg(long)]
        force: bool,
    },
    /// CDN and video invalidations.
    Cdn {
        /// The CDN command to run.
        #[command(subcommand)]
        command: CdnCommand,
    },
    /// After restoring the database from a backup, before `cairn serve`
    /// starts (restore runbook step 3): hold every label write and the timed
    /// reverser, set a new restore epoch and the 7-day restore window, make
    /// every applied outbox row reconcile-due and freeze unconfirmed
    /// reversals. Refuses while a timed hold is already set unless
    /// `--again`.
    Restored {
        /// Run again over a database that already carries a timed hold.
        #[arg(long)]
        again: bool,
    },
    /// Release the label hold for every labeler once prism shows its replay
    /// (restore runbook step 5). The timed reverser stays held.
    ReleaseLabels,
    /// Release the timed reverser (and the scheduled takedowns) at the
    /// end of the restore runbook (step 8). Refuses (exit 65) while labels are
    /// held; a no-op when no timed hold is set.
    RestoreDone,
    /// Unfreeze a `restore_frozen` outbox row so its push runs (restore
    /// runbook step 7); a record row also unfreezes the frozen blob rows listed under it.
    Unfreeze {
        /// The outbox row id.
        row: i64,
    },
    /// Restore runbook step 6, scripted: replay what was
    /// done after the backup, by each subject's final state, as a moderator
    /// over admin XRPC. Runs only between `release-labels` and
    /// `restore-done`; `--dry-run` prints the plan.
    RestoreReplay {
        /// The team's records: every subject acted on after the backup,
        /// with its final state (JSON).
        #[arg(long)]
        records: std::path::PathBuf,
        /// prism's label export for both labelers (JSON, runbook step 2).
        #[arg(long)]
        export: std::path::PathBuf,
        /// The moderator acting (their DID).
        #[arg(long)]
        moderator: String,
        /// The moderator's app password, in a file with mode 0600.
        #[arg(long)]
        password_file: std::path::PathBuf,
        /// The moderator's PDS (else their DID document's).
        #[arg(long)]
        moderator_pds: Option<url::Url>,
        /// Link services' recovery (JSON): the extracts, each link
        /// service's copy, the feeds' answers, decisions, the ledger and
        /// the restore log (docs/restoring.md, "Link services").
        #[arg(long)]
        link_safety: Option<std::path::PathBuf>,
        /// Recompute statistics from this date (the backup's, YYYY-MM-DD)
        /// to yesterday, in-process, once the queue router has caught up.
        #[arg(long)]
        refresh_stats_from: Option<chrono::NaiveDate>,
        /// Print the plan and send nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Link safety after a restore, steps 0 and 1: write the configured
    /// database's safelink log, head and restore epoch as JSON. Run it
    /// against the database about to be replaced (before `cairn admin
    /// restored`), and against the restored backup before `cairn serve`
    /// starts.
    SafelinkExtract {
        /// The file to write (mode 0600; it holds rule URLs).
        #[arg(long)]
        out: std::path::PathBuf,
    },
    /// prism re-index notes.
    ReindexNote {
        /// The note command to run.
        #[command(subcommand)]
        command: ReindexNoteCommand,
    },
    /// Labeler identities.
    Labeler {
        /// The labeler command to run.
        #[command(subcommand)]
        command: LabelerCommand,
    },
    /// Labeler keys and the key directory: list, adopt, dismiss,
    /// forget.
    Key {
        /// The key command to run.
        #[command(subcommand)]
        command: super::key::KeyCommand,
    },
    /// The Locus trust link's key: print its `did:key`
    /// and the line the Locus admin runs to pin it. It lives in `[labelers]
    /// key_dir` as `locus.key` (mode 0600), generated there when missing.
    LocusKey,
}

/// `cairn admin labeler …`.
#[derive(Debug, Subcommand)]
pub enum LabelerCommand {
    /// Probe an identity at prism now: an E6 call signed as
    /// the identity, asking about its own DID. `200` marks it confirmed at
    /// prism, `401` clears that; the hourly probe of `cairn serve` does the
    /// same. Exits 0 when confirmed, 65 when prism refused it, 69 when the
    /// call failed or the identity's key is not available here.
    Probe {
        /// The identity's DID.
        did: String,
    },
    /// Delete a labeler for good (operator tier, as the
    /// UI's Delete): every row of it, its key files and sidecars; its DIDs
    /// and hosts are freed and its DID documents stop being served (the
    /// running server drops it at once). Its accounts are queued for
    /// deletion at their PDS (the Locus trust link), which the running
    /// server delivers. Refused for the primary, an active labeler (disable
    /// it first), one with a record still published, or one whose takedowns
    /// are in force. Without `--yes` it prints what it would delete and
    /// changes nothing (exit 65).
    Delete {
        /// The labeler: an identity's DID or handle, or its slug.
        labeler: String,
        /// Delete it.
        #[arg(long)]
        yes: bool,
    },
    /// Set a labeler's public account (operator tier, direct database): the
    /// PDS its repo is on and the repo's `#atproto` key, and optionally its
    /// handle. A did:web document cairn serves names them as `#atproto_pds`,
    /// `#atproto` and `alsoKnownAs`, and `publish-service-record` writes to
    /// that PDS. Works on an active labeler; a running server picks the
    /// change up at once. Exits 0 when set, 64 for a bad argument or no
    /// such labeler, 65 when refused, 70 on a database error.
    Account {
        /// The labeler: an identity's DID or handle, or its slug.
        labeler: String,
        /// The PDS the account's repo is on (https).
        #[arg(long)]
        pds_url: String,
        /// The repo's signing key, a `did:key`.
        #[arg(long)]
        repo_key: String,
        /// The account's handle.
        #[arg(long)]
        handle: Option<String>,
    },
}

/// `cairn admin labeler account`: the change was refused.
pub const ACCOUNT_REFUSED: u8 = 65;

/// `cairn admin labeler delete`: refused, or not confirmed with `--yes`.
pub const DELETE_REFUSED: u8 = 65;

/// `cairn admin labeler probe`: prism refused the identity (`401`).
pub const PROBE_REFUSED: u8 = 65;
/// `cairn admin labeler probe`: the call failed, or the key is not here.
pub const PROBE_UNAVAILABLE: u8 = 69;

/// `cairn admin reindex-note …`.
#[derive(Debug, Subcommand)]
pub enum ReindexNoteCommand {
    /// Resolve a re-index note by hand (`resolved_by = 'operator'`, with the
    /// reason), so the subject and Outbox screens stop showing it. Logged as
    /// `reindex_note_resolved`; not part of the audit chain.
    Resolve {
        /// The note id (as the Outbox screen lists it).
        id: i64,
        /// Why it is resolved.
        #[arg(long)]
        reason: String,
    },
}

/// `cairn admin reindex-note resolve` found nothing to resolve.
pub const NOTE_NOT_RESOLVED: u8 = 65;

/// `cairn admin retry` refused the row.
pub const RETRY_REFUSED: u8 = 65;

/// `cairn admin cdn …`.
#[derive(Debug, Subcommand)]
pub enum CdnCommand {
    /// Requeue a `failed` invalidation, or every one with `--failed`. Its
    /// paths are recomputed from the current `[cdn]` templates and
    /// endpoint (a CloudFront row whose paths changed gets a new
    /// `CallerReference`), its attempts reset; the running server sends it
    /// within seconds.
    Retry {
        /// The invalidation's id (as the Outbox screen lists it).
        #[arg(required_unless_present = "failed", conflicts_with = "failed")]
        id: Option<i64>,
        /// Requeue every failed invalidation.
        #[arg(long)]
        failed: bool,
    },
}

/// `cairn admin member …`: the operator-tier team commands.
/// They ignore the hierarchy, keep working under any role
/// configuration, and write a `config_change` row each; only the last
/// enabled owner is protected (`LastOwner`).
#[derive(Debug, Subcommand)]
pub enum MemberCommand {
    /// Give a member a role, creating its roster row if needed, and
    /// re-enable it: on the primary by default (clearing its disabled flag
    /// there), on `--labeler <slug>`, or as the instance role with
    /// `--instance`. Owner recovery is `member add <did> owner --instance`.
    Add {
        /// The member's DID, or a handle (resolved and checked both ways).
        did: String,
        /// The role's name (`owner`, `admin`, `moderator`, `triage`, or an
        /// operator's own).
        role: String,
        /// Give the instance role.
        #[arg(long, conflicts_with = "labeler")]
        instance: bool,
        /// The labeler (its slug).
        #[arg(long)]
        labeler: Option<String>,
    },
    /// Remove a member's role on the primary, on `--labeler <slug>`, or its
    /// instance role with `--instance`.
    RemoveRole {
        /// The member's DID, or a handle (resolved and checked both ways).
        did: String,
        /// Remove the instance role.
        #[arg(long, conflicts_with = "labeler")]
        instance: bool,
        /// The labeler (its slug).
        #[arg(long)]
        labeler: Option<String>,
    },
    /// Disable a member roster-wide: nothing anywhere.
    Disable {
        /// The member's DID, or a handle (resolved and checked both ways).
        did: String,
    },
    /// Clear a member's roster-wide disable.
    Enable {
        /// The member's DID, or a handle (resolved and checked both ways).
        did: String,
    },
}

/// `cairn admin member …` refused the change (the last owner, or a role
/// before the import).
pub const MEMBER_REFUSED: u8 = 65;

/// The exit code for a refused argument (an invalid DID, role or subject).
pub const BAD_ARGUMENT: u8 = 64;

/// `cairn admin audit …`.
#[derive(Debug, Subcommand)]
pub enum AuditCommand {
    /// Recompute every labeler's audit chain and report each, and every
    /// broken link. Exits 0 when every chain is intact, 1 when a link is
    /// broken.
    Verify,
}

/// Run one admin command.
pub fn run(command: AdminCommand, config_path: &Path) -> ExitCode {
    match command {
        AdminCommand::Status => restore_command(config_path, RestoreCommand::Status),
        AdminCommand::Restored { again } => {
            restore_command(config_path, RestoreCommand::Restored { again })
        }
        AdminCommand::ReleaseLabels => restore_command(config_path, RestoreCommand::ReleaseLabels),
        AdminCommand::RestoreDone => restore_command(config_path, RestoreCommand::RestoreDone),
        AdminCommand::Unfreeze { row } => {
            restore_command(config_path, RestoreCommand::Unfreeze { row })
        }
        AdminCommand::Audit {
            command: AuditCommand::Verify,
        } => {
            let loaded = match super::load_config(config_path) {
                Ok(l) => l,
                Err(code) => return code,
            };
            super::runtime().block_on(audit_verify(&loaded))
        }
        AdminCommand::Member { command } => {
            let loaded = match super::load_config(config_path) {
                Ok(l) => l,
                Err(code) => return code,
            };
            super::runtime().block_on(member(&loaded, &command))
        }
        AdminCommand::Labels { subject } => {
            let loaded = match super::load_config(config_path) {
                Ok(l) => l,
                Err(code) => return code,
            };
            super::runtime().block_on(labels(&loaded, &subject))
        }
        AdminCommand::RelayProofBackfill => {
            let loaded = match super::load_config(config_path) {
                Ok(l) => l,
                Err(code) => return code,
            };
            super::runtime().block_on(relay_proof_backfill(&loaded))
        }
        AdminCommand::Retry { row, target, force } => {
            let loaded = match super::load_config(config_path) {
                Ok(l) => l,
                Err(code) => return code,
            };
            super::runtime().block_on(retry(&loaded, row, target.as_deref(), force))
        }
        AdminCommand::Cdn {
            command: CdnCommand::Retry { id, failed },
        } => {
            let loaded = match super::load_config(config_path) {
                Ok(l) => l,
                Err(code) => return code,
            };
            super::runtime().block_on(cdn_retry(&loaded, id, failed))
        }
        AdminCommand::RestoreReplay {
            records,
            export,
            moderator,
            password_file,
            moderator_pds,
            link_safety,
            refresh_stats_from,
            dry_run,
        } => super::restore_replay::run(
            config_path,
            &super::restore_replay::Args {
                records: &records,
                export: &export,
                moderator: &moderator,
                password_file: &password_file,
                moderator_pds: moderator_pds.as_ref(),
                link_safety: link_safety.as_deref(),
                refresh_stats_from,
                dry_run,
            },
        ),
        AdminCommand::SafelinkExtract { out } => {
            let loaded = match super::load_config(config_path) {
                Ok(l) => l,
                Err(code) => return code,
            };
            super::runtime().block_on(safelink_extract(&loaded, &out))
        }
        AdminCommand::ReindexNote {
            command: ReindexNoteCommand::Resolve { id, reason },
        } => {
            let loaded = match super::load_config(config_path) {
                Ok(l) => l,
                Err(code) => return code,
            };
            super::runtime().block_on(reindex_note_resolve(&loaded, id, &reason))
        }
        AdminCommand::Key { command } => super::key::run(command, config_path),
        AdminCommand::LocusKey => {
            let loaded = match super::load_config(config_path) {
                Ok(l) => l,
                Err(code) => return code,
            };
            locus_key(&loaded)
        }
        AdminCommand::Labeler {
            command: LabelerCommand::Probe { did },
        } => {
            let loaded = match super::load_config(config_path) {
                Ok(l) => l,
                Err(code) => return code,
            };
            super::runtime().block_on(labeler_probe(&loaded, &did))
        }
        AdminCommand::Labeler {
            command: LabelerCommand::Delete { labeler, yes },
        } => {
            let loaded = match super::load_config(config_path) {
                Ok(l) => l,
                Err(code) => return code,
            };
            super::runtime().block_on(labeler_delete(&loaded, &labeler, yes))
        }
        AdminCommand::Labeler {
            command:
                LabelerCommand::Account {
                    labeler,
                    pds_url,
                    repo_key,
                    handle,
                },
        } => {
            let loaded = match super::load_config(config_path) {
                Ok(l) => l,
                Err(code) => return code,
            };
            super::runtime().block_on(labeler_account(
                &loaded,
                &labeler,
                &pds_url,
                &repo_key,
                handle.as_deref(),
            ))
        }
    }
}

/// `cairn admin labeler account`: the public identity's account fields
/// through the setup's own writers.
async fn labeler_account(
    loaded: &crate::config::Loaded,
    input: &str,
    pds_url: &str,
    repo_key: &str,
    handle: Option<&str>,
) -> ExitCode {
    let pool = match super::connect(loaded).await {
        Ok(p) => p,
        Err(code) => return code,
    };
    labeler_account_on(&pool, input, pds_url, repo_key, handle).await
}

pub(crate) async fn labeler_account_on(
    pool: &sqlx::PgPool,
    input: &str,
    pds_url: &str,
    repo_key: &str,
    handle: Option<&str>,
) -> ExitCode {
    use crate::model::labeler::registry::Side;
    use crate::model::labeler::setup::{self, SetupError};
    let id = match labeler_named(pool, input).await {
        Ok(Some(id)) => id,
        Ok(None) => {
            eprintln!("cairn admin labeler account: no labeler is {input:?}");
            return ExitCode::from(BAD_ARGUMENT);
        }
        Err(code) => return code,
    };
    if !repo_key.trim().starts_with("did:key:z") {
        eprintln!("cairn admin labeler account: --repo-key is a did:key");
        return ExitCode::from(BAD_ARGUMENT);
    }
    if let Some(h) = handle
        && crate::clients::handle::normalize(h).is_err()
    {
        eprintln!("cairn admin labeler account: --handle {h:?} is not a handle");
        return ExitCode::from(BAD_ARGUMENT);
    }
    let report = |e: SetupError| match e {
        SetupError::Refused(m) => {
            eprintln!("cairn admin labeler account: refused: {m}");
            ExitCode::from(ACCOUNT_REFUSED)
        }
        other => {
            eprintln!("cairn admin labeler account: {other}");
            ExitCode::from(exit::DATABASE)
        }
    };
    if let Err(e) = setup::set_account_and_handle(
        pool,
        "operator",
        id,
        Side::Public,
        pds_url,
        repo_key,
        handle,
    )
    .await
    {
        return report(e);
    }
    println!(
        "labeler {id}: its public account is at {}{}",
        pds_url.trim(),
        handle.map(|h| format!(", handle {h}")).unwrap_or_default()
    );
    ExitCode::SUCCESS
}

/// `cairn admin locus-key`: the Locus key's `did:key` (generated when
/// missing) and the `set-key` line. Exit 78 without a usable `key_dir`.
fn locus_key(loaded: &crate::config::Loaded) -> ExitCode {
    use crate::model::labeler::keys::KeyDir;
    use crate::model::labeler::locus;
    let dir = KeyDir::open(loaded.config.labelers.key_dir.as_deref());
    match locus::load_or_create(&dir) {
        Ok(Some(k)) => {
            let did_key = k.did_key();
            println!("{did_key}");
            println!(
                "give this to the Locus admin: {}",
                locus::set_key_line(loaded.config.service.did.as_str(), &did_key)
            );
            ExitCode::SUCCESS
        }
        Ok(None) => {
            eprintln!(
                "cairn admin locus-key: [labelers] key_dir is not set, or it is read-only and holds no {}",
                locus::LOCUS_KEY_FILE
            );
            ExitCode::from(exit::CONFIG)
        }
        Err(e) => {
            eprintln!("cairn admin locus-key: {e}");
            ExitCode::from(exit::CONFIG)
        }
    }
}

/// The labeler `input` names: an identity's DID, a handle (resolved, then
/// its DID), or a slug.
async fn labeler_named(pool: &sqlx::PgPool, input: &str) -> Result<Option<i64>, ExitCode> {
    let input = input.trim();
    let by = |sql: &'static str, v: String| async move {
        sqlx::query_scalar::<_, i64>(sql)
            .bind(v)
            .fetch_optional(pool)
            .await
    };
    let db = |e: sqlx::Error| {
        eprintln!(
            "cairn admin labeler: {}",
            crate::db::describe_connect_error(&e)
        );
        ExitCode::from(exit::DATABASE)
    };
    let did_sql = "SELECT labeler_id FROM labeler_identity WHERE did = $1";
    if input.starts_with("did:") {
        return by(did_sql, input.to_owned()).await.map_err(db);
    }
    if let Some(id) = by("SELECT id FROM labeler WHERE slug = $1", input.to_owned())
        .await
        .map_err(db)?
    {
        return Ok(Some(id));
    }
    // A handle: the identity whose handle it is, else the DID it resolves
    // to.
    if let Some(id) = by(
        "SELECT labeler_id FROM labeler_identity WHERE lower(handle) = lower($1)",
        input.to_owned(),
    )
    .await
    .map_err(db)?
    {
        return Ok(Some(id));
    }
    match super::account_of(input).await {
        Ok(a) => by(did_sql, a.did).await.map_err(db),
        Err(_) => Ok(None),
    }
}

/// `cairn admin labeler delete <labeler> [--yes]`.
async fn labeler_delete(loaded: &crate::config::Loaded, input: &str, yes: bool) -> ExitCode {
    use crate::model::labeler::keys::KeyDir;
    use crate::model::labeler::lifecycle;
    let pool = match super::connect(loaded).await {
        Ok(p) => p,
        Err(code) => return code,
    };
    let id = match labeler_named(&pool, input).await {
        Ok(Some(id)) => id,
        Ok(None) => {
            eprintln!("cairn admin labeler delete: no labeler is {input:?}");
            return ExitCode::from(BAD_ARGUMENT);
        }
        Err(code) => return code,
    };
    let plan = match lifecycle::delete_plan(&pool, id).await {
        Ok(Some(p)) => p,
        Ok(None) => {
            eprintln!("cairn admin labeler delete: no labeler is {input:?}");
            return ExitCode::from(BAD_ARGUMENT);
        }
        Err(e) => {
            eprintln!(
                "cairn admin labeler delete: {}",
                crate::db::describe_connect_error(&e)
            );
            return ExitCode::from(exit::DATABASE);
        }
    };
    println!(
        "labeler {} ({}, {:?}): {}",
        plan.id,
        plan.slug,
        plan.name,
        if plan.dids.is_empty() {
            "no identities".to_owned()
        } else {
            plan.dids.join(", ")
        }
    );
    for a in &plan.locus {
        println!(
            "  its account {} at {} (created by cairn through the Locus trust link) is deleted there too",
            a.did, a.pds
        );
    }
    for a in &plan.elsewhere {
        println!(
            "  its account {} at {} was not created through the trust link; cairn asks that PDS, but it will most likely remain: delete it there",
            a.did, a.pds
        );
    }
    if let Some(why) = &plan.refusal {
        eprintln!("cairn admin labeler delete: refused: {why}");
        return ExitCode::from(DELETE_REFUSED);
    }
    if !yes {
        eprintln!(
            "cairn admin labeler delete: this removes every row of it for good; run it again with --yes to delete it"
        );
        return ExitCode::from(DELETE_REFUSED);
    }
    let dir = KeyDir::open(loaded.config.labelers.key_dir.as_deref());
    match lifecycle::delete(&pool, &dir, "operator", id).await {
        Ok(d) => {
            println!("deleted labeler {} ({}): {} rows", id, d.plan.slug, d.rows);
            ExitCode::SUCCESS
        }
        Err(crate::model::labeler::setup::SetupError::Refused(why)) => {
            eprintln!("cairn admin labeler delete: refused: {why}");
            ExitCode::from(DELETE_REFUSED)
        }
        Err(e) => {
            tracing::error!(event = "labeler_delete_failed", error = %e);
            eprintln!("cairn admin labeler delete: {e}");
            ExitCode::from(exit::DATABASE)
        }
    }
}

/// `cairn admin labeler probe <did>` (operator tier):
/// the identity's E6 probe, signed with its active key (the
/// TOML's for the primary pair's imported keys, else its `key_dir` file).
async fn labeler_probe(loaded: &crate::config::Loaded, did: &str) -> ExitCode {
    use std::sync::Arc;

    use crate::reindex::probe::{Probe, probe};
    let pool = match super::connect(loaded).await {
        Ok(p) => p,
        Err(code) => return code,
    };
    // The identity's active key, loaded as the key ring loads it:
    // the TOML key for the primary pair's imported keys, a key_dir
    // file otherwise.
    let key = match super::key::active_key(&pool, loaded, did).await {
        Ok(Some(Ok(k))) => k,
        Ok(Some(Err(why))) => {
            eprintln!("cairn admin labeler probe: {did}: its key is not available: {why}");
            return ExitCode::from(PROBE_UNAVAILABLE);
        }
        Ok(None) => {
            eprintln!("cairn admin labeler probe: no labeler identity has the DID {did}");
            return ExitCode::from(BAD_ARGUMENT);
        }
        Err(e) => {
            eprintln!(
                "cairn admin labeler probe: {}",
                crate::db::describe_connect_error(&e)
            );
            return ExitCode::from(exit::DATABASE);
        }
    };
    let http = super::serve::upstream_http(loaded);
    let resolver = super::serve::upstream_resolver(loaded, http.clone());
    let signer =
        crate::auth::outbound::ServiceSigner::new(did, key, Arc::new(crate::clock::SystemClock));
    let client = crate::clients::prism::e6::E6Client::new(Arc::new(
        crate::clients::prism::PrismClient::kryphocron_labeler(
            http,
            resolver,
            signer,
            loaded.config.prism.did.as_str(),
            loaded.config.prism.url.clone(),
        ),
    ));
    match probe(&pool, did, &client).await {
        Ok(p) => {
            println!("{did}: {}", p.as_str());
            match p {
                Probe::Confirmed => ExitCode::SUCCESS,
                Probe::Refused => ExitCode::from(PROBE_REFUSED),
                Probe::Failed => ExitCode::from(PROBE_UNAVAILABLE),
            }
        }
        Err(e) => {
            eprintln!(
                "cairn admin labeler probe: {}",
                crate::db::describe_connect_error(&e)
            );
            ExitCode::from(exit::DATABASE)
        }
    }
}

/// The restore runbook's commands, in process (the scripted replay calls
/// [`restore_run`] directly).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreCommand {
    /// `cairn admin status`.
    Status,
    /// `cairn admin restored [--again]`.
    Restored {
        /// `--again`.
        again: bool,
    },
    /// `cairn admin release-labels`.
    ReleaseLabels,
    /// `cairn admin restore-done`.
    RestoreDone,
    /// `cairn admin unfreeze <row>`.
    Unfreeze {
        /// The row.
        row: i64,
    },
}

/// A refused restore command (a timed hold already set, labels still held,
/// no such row).
pub const RESTORE_REFUSED: u8 = 65;

fn restore_command(config_path: &Path, command: RestoreCommand) -> ExitCode {
    let loaded = match super::load_config(config_path) {
        Ok(l) => l,
        Err(code) => return code,
    };
    super::runtime().block_on(restore_run(&loaded, command))
}

/// `cairn admin safelink-extract --out <file>`: link safety steps 0 and 1.
pub async fn safelink_extract(loaded: &crate::config::Loaded, out: &Path) -> ExitCode {
    let pool = match super::connect(loaded).await {
        Ok(p) => p,
        Err(code) => return code,
    };
    let e = match super::restore_replay::link_safety::extract(&pool).await {
        Ok(e) => e,
        Err(e) => {
            eprintln!(
                "cairn admin safelink-extract: {}",
                crate::db::describe_connect_error(&e)
            );
            return ExitCode::from(exit::DATABASE);
        }
    };
    let bytes = serde_json::to_vec_pretty(&e).unwrap_or_default();
    if let Err(err) = write_private(out, &bytes) {
        eprintln!(
            "cairn admin safelink-extract: {}: {}",
            out.display(),
            err.kind()
        );
        return ExitCode::from(BAD_ARGUMENT);
    }
    println!(
        "safelink-extract: {} events, head {}, restore_epoch {} written to {}",
        e.events.len(),
        e.head,
        e.epoch,
        out.display()
    );
    ExitCode::SUCCESS
}

/// Write `bytes` to `path`, readable by its owner only, whatever mode a file
/// already there had.
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    #[cfg(unix)]
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    o.mode(0o600);
    let mut file = o.open(path)?;
    #[cfg(unix)]
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    file.write_all(bytes)
}

/// Run one restore command against the configured database.
pub async fn restore_run(loaded: &crate::config::Loaded, command: RestoreCommand) -> ExitCode {
    use crate::outbox::restore::{self, RestoreDone, Restored, Unfreeze};

    let pool = match super::connect(loaded).await {
        Ok(p) => p,
        Err(code) => return code,
    };
    let targets = &loaded.config.enforcement.pds;
    let refused = |msg: &str| {
        eprintln!("cairn admin: {msg}");
        ExitCode::from(RESTORE_REFUSED)
    };
    let result = match command {
        RestoreCommand::Status => restore::status_text(&pool, targets).await.map(|t| {
            print!("{t}");
            ExitCode::SUCCESS
        }),
        RestoreCommand::Restored { again } => {
            restore::restored(&pool, targets, again)
                .await
                .map(|r| match r {
                    Restored::Refused => refused(
                        "restored: this database already carries a timed hold (a backup taken \
                         during a runbook, or a second restore); pass --again",
                    ),
                    Restored::Done {
                        epoch,
                        marked,
                        frozen,
                    } => {
                        println!(
                            "restored: labels and timed reversals held; restore_epoch {epoch}; \
                             {marked} rows reconcile-due; {frozen} rows frozen"
                        );
                        ExitCode::SUCCESS
                    }
                })
        }
        RestoreCommand::ReleaseLabels => restore::release_labels(&pool).await.map(|was| {
            println!(
                "{}",
                if was {
                    "release-labels: label writes released for every labeler; the timed \
                     reverser stays held until restore-done"
                } else {
                    "release-labels: no label hold was set"
                }
            );
            ExitCode::SUCCESS
        }),
        RestoreCommand::RestoreDone => restore::restore_done(&pool).await.map(|r| match r {
            RestoreDone::LabelsHeld => {
                refused("restore-done: labels are still held; run cairn admin release-labels first")
            }
            RestoreDone::NoOp => {
                println!("restore-done: no timed hold is set; nothing to do");
                ExitCode::SUCCESS
            }
            RestoreDone::Released => {
                println!("restore-done: timed reversals released; due ones run on the next tick");
                ExitCode::SUCCESS
            }
        }),
        RestoreCommand::Unfreeze { row } => restore::unfreeze(&pool, row).await.map(|u| match u {
            Unfreeze::NotFound => refused(&format!("unfreeze: no outbox row {row}")),
            Unfreeze::Done { row: was, blobs } => {
                println!(
                    "unfreeze: row {row} {}; {blobs} blob rows unfrozen with it",
                    if was { "unfrozen" } else { "was not frozen" }
                );
                ExitCode::SUCCESS
            }
        }),
    };
    result.unwrap_or_else(|e| {
        eprintln!("cairn admin: {}", crate::db::describe_connect_error(&e));
        ExitCode::from(exit::DATABASE)
    })
}

/// `cairn admin reindex-note resolve <id> --reason …` (operator tier).
async fn reindex_note_resolve(loaded: &crate::config::Loaded, id: i64, reason: &str) -> ExitCode {
    use crate::reindex::{Resolve, resolve_note};

    if reason.trim().is_empty() {
        eprintln!("cairn admin reindex-note resolve: --reason must not be empty");
        return ExitCode::from(BAD_ARGUMENT);
    }
    let pool = match super::connect(loaded).await {
        Ok(p) => p,
        Err(code) => return code,
    };
    match resolve_note(&pool, id, "operator", reason).await {
        Ok(Resolve::Resolved) => {
            println!("note {id}: resolved");
            ExitCode::SUCCESS
        }
        Ok(r) => {
            let why = if r == Resolve::NotFound {
                "no such note"
            } else {
                "already resolved"
            };
            eprintln!("cairn admin reindex-note resolve: note {id}: {why}");
            ExitCode::from(NOTE_NOT_RESOLVED)
        }
        Err(e) => {
            eprintln!(
                "cairn admin reindex-note resolve: {}",
                crate::db::describe_connect_error(&e)
            );
            ExitCode::from(exit::DATABASE)
        }
    }
}

/// `cairn admin retry <row> | --target <did> [--force]`.
async fn retry(
    loaded: &crate::config::Loaded,
    row: Option<i64>,
    target: Option<&str>,
    force: bool,
) -> ExitCode {
    use crate::outbox::pusher::{self, Retry};

    let pool = match super::connect(loaded).await {
        Ok(p) => p,
        Err(code) => return code,
    };
    let db_failed = |e: sqlx::Error| {
        eprintln!(
            "cairn admin retry: {}",
            crate::db::describe_connect_error(&e)
        );
        ExitCode::from(exit::DATABASE)
    };
    if let Some(did) = target {
        return match pusher::retry_target(&pool, did, force).await {
            Ok(r) => {
                print!("{}", retry_target_report(did, &r));
                ExitCode::SUCCESS
            }
            Err(e) => db_failed(e),
        };
    }
    let Some(id) = row else {
        eprintln!("cairn admin retry: give a row id or --target <did>");
        return ExitCode::from(BAD_ARGUMENT);
    };
    match pusher::retry_row(&pool, id, force).await {
        Ok(Retry::Retried) => {
            println!("row {id}: retried");
            ExitCode::SUCCESS
        }
        Ok(r) => {
            let why = match r {
                Retry::NotFound => "no such outbox row",
                Retry::NotFailed => "the row is neither dead nor reconcile_failed",
                Retry::Frozen => "the row is restore_frozen; use cairn admin unfreeze",
                _ => {
                    "the row would lift a takedown within 7 days of a restore; \
                     pass --force to retry it anyway"
                }
            };
            eprintln!("cairn admin retry: row {id}: {why}");
            ExitCode::from(RETRY_REFUSED)
        }
        Err(e) => db_failed(e),
    }
}

/// `cairn admin cdn retry <id> | --failed` (operator tier, the database
/// directly): exit 65 when the row is missing or not failed.
async fn cdn_retry(loaded: &crate::config::Loaded, id: Option<i64>, all: bool) -> ExitCode {
    use crate::cdn::worker::{self, Retried};
    let pool = match super::connect(loaded).await {
        Ok(p) => p,
        Err(code) => return code,
    };
    let db_failed = |e: sqlx::Error| {
        eprintln!(
            "cairn admin cdn retry: {}",
            crate::db::describe_connect_error(&e)
        );
        ExitCode::from(exit::DATABASE)
    };
    let cfg = &loaded.config.cdn;
    let now = chrono::Utc::now();
    if all {
        return match worker::retry_failed(&pool, cfg, None, now).await {
            Ok(ids) => {
                for id in &ids {
                    println!("invalidation {id}: requeued");
                }
                println!("{} failed invalidations requeued", ids.len());
                ExitCode::SUCCESS
            }
            Err(e) => db_failed(e),
        };
    }
    let Some(id) = id else {
        eprintln!("cairn admin cdn retry: give an invalidation id or --failed");
        return ExitCode::from(BAD_ARGUMENT);
    };
    match worker::retry(&pool, cfg, id, now).await {
        Ok(Retried::Requeued { recomputed }) => {
            if recomputed {
                println!("invalidation {id}: requeued with recomputed paths");
            } else {
                println!("invalidation {id}: requeued");
            }
            ExitCode::SUCCESS
        }
        Ok(r) => {
            let why = if r == Retried::NotFound {
                "no such invalidation"
            } else {
                "the invalidation has not failed"
            };
            eprintln!("cairn admin cdn retry: {id}: {why}");
            ExitCode::from(RETRY_REFUSED)
        }
        Err(e) => db_failed(e),
    }
}

/// The text `cairn admin retry --target` prints.
pub fn retry_target_report(did: &str, r: &crate::outbox::pusher::TargetRetry) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for id in &r.retried {
        let _ = writeln!(out, "row {id}: retried");
    }
    let _ = writeln!(
        out,
        "{did}: {} retried, {} restore_frozen (use cairn admin unfreeze), \
         {} refused within the restore window (pass --force)",
        r.retried.len(),
        r.frozen,
        r.restore_window
    );
    out
}

/// `cairn admin relay-proof-backfill`: the PDS client is the service's
/// (its `[service]` key loaded as `cairn serve` loads it, though every read
/// here is unauthenticated), the resolver and client `cairn serve`'s, and
/// the own-takedown rule the shared one, as configured.
async fn relay_proof_backfill(loaded: &crate::config::Loaded) -> ExitCode {
    use std::sync::Arc;

    use crate::clients::pds::PdsClient;
    use crate::clock::SystemClock;
    use crate::outbox::own_takedown::OwnTakedownRule;
    use crate::relay::backfill;

    let key = match super::serve::load_signing_key(loaded) {
        Ok(k) => k,
        Err(code) => return code,
    };
    // The PDS targets' headers, read and refused as `cairn serve` does.
    let headers = match super::serve::load_pds_headers(loaded, "cairn admin") {
        Ok(h) => h,
        Err(code) => return code,
    };
    let pool = match super::connect(loaded).await {
        Ok(p) => p,
        Err(code) => return code,
    };
    let http = super::serve::upstream_http(loaded);
    let resolver = super::serve::upstream_resolver(loaded, http.clone());
    let signer = super::serve::outbound_signer(loaded, Arc::new(key), Arc::new(SystemClock));
    let pds = PdsClient::new(http, signer, Arc::new(SystemClock), headers);
    let own = OwnTakedownRule::from_config(&loaded.config);
    match backfill::run(&pool, &resolver, &pds, &own).await {
        Ok(results) => {
            print!("{}", backfill_report(&results));
            ExitCode::SUCCESS
        }
        Err(e) => {
            let what = match &e {
                crate::db::TxError::Db(e) => crate::db::describe_connect_error(e),
                other => other.to_string(),
            };
            eprintln!("cairn admin relay-proof-backfill: {what}");
            ExitCode::from(exit::DATABASE)
        }
    }
}

/// The text `cairn admin relay-proof-backfill` prints: one line per version
/// (`<uri>\t<cid>\t<result>`), then the totals.
pub fn backfill_report(results: &[crate::relay::backfill::VersionResult]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for r in results {
        let _ = writeln!(out, "{}\t{}\t{}", r.uri, r.cid, r.outcome.text());
    }
    let verified = results
        .iter()
        .filter(|r| matches!(r.outcome, crate::relay::backfill::Outcome::Verified { .. }))
        .count();
    let _ = writeln!(
        out,
        "{} versions read: {verified} verified, {} unproved",
        results.len(),
        results.len() - verified
    );
    out
}

/// `cairn admin labels <uri|did>`: print the report, or the exit code.
async fn labels(loaded: &crate::config::Loaded, subject: &str) -> ExitCode {
    let Some(subject) = parse_subject(subject) else {
        eprintln!(
            "cairn admin labels: {subject:?} is not an account DID or a moderable record AT-URI"
        );
        return ExitCode::from(BAD_ARGUMENT);
    };
    let pool = match super::connect(loaded).await {
        Ok(p) => p,
        Err(code) => return code,
    };
    match labels_report(&pool, &loaded.config, &subject).await {
        Ok(text) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!(
                "cairn admin labels: {}",
                crate::db::describe_connect_error(&e)
            );
            ExitCode::from(exit::DATABASE)
        }
    }
}

fn parse_subject(s: &str) -> Option<Subject> {
    if s.starts_with("did:") {
        Subject::account(s).ok()
    } else {
        Subject::record(s).ok()
    }
}

/// The text `cairn admin labels` prints for `subject`: its
/// labeler, then one line per `(cid, val)` with its state (`active`,
/// `negated` or `expired`, the expiry judged on the database clock), `cts`
/// and `exp`. Read from the database; never `queryLabels`.
///
/// # Errors
///
/// A database error.
pub async fn labels_report(
    pool: &sqlx::PgPool,
    config: &crate::config::Config,
    subject: &Subject,
) -> Result<String, sqlx::Error> {
    use std::fmt::Write as _;
    let kind = kind_for_subject(subject);
    let src = labeler_did(config, kind);
    // The CLI takes accounts and records only, each with a label target.
    let uri = subject
        .label_target()
        .unwrap_or_else(|| subject.did().to_owned());
    let mut conn = pool.acquire().await?;
    let rows = current_labels(&mut conn, src, &uri).await?;
    let mut out = String::new();
    let _ = writeln!(out, "subject {uri}");
    let _ = writeln!(
        out,
        "labeler {} {src}",
        super::serve::side_word(kind.as_str())
    );
    if rows.is_empty() {
        out.push_str("no labels\n");
    }
    for r in rows {
        let state = if r.active {
            "active"
        } else if r.neg {
            "negated"
        } else {
            "expired"
        };
        let _ = writeln!(
            out,
            "{}\t{}\t{state}\tcts {}\texp {}",
            r.val,
            r.cid.as_deref().unwrap_or("-"),
            r.cts,
            r.exp.as_deref().unwrap_or("-"),
        );
    }
    Ok(out)
}

/// The labeler `--labeler <slug>` names, or the primary.
async fn labeler_of(pool: &sqlx::PgPool, slug: Option<&str>) -> Result<Option<i64>, sqlx::Error> {
    match slug {
        None => Ok(Some(roles::PRIMARY)),
        Some(s) => {
            sqlx::query_scalar("SELECT id FROM labeler WHERE slug = $1")
                .bind(s)
                .fetch_optional(pool)
                .await
        }
    }
}

async fn member(loaded: &crate::config::Loaded, command: &MemberCommand) -> ExitCode {
    use crate::model::team::{self, Actor, LabelerChange, TeamError};
    let (verb, who) = match command {
        MemberCommand::Add { did, .. } => ("add", did),
        MemberCommand::RemoveRole { did, .. } => ("remove-role", did),
        MemberCommand::Disable { did } => ("disable", did),
        MemberCommand::Enable { did } => ("enable", did),
    };
    let fail = |code: u8, msg: &str| {
        eprintln!("cairn admin member {verb}: {msg}");
        ExitCode::from(code)
    };
    // A DID, or a handle resolved and checked both ways; the DID is
    // what is stored.
    let account = match super::account_of(who).await {
        Ok(a) if crate::config::Did::parse(&a.did).is_some() => a,
        Ok(_) | Err(crate::clients::handle::HandleError::Syntax) => {
            return fail(BAD_ARGUMENT, &format!("{who:?} is not a DID or a handle"));
        }
        Err(e) => return fail(BAD_ARGUMENT, &format!("{who}: {e}")),
    };
    let did = &account.did;
    let label = account.label();
    if did == loaded.config.kryphocron_labeler.did.as_str() {
        return fail(BAD_ARGUMENT, "the kryphocron twin's DID cannot be a member");
    }
    let pool = match super::connect(loaded).await {
        Ok(p) => p,
        Err(code) => return code,
    };
    let db = |e: sqlx::Error| fail(exit::DATABASE, &crate::db::describe_connect_error(&e));
    let mut conn = match pool.acquire().await {
        Ok(c) => c,
        Err(e) => return db(e),
    };
    let imported = match crate::model::labeler::import::imported(&mut conn).await {
        Ok(i) => i,
        Err(e) => return db(e),
    };
    let on_roster: bool =
        match sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM member WHERE did = $1)")
            .bind(did.as_str())
            .fetch_one(&mut *conn)
            .await
        {
            Ok(b) => b,
            Err(e) => return db(e),
        };
    drop(conn);
    let mut tx = match team::begin(&pool).await {
        Ok(t) => t,
        Err(e) => return fail(exit::DATABASE, &e.message()),
    };
    let r: Result<String, TeamError> = async {
        match command {
            MemberCommand::Add {
                role,
                instance,
                labeler,
                ..
            } => {
                let r = team::role_by_name(tx.after_chain_tip()?, role)
                    .await?
                    .ok_or_else(|| crate::error::XrpcError::invalid_request("no role of that name"))?;
                // Before the import fills the primary, the outgoing binary may
                // still serve and must never read a roster row without a
                // `member.role`: only `owner --instance` on a DID
                // already on the roster.
                if !(imported || *instance && r.is_owner() && on_roster) {
                    return Err(crate::error::XrpcError::bad_request(
                        "NotImported",
                        "cairn serve has not imported labeler 1 yet; until then only cairn admin member add <did> owner --instance works, for a DID already on the roster",
                    )
                    .into());
                }
                let where_ = if *instance {
                    team::set_instance_role(&mut tx, Actor::Operator, did, Some(r.id), true)
                        .await?;
                    "the instance".to_owned()
                } else {
                    let l = labeler_of(&pool, labeler.as_deref())
                        .await?
                        .ok_or_else(|| crate::error::XrpcError::invalid_request("no labeler of that slug"))?;
                    team::set_labeler(
                        &mut tx,
                        Actor::Operator,
                        did,
                        l,
                        LabelerChange {
                            role: Some(Some(r.id)),
                            disabled: Some(false),
                            create: true,
                        },
                    )
                    .await?;
                    labeler.clone().unwrap_or_else(|| "the primary".to_owned())
                };
                team::set_disabled(&mut tx, Actor::Operator, did, false).await?;
                if let Some(h) = &account.handle {
                    sqlx::query("UPDATE member SET handle = $2 WHERE did = $1")
                        .bind(did)
                        .bind(h)
                        .execute(tx.after_chain_tip()?)
                        .await?;
                }
                Ok(format!("{label} is now {} on {where_}", r.name))
            }
            MemberCommand::RemoveRole {
                instance, labeler, ..
            } => {
                if *instance {
                    team::set_instance_role(&mut tx, Actor::Operator, did, None, false).await?;
                    Ok(format!("{label} has no instance role"))
                } else {
                    let l = labeler_of(&pool, labeler.as_deref())
                        .await?
                        .ok_or_else(|| crate::error::XrpcError::invalid_request("no labeler of that slug"))?;
                    team::set_labeler(
                        &mut tx,
                        Actor::Operator,
                        did,
                        l,
                        LabelerChange {
                            role: Some(None),
                            ..LabelerChange::default()
                        },
                    )
                    .await?;
                    Ok(format!(
                        "{label} has no role on {}",
                        labeler.as_deref().unwrap_or("the primary")
                    ))
                }
            }
            MemberCommand::Disable { .. } => {
                team::set_disabled(&mut tx, Actor::Operator, did, true).await?;
                Ok(format!("{label} is disabled"))
            }
            MemberCommand::Enable { .. } => {
                team::set_disabled(&mut tx, Actor::Operator, did, false).await?;
                Ok(format!("{label} is enabled"))
            }
        }
    }
    .await;
    match team::finish(tx, r).await {
        Ok(done) => {
            tracing::info!(event = "member_changed", verb, did = %did);
            println!("{done}");
            ExitCode::SUCCESS
        }
        Err(TeamError::Refused(e)) => {
            let code = if e.body().error == "InvalidRequest" {
                BAD_ARGUMENT
            } else {
                MEMBER_REFUSED
            };
            fail(code, e.body().message.as_deref().unwrap_or_default())
        }
        Err(e) => fail(exit::DATABASE, &e.message()),
    }
}

/// The exit code for a broken chain.
pub const AUDIT_BROKEN: u8 = 1;

async fn audit_verify(loaded: &crate::config::Loaded) -> ExitCode {
    let pool = match super::connect(loaded).await {
        Ok(p) => p,
        Err(code) => return code,
    };
    let report = match audit::verify(&pool).await {
        Ok(r) => r,
        Err(e) => {
            let what = crate::db::describe_connect_error(&e);
            eprintln!("cairn admin audit verify: {what}");
            return ExitCode::from(exit::DATABASE);
        }
    };
    // One chain per labeler, each named by its slug.
    let slugs: std::collections::BTreeMap<i64, String> =
        sqlx::query_as::<_, (i64, String)>("SELECT id, slug FROM labeler")
            .fetch_all(&pool)
            .await
            .unwrap_or_default()
            .into_iter()
            .collect();
    let name = |id: i64| match slugs.get(&id) {
        Some(slug) => format!("labeler {id} ({slug})"),
        None => format!("labeler {id}"),
    };
    let lines = || {
        for (id, c) in &report.chains {
            if c.broken == 0 {
                println!("  {}: intact, {} rows", name(*id), c.rows);
            } else {
                println!(
                    "  {}: BROKEN, {} rows, {} broken links",
                    name(*id),
                    c.rows,
                    c.broken
                );
            }
        }
    };
    let purged = || {
        if report.purged_details > 0 {
            println!(
                "  {} age assurance event(s) with details purged (expected)",
                report.purged_details
            );
        }
    };
    if report.is_clean() {
        println!(
            "audit chains intact: {} rows in {} labeler chain(s)",
            report.rows,
            report.chains.len()
        );
        lines();
        purged();
        return ExitCode::SUCCESS;
    }
    println!(
        "audit chain BROKEN: {} rows, {} broken links",
        report.rows,
        report.broken.len()
    );
    lines();
    purged();
    for b in &report.broken {
        println!(
            "  {} {} id {} (chain_seq {}): {}",
            name(b.labeler_id),
            b.table.name(),
            b.id,
            b.chain_seq,
            match b.fault {
                audit::LinkFault::PrevMismatch => "prev_hash does not match the previous row",
                audit::LinkFault::HashMismatch => "hash does not match the row's content",
                audit::LinkFault::DetailMismatch =>
                    "the age-assurance detail does not match the event's commitment",
                audit::LinkFault::DetailMissing =>
                    "the age-assurance detail is gone and no purge removed it",
            }
        );
    }
    tracing::error!(
        event = "audit_chain_broken",
        rows = report.rows,
        broken = report.broken.len()
    );
    ExitCode::from(AUDIT_BROKEN)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::OrderedTx;

    #[crate::testing::cairn_test]
    async fn audit_verify_command_passes_clean_and_fails_tampered(pool: sqlx::PgPool) {
        let loaded = crate::cli::tests::config_for(&pool).await;
        assert_eq!(
            audit_verify(&loaded).await,
            ExitCode::SUCCESS,
            "empty chain"
        );
        let mut tx = OrderedTx::begin(&pool).await.unwrap();
        tx.lock_chain_tip().await.unwrap();
        let a = audit::append_event(
            &mut tx,
            &audit::NewEvent {
                action: "modEventComment".into(),
                subject_type: "account".into(),
                subject_did: "did:plc:azaaaaaaaaaaaaaaaaaaaaaa".into(),
                created_by: "did:plc:modzaaaaaaaaaaaaaaaaaaaa".into(),
                comment: Some("hi".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        assert_eq!(audit_verify(&loaded).await, ExitCode::SUCCESS);
        sqlx::query("UPDATE moderation_event SET created_by = 'did:plc:otherzaaaaaaaaaaaaaaaaaa' WHERE id = $1")
            .bind(a.id)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(audit_verify(&loaded).await, ExitCode::from(AUDIT_BROKEN));
    }

    fn add(did: &str, role: &str, instance: bool, labeler: Option<&str>) -> MemberCommand {
        MemberCommand::Add {
            did: did.into(),
            role: role.into(),
            instance,
            labeler: labeler.map(str::to_owned),
        }
    }

    async fn count(pool: &sqlx::PgPool, sql: &str) -> i64 {
        sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
    }

    async fn instance_role(pool: &sqlx::PgPool, did: &str) -> Option<String> {
        sqlx::query_scalar(
            "SELECT r.name FROM member m JOIN role r ON r.id = m.instance_role_id WHERE m.did = $1",
        )
        .bind(did)
        .fetch_optional(pool)
        .await
        .unwrap()
    }

    /// Before the import only `owner --instance` on a roster DID.
    #[crate::testing::cairn_test]
    async fn member_add_before_the_import_names_only_an_owner(pool: sqlx::PgPool) {
        use crate::auth::roles::Role;
        let loaded = crate::cli::tests::config_for(&pool).await;
        let refused = ExitCode::from(MEMBER_REFUSED);
        assert_eq!(
            member(
                &loaded,
                &add("did:plc:alicezaaaaaaaaaaaaaaaaaa", "moderator", false, None)
            )
            .await,
            refused
        );
        assert_eq!(
            member(
                &loaded,
                &add("did:plc:alicezaaaaaaaaaaaaaaaaaa", "owner", true, None)
            )
            .await,
            refused
        );
        assert_eq!(
            count(&pool, "SELECT count(*) FROM member").await,
            0,
            "no rows"
        );
        roles::add_member(&pool, "did:plc:adminzaaaaaaaaaaaaaaaaaa", Role::Admin)
            .await
            .unwrap();
        assert_eq!(
            member(
                &loaded,
                &add("did:plc:adminzaaaaaaaaaaaaaaaaaa", "owner", true, None)
            )
            .await,
            ExitCode::SUCCESS
        );
        assert_eq!(
            instance_role(&pool, "did:plc:adminzaaaaaaaaaaaaaaaaaa")
                .await
                .as_deref(),
            Some("owner")
        );
        assert_eq!(count(&pool, "SELECT count(*) FROM config_change").await, 1);
    }

    /// The operator-tier member commands, and the last-owner rule.
    #[crate::testing::cairn_test]
    async fn member_commands_and_the_last_owner(pool: sqlx::PgPool) {
        use crate::auth::roles::{Grants, Role};
        let loaded = crate::cli::tests::config_for(&pool).await;
        crate::model::team::test_import_identities(&pool).await;
        let bad = ExitCode::from(BAD_ARGUMENT);
        let refused = ExitCode::from(MEMBER_REFUSED);
        let ok = ExitCode::SUCCESS;
        assert_eq!(
            member(
                &loaded,
                &add("did:plc:alicezaaaaaaaaaaaaaaaaaa", "moderator", false, None)
            )
            .await,
            ok
        );
        assert_eq!(
            roles::lookup(&pool, "did:plc:alicezaaaaaaaaaaaaaaaaaa")
                .await
                .unwrap(),
            Some(Role::Moderator.into())
        );
        for c in [
            add("not-a-did", "admin", false, None),
            add(
                "did:plc:bobzaaaaaaaaaaaaaaaaaaaa",
                "superadmin",
                false,
                None,
            ),
            add(
                "did:plc:bobzaaaaaaaaaaaaaaaaaaaa",
                "admin",
                false,
                Some("nowhere"),
            ),
            add(
                "did:web:labels-kryphocron.mod.example",
                "triage",
                false,
                None,
            ),
        ] {
            assert_eq!(member(&loaded, &c).await, bad, "{c:?}");
        }
        assert_eq!(
            count(&pool, "SELECT count(*) FROM member").await,
            1,
            "refusals write nothing"
        );
        // The primary's public DID may be a member (its service owner).
        assert_eq!(
            member(&loaded, &add("did:web:mod.example", "admin", false, None)).await,
            ok
        );
        // Owners: the last enabled one cannot be disabled or lose owner.
        assert_eq!(
            member(
                &loaded,
                &add("did:plc:olzaaaaaaaaaaaaaaaaaaaaa", "owner", true, None)
            )
            .await,
            ok
        );
        let disable = |d: &str| MemberCommand::Disable { did: d.into() };
        let unown = |d: &str| MemberCommand::RemoveRole {
            did: d.into(),
            instance: true,
            labeler: None,
        };
        assert_eq!(
            member(&loaded, &disable("did:plc:olzaaaaaaaaaaaaaaaaaaaaa")).await,
            refused
        );
        assert_eq!(
            member(&loaded, &unown("did:plc:olzaaaaaaaaaaaaaaaaaaaaa")).await,
            refused
        );
        assert_eq!(
            member(
                &loaded,
                &add("did:plc:olzaaaaaaaaaaaaaaaaaaaaa", "admin", true, None)
            )
            .await,
            refused
        );
        assert_eq!(
            member(
                &loaded,
                &add("did:plc:o2zaaaaaaaaaaaaaaaaaaaaa", "owner", true, None)
            )
            .await,
            ok
        );
        assert_eq!(
            member(&loaded, &disable("did:plc:olzaaaaaaaaaaaaaaaaaaaaa")).await,
            ok
        );
        assert_eq!(
            member(&loaded, &disable("did:plc:o2zaaaaaaaaaaaaaaaaaaaaa")).await,
            refused
        );
        // A remove-role on a labeler leaves the owner's instance role in
        // force there; only disable cuts an owner off.
        assert_eq!(
            member(
                &loaded,
                &add("did:plc:o2zaaaaaaaaaaaaaaaaaaaaa", "moderator", false, None)
            )
            .await,
            ok
        );
        let off_primary = MemberCommand::RemoveRole {
            did: "did:plc:o2zaaaaaaaaaaaaaaaaaaaaa".into(),
            instance: false,
            labeler: None,
        };
        assert_eq!(member(&loaded, &off_primary).await, ok);
        assert_eq!(
            roles::lookup(&pool, "did:plc:o2zaaaaaaaaaaaaaaaaaaaaa")
                .await
                .unwrap(),
            Some(Grants::owner())
        );
        // Recovery: every owner disabled directly in the database.
        sqlx::query("UPDATE member SET disabled = true WHERE did LIKE 'did:plc:o%'")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            member(
                &loaded,
                &add("did:plc:olzaaaaaaaaaaaaaaaaaaaaa", "owner", true, None)
            )
            .await,
            ok
        );
        assert_eq!(
            roles::lookup(&pool, "did:plc:olzaaaaaaaaaaaaaaaaaaaaa")
                .await
                .unwrap(),
            Some(Grants::owner())
        );
        assert_eq!(
            member(
                &loaded,
                &MemberCommand::Enable {
                    did: "did:plc:o2zaaaaaaaaaaaaaaaaaaaaa".into()
                }
            )
            .await,
            ok
        );
        // Every change is one config_change row by `operator`, and the chain
        // verifies.
        let kinds: Vec<String> = sqlx::query_scalar(
            "SELECT kind FROM config_change WHERE actor = 'operator' ORDER BY id",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            kinds,
            [
                "assignment_set",
                "assignment_set",
                "assignment_set",
                "assignment_set",
                "member_disabled",
                "assignment_set",
                "assignment_removed",
                "member_enabled",
                "member_enabled",
            ]
        );
        assert!(audit::verify(&pool).await.unwrap().is_clean());
    }

    #[test]
    fn member_commands_parse() {
        use clap::Parser;
        for args in [
            &[
                "cairn",
                "admin",
                "member",
                "remove-role",
                "did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
                "--instance",
            ][..],
            &[
                "cairn",
                "admin",
                "member",
                "add",
                "did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
                "owner",
                "--instance",
            ],
            &[
                "cairn",
                "admin",
                "member",
                "add",
                "did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
                "triage",
                "--labeler",
                "eu",
            ],
            &[
                "cairn",
                "admin",
                "member",
                "disable",
                "did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
            ],
            &[
                "cairn",
                "admin",
                "member",
                "enable",
                "did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
            ],
        ] {
            crate::cli::Cli::try_parse_from(args).unwrap_or_else(|e| panic!("{args:?}: {e}"));
        }
        assert!(
            crate::cli::Cli::try_parse_from([
                "cairn",
                "admin",
                "member",
                "add",
                "did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
                "owner",
                "--instance",
                "--labeler",
                "eu",
            ])
            .is_err()
        );
    }

    #[test]
    fn member_add_parses() {
        use clap::Parser;
        let cli = crate::cli::Cli::try_parse_from([
            "cairn",
            "admin",
            "member",
            "add",
            "did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
            "admin",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            crate::cli::Command::Admin {
                command: AdminCommand::Member {
                    command: MemberCommand::Add { .. }
                }
            }
        ));
    }

    /// Write `ev`'s labels through the store, routed by subject, with the
    /// test config's two labelers.
    async fn act(pool: &sqlx::PgPool, ev: &crate::model::events::Event) {
        use std::sync::Arc;
        let labelers = crate::model::labels::Labelers::new(
            "did:web:mod.example",
            Arc::new(crate::auth::key::SigningKey::from_bytes([7; 32])),
            "did:web:labels-kryphocron.mod.example",
            Arc::new(crate::auth::key::SigningKey::from_bytes([9; 32])),
        );
        let mut tx = OrderedTx::begin(pool).await.unwrap();
        if let Some(crate::model::subject::Enforceable::Record { uri, .. }) =
            ev.subject.enforceable()
        {
            tx.lock_uri(&uri).await.unwrap();
        }
        let w = crate::model::events::write_event(&mut tx, ev)
            .await
            .unwrap();
        crate::model::labels::emit_for_event(&mut tx, &labelers, ev, &w)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    #[crate::testing::cairn_test]
    async fn labels_prints_the_state_and_the_labeler_from_the_database(pool: sqlx::PgPool) {
        use crate::model::events::{Event, EventType};
        let loaded = crate::cli::tests::config_for(&pool).await;
        let kryphocron = Subject::record(
            "at://did:plc:authorzaaaaaaaaaaaaaaaaa/tools.kryphocron.feed.postPrivate/3k",
        )
        .unwrap();
        let account = Subject::account("did:plc:authorzaaaaaaaaaaaaaaaaa").unwrap();
        let mut takedown = Event::new(
            EventType::Takedown,
            kryphocron.clone(),
            "did:plc:modzaaaaaaaaaaaaaaaaaaaa",
        );
        takedown.subject_cid = Some("bafypriv".into());
        act(&pool, &takedown).await;
        let label = |create: &[&str], negate: &[&str], hours: Option<i32>| {
            let mut e = Event::new(
                EventType::Label,
                account.clone(),
                "did:plc:modzaaaaaaaaaaaaaaaaaaaa",
            );
            e.create_label_vals = create.iter().map(|s| (*s).to_owned()).collect();
            e.negate_label_vals = negate.iter().map(|s| (*s).to_owned()).collect();
            e.duration_in_hours = hours;
            e
        };
        act(&pool, &label(&["spam"], &[], None)).await;
        act(&pool, &label(&[], &["spam"], None)).await;
        act(&pool, &label(&["rude"], &[], Some(1))).await;
        // `rude` expired a second ago on the database clock.
        sqlx::query(
            "UPDATE label SET exp = to_char((clock_timestamp() - interval '1 second') AT TIME ZONE 'UTC',
                 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"') WHERE val = 'rude'",
        )
        .execute(&pool)
        .await
        .unwrap();

        let text = labels_report(&pool, &loaded.config, &kryphocron)
            .await
            .unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines[0],
            "subject at://did:plc:authorzaaaaaaaaaaaaaaaaa/tools.kryphocron.feed.postPrivate/3k"
        );
        assert_eq!(
            lines[1],
            "labeler kryphocron did:web:labels-kryphocron.mod.example"
        );
        assert!(
            lines[2].starts_with("!takedown\tbafypriv\tactive\tcts "),
            "{text}"
        );
        assert!(lines[2].ends_with("\texp -"), "{text}");
        assert_eq!(lines.len(), 3);

        let text = labels_report(&pool, &loaded.config, &account)
            .await
            .unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[1], "labeler public did:web:mod.example");
        assert!(lines[2].starts_with("rude\t-\texpired\t"), "{text}");
        assert!(!lines[2].ends_with("\texp -"), "{text}");
        assert!(lines[3].starts_with("spam\t-\tnegated\t"), "{text}");
        assert_eq!(lines.len(), 4);

        let none =
            Subject::record("at://did:plc:authorzaaaaaaaaaaaaaaaaa/app.bsky.feed.post/3k").unwrap();
        let text = labels_report(&pool, &loaded.config, &none).await.unwrap();
        assert!(
            text.contains("labeler public did:web:mod.example\nno labels\n"),
            "{text}"
        );
    }

    #[crate::testing::cairn_test]
    async fn labels_refuses_a_bad_subject(pool: sqlx::PgPool) {
        let loaded = crate::cli::tests::config_for(&pool).await;
        for bad in [
            "bogus",
            "did:",
            "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.nearhorizon.feed.post/3k",
            "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
        ] {
            assert_eq!(
                labels(&loaded, bad).await,
                ExitCode::from(BAD_ARGUMENT),
                "{bad}"
            );
        }
        use clap::Parser;
        let cli = crate::cli::Cli::try_parse_from([
            "cairn",
            "admin",
            "labels",
            "did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            crate::cli::Command::Admin {
                command: AdminCommand::Labels { .. }
            }
        ));
    }

    /// `cairn admin reindex-note resolve <id> --reason …` resolves as the
    /// operator; an unknown or resolved note exits 65; an empty reason 64.
    #[crate::testing::cairn_test]
    async fn reindex_note_resolve_writes_operator(pool: sqlx::PgPool) {
        use clap::Parser;
        let cli = crate::cli::Cli::try_parse_from([
            "cairn",
            "admin",
            "reindex-note",
            "resolve",
            "7",
            "--reason",
            "checked at prism",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            crate::cli::Command::Admin {
                command: AdminCommand::ReindexNote {
                    command: ReindexNoteCommand::Resolve { id: 7, .. }
                }
            }
        ));
        let loaded = crate::cli::tests::config_for(&pool).await;
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO prism_reindex_note (subject_did, cause, verified, event_id_at_write,
                 created_at)
             VALUES ('did:plc:azaaaaaaaaaaaaaaaaaaaaaa', 'prism_abandoned', true, 0, clock_timestamp()) RETURNING id",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            reindex_note_resolve(&loaded, id, " ").await,
            ExitCode::from(BAD_ARGUMENT)
        );
        assert_eq!(
            reindex_note_resolve(&loaded, id, "checked").await,
            ExitCode::SUCCESS
        );
        let by: Option<String> =
            sqlx::query_scalar("SELECT resolved_by FROM prism_reindex_note WHERE id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(by.as_deref(), Some("operator"));
        assert_eq!(
            reindex_note_resolve(&loaded, id, "again").await,
            ExitCode::from(NOTE_NOT_RESOLVED)
        );
        assert_eq!(
            reindex_note_resolve(&loaded, id + 1, "x").await,
            ExitCode::from(NOTE_NOT_RESOLVED)
        );
    }

    /// The runbook commands parse, and run in process against the database:
    /// `restore-done` before `release-labels` exits 65; a second `restored`
    /// exits 65 without `--again`.
    #[crate::testing::cairn_test]
    async fn the_restore_commands_parse_and_keep_the_runbook_order(pool: sqlx::PgPool) {
        use clap::Parser;
        for (args, want) in [
            (vec!["restored"], "Restored"),
            (vec!["restored", "--again"], "Restored"),
            (vec!["release-labels"], "ReleaseLabels"),
            (vec!["restore-done"], "RestoreDone"),
            (vec!["unfreeze", "12"], "Unfreeze"),
            (vec!["status"], "Status"),
        ] {
            let cli = crate::cli::Cli::try_parse_from(
                ["cairn", "admin"].into_iter().chain(args.iter().copied()),
            )
            .unwrap();
            assert!(format!("{:?}", cli.command).contains(want), "{args:?}");
        }
        let loaded = crate::cli::tests::config_for(&pool).await;
        let run = |c| restore_run(&loaded, c);
        assert_eq!(
            run(RestoreCommand::Restored { again: false }).await,
            ExitCode::SUCCESS
        );
        assert_eq!(
            run(RestoreCommand::Restored { again: false }).await,
            ExitCode::from(RESTORE_REFUSED)
        );
        assert_eq!(
            run(RestoreCommand::RestoreDone).await,
            ExitCode::from(RESTORE_REFUSED)
        );
        assert_eq!(run(RestoreCommand::ReleaseLabels).await, ExitCode::SUCCESS);
        assert_eq!(run(RestoreCommand::RestoreDone).await, ExitCode::SUCCESS);
        assert_eq!(run(RestoreCommand::RestoreDone).await, ExitCode::SUCCESS);
        assert_eq!(run(RestoreCommand::Status).await, ExitCode::SUCCESS);
        assert_eq!(
            run(RestoreCommand::Unfreeze { row: 1 }).await,
            ExitCode::from(RESTORE_REFUSED)
        );
    }

    /// An extract written over a readable file is its owner's only.
    #[cfg(unix)]
    #[test]
    fn a_private_file_is_private_over_an_existing_one() {
        use std::os::unix::fs::PermissionsExt as _;

        let path = std::env::temp_dir().join(format!("cairn-write-private-{}", std::process::id()));
        std::fs::write(&path, "older and longer").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_private(&path, b"new").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn cdn_retry_takes_an_id_or_failed() {
        use clap::Parser;

        let parse = |args: &[&str]| {
            crate::cli::Cli::try_parse_from(
                ["cairn", "admin", "cdn", "retry"]
                    .iter()
                    .chain(args)
                    .copied(),
            )
            .map(|c| c.command)
        };
        assert!(matches!(
            parse(&["7"]).unwrap(),
            crate::cli::Command::Admin {
                command: AdminCommand::Cdn {
                    command: CdnCommand::Retry {
                        id: Some(7),
                        failed: false
                    }
                }
            }
        ));
        assert!(matches!(
            parse(&["--failed"]).unwrap(),
            crate::cli::Command::Admin {
                command: AdminCommand::Cdn {
                    command: CdnCommand::Retry {
                        id: None,
                        failed: true
                    }
                }
            }
        ));
        assert!(parse(&[]).is_err());
        assert!(parse(&["7", "--failed"]).is_err());
    }

    #[test]
    fn retry_takes_a_row_or_a_target_and_force() {
        use clap::Parser;

        let parse = |args: &[&str]| {
            crate::cli::Cli::try_parse_from(["cairn", "admin", "retry"].iter().chain(args).copied())
                .map(|c| c.command)
        };
        assert!(matches!(
            parse(&["42"]).unwrap(),
            crate::cli::Command::Admin {
                command: AdminCommand::Retry {
                    row: Some(42),
                    target: None,
                    force: false
                }
            }
        ));
        let Ok(crate::cli::Command::Admin {
            command: AdminCommand::Retry { row, target, force },
        }) = parse(&["--target", "did:web:pds.example", "--force"])
        else {
            panic!("--target parses");
        };
        assert_eq!(
            (row, target.as_deref(), force),
            (None, Some("did:web:pds.example"), true)
        );
        assert!(parse(&[]).is_err(), "a row or --target is required");
        assert!(parse(&["1", "--target", "did:web:x"]).is_err());
        let text = retry_target_report(
            "did:web:pds.example",
            &crate::outbox::pusher::TargetRetry {
                retried: vec![3, 7],
                frozen: 1,
                restore_window: 2,
            },
        );
        assert!(text.starts_with("row 3: retried\nrow 7: retried\n"));
        assert!(text.contains("2 retried, 1 restore_frozen"));
        assert!(text.contains("2 refused within the restore window"));
    }

    #[test]
    fn relay_proof_backfill_parses_and_reports_each_version() {
        use clap::Parser;

        use crate::relay::backfill::{Outcome, VersionResult};
        let cli =
            crate::cli::Cli::try_parse_from(["cairn", "admin", "relay-proof-backfill"]).unwrap();
        assert!(matches!(
            cli.command,
            crate::cli::Command::Admin {
                command: AdminCommand::RelayProofBackfill
            }
        ));
        let text = backfill_report(&[
            VersionResult {
                uri: "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1".into(),
                cid: "bafyone".into(),
                outcome: Outcome::Verified { proof_kept: true },
            },
            VersionResult {
                uri: "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/2".into(),
                cid: "bafytwo".into(),
                outcome: Outcome::AccountInactive(crate::clients::pds::AccountState::Takendown),
            },
        ]);
        assert_eq!(
            text,
            "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1\tbafyone\tverified\n\
             at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/2\tbafytwo\tunproved: account takendown\n\
             2 versions read: 1 verified, 1 unproved\n"
        );
    }

    #[test]
    fn audit_verify_parses() {
        use clap::Parser;
        let cli = crate::cli::Cli::try_parse_from(["cairn", "admin", "audit", "verify"]).unwrap();
        assert!(matches!(
            cli.command,
            crate::cli::Command::Admin {
                command: AdminCommand::Audit {
                    command: AuditCommand::Verify
                }
            }
        ));
    }
}
