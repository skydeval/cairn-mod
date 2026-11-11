//! `cairn admin …`: the operator commands. They run against
//! the database directly or through cairn's admin XRPC, and never take the
//! instance lock.

use std::path::Path;
use std::process::ExitCode;

use clap::Subcommand;

use crate::auth::roles::{self, Role};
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
    /// A subject's current labels and their labeler, from the database
    ///: the latest row per (cid, val), active or not, with exp.
    Labels {
        /// An account DID or a record AT-URI.
        subject: String,
    },
    /// Prove relay versions stored before verification existed, from the
    /// author's PDS (`com.atproto.sync.getRecord`, after the account check):
    /// each `not_checked` relay version that is still its URI's current
    /// version is raised to `verified` with a proof row when the signed repo
    /// holds it. Proves presence only; changes nothing else (relay
    /// verification).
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
    /// After restoring the database from a backup, before `cairn serve`
    /// starts: hold every label write and the timed
    /// reverser, set a new restore epoch and the 7-day restore window, make
    /// every applied outbox row reconcile-due and freeze unconfirmed
    /// reversals. Refuses while a timed hold is already set unless
    /// `--again`.
    Restored {
        /// Run again over a database that already carries a timed hold.
        #[arg(long)]
        again: bool,
    },
    /// Release the label hold for both labelers once prism shows its replay
    ///. The timed reverser stays held.
    ReleaseLabels,
    /// Release the timed reverser (and  scheduled takedowns) at the
    /// end of the runbook. Refuses (exit 65) while labels are
    /// held; a no-op when no timed hold is set.
    RestoreDone,
    /// Unfreeze a `restore_frozen` outbox row so its push runs ( step
    /// 7); a record row also unfreezes the frozen blob rows listed under it.
    Unfreeze {
        /// The outbox row id.
        row: i64,
    },
    /// Runbook step 6, scripted: replay what was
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
        /// the restore log (; link-safety-restore.md).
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
}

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

/// `cairn admin member …`.
#[derive(Debug, Subcommand)]
pub enum MemberCommand {
    /// Add a member with a role, or set an existing member's role (and
    /// re-enable it).
    Add {
        /// The member's DID.
        did: String,
        /// `admin`, `moderator` or `triage`.
        role: String,
    },
}

/// The exit code for a refused argument (an invalid DID, role or subject).
pub const BAD_ARGUMENT: u8 = 64;

/// `cairn admin audit …`.
#[derive(Debug, Subcommand)]
pub enum AuditCommand {
    /// Recompute the audit chain and report every broken link. Exits 0 when
    /// the chain is intact, 1 when a link is broken.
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
        AdminCommand::Member {
            command: MemberCommand::Add { did, role },
        } => {
            let loaded = match super::load_config(config_path) {
                Ok(l) => l,
                Err(code) => return code,
            };
            super::runtime().block_on(member_add(&loaded, &did, &role))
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
        AdminCommand::Labeler {
            command: LabelerCommand::Probe { did },
        } => {
            let loaded = match super::load_config(config_path) {
                Ok(l) => l,
                Err(code) => return code,
            };
            super::runtime().block_on(labeler_probe(&loaded, &did))
        }
    }
}

/// `cairn admin labeler probe <did>` (operator tier; ,
/// ): the identity's E6 probe, signed with its key. The primary
/// pair's keys are the TOML's; a further labeler's key lives in the key
/// directory, which this command does not load yet ().
async fn labeler_probe(loaded: &crate::config::Loaded, did: &str) -> ExitCode {
    use std::sync::Arc;

    use crate::reindex::probe::{Probe, probe};
    let pool = match super::connect(loaded).await {
        Ok(p) => p,
        Err(code) => return code,
    };
    let row: Result<Option<(i64, String)>, sqlx::Error> =
        sqlx::query_as("SELECT labeler_id, side FROM labeler_identity WHERE did = $1")
            .bind(did)
            .fetch_optional(&pool)
            .await;
    let (labeler_id, side) = match row {
        Ok(Some(r)) => r,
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
    if labeler_id != crate::model::labeler::PRIMARY {
        eprintln!(
            "cairn admin labeler probe: {did}: this identity's key is not available to cairn admin yet"
        );
        return ExitCode::from(PROBE_UNAVAILABLE);
    }
    let path = if side == "private" {
        &loaded.config.private_labeler.signing_key_path
    } else {
        &loaded.config.service.signing_key_path
    };
    let key = match crate::auth::key::SigningKey::load(path) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("cairn admin labeler probe: {e}");
            return ExitCode::from(exit::CONFIG);
        }
    };
    let http = super::serve::upstream_http(loaded);
    let resolver = super::serve::upstream_resolver(loaded, http.clone());
    let signer = crate::auth::outbound::ServiceSigner::new(
        did,
        Arc::new(key),
        Arc::new(crate::clock::SystemClock),
    );
    let client = crate::clients::prism::e6::E6Client::new(Arc::new(
        crate::clients::prism::PrismClient::private_labeler(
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

/// Write `bytes` to `path`, readable by its owner only.
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    o.mode(0o600);
    o.open(path)?.write_all(bytes)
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
                    "release-labels: label writes released for both labelers; the timed \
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
    let pool = match super::connect(loaded).await {
        Ok(p) => p,
        Err(code) => return code,
    };
    let http = super::serve::upstream_http(loaded);
    let resolver = super::serve::upstream_resolver(loaded, http.clone());
    let signer = super::serve::outbound_signer(loaded, Arc::new(key), Arc::new(SystemClock));
    let pds = PdsClient::new(http, signer, Arc::new(SystemClock));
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
    let uri = subject.label_uri();
    let mut conn = pool.acquire().await?;
    let rows = current_labels(&mut conn, src, &uri).await?;
    let mut out = String::new();
    let _ = writeln!(out, "subject {uri}");
    let _ = writeln!(out, "labeler {} {src}", kind.as_str());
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

async fn member_add(loaded: &crate::config::Loaded, did: &str, role: &str) -> ExitCode {
    if crate::config::Did::parse(did).is_none() {
        eprintln!("cairn admin member add: {did:?} is not a DID");
        return ExitCode::from(BAD_ARGUMENT);
    }
    let Some(role) = Role::parse(role) else {
        eprintln!("cairn admin member add: role must be admin, moderator or triage");
        return ExitCode::from(BAD_ARGUMENT);
    };
    if did == loaded.config.private_labeler.did.as_str() {
        eprintln!("cairn admin member add: the private labeler's DID cannot be a member");
        return ExitCode::from(BAD_ARGUMENT);
    }
    let pool = match super::connect(loaded).await {
        Ok(p) => p,
        Err(code) => return code,
    };
    match roles::add_member(&pool, did, role).await {
        Ok(()) => {
            tracing::info!(event = "member_added", did, role = role.as_str());
            println!("{did} is now {role}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!(
                "cairn admin member add: {}",
                crate::db::describe_connect_error(&e)
            );
            ExitCode::from(exit::DATABASE)
        }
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
    if report.is_clean() {
        println!("audit chain intact: {} rows", report.rows);
        return ExitCode::SUCCESS;
    }
    println!(
        "audit chain BROKEN: {} rows, {} broken links",
        report.rows,
        report.broken.len()
    );
    for b in &report.broken {
        println!(
            "  {} id {} (chain_seq {}): {}",
            b.table.name(),
            b.id,
            b.chain_seq,
            match b.fault {
                audit::LinkFault::PrevMismatch => "prev_hash does not match the previous row",
                audit::LinkFault::HashMismatch => "hash does not match the row's content",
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

    #[sqlx::test]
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
                subject_did: "did:plc:a".into(),
                created_by: "did:plc:mod".into(),
                comment: Some("hi".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        assert_eq!(audit_verify(&loaded).await, ExitCode::SUCCESS);
        sqlx::query("UPDATE moderation_event SET created_by = 'did:plc:other' WHERE id = $1")
            .bind(a.id)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(audit_verify(&loaded).await, ExitCode::from(AUDIT_BROKEN));
    }

    #[sqlx::test]
    async fn member_add_writes_the_role_and_refuses_bad_arguments(pool: sqlx::PgPool) {
        let loaded = crate::cli::tests::config_for(&pool).await;
        assert_eq!(
            member_add(&loaded, "did:plc:alice", "moderator").await,
            ExitCode::SUCCESS
        );
        assert_eq!(
            roles::lookup(&pool, "did:plc:alice").await.unwrap(),
            Some(Role::Moderator)
        );
        assert_eq!(
            member_add(&loaded, "not-a-did", "admin").await,
            ExitCode::from(BAD_ARGUMENT)
        );
        assert_eq!(
            member_add(&loaded, "did:plc:bob", "owner").await,
            ExitCode::from(BAD_ARGUMENT)
        );
        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM member")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(rows, 1, "refusals write nothing");
    }

    #[test]
    fn member_add_parses() {
        use clap::Parser;
        let cli = crate::cli::Cli::try_parse_from([
            "cairn",
            "admin",
            "member",
            "add",
            "did:plc:a",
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
            "did:web:labels-private.mod.example",
            Arc::new(crate::auth::key::SigningKey::from_bytes([9; 32])),
        );
        let mut tx = OrderedTx::begin(pool).await.unwrap();
        if let Some(uri) = ev.subject.uri() {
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

    #[sqlx::test]
    async fn labels_prints_the_state_and_the_labeler_from_the_database(pool: sqlx::PgPool) {
        use crate::model::events::{Event, EventType};
        let loaded = crate::cli::tests::config_for(&pool).await;
        let private =
            Subject::record("at://did:plc:author/tools.kryphocron.feed.postPrivate/3k").unwrap();
        let account = Subject::account("did:plc:author").unwrap();
        let mut takedown = Event::new(EventType::Takedown, private.clone(), "did:plc:mod");
        takedown.subject_cid = Some("bafypriv".into());
        act(&pool, &takedown).await;
        let label = |create: &[&str], negate: &[&str], hours: Option<i32>| {
            let mut e = Event::new(EventType::Label, account.clone(), "did:plc:mod");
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

        let text = labels_report(&pool, &loaded.config, &private)
            .await
            .unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines[0],
            "subject at://did:plc:author/tools.kryphocron.feed.postPrivate/3k"
        );
        assert_eq!(
            lines[1],
            "labeler private did:web:labels-private.mod.example"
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

        let none = Subject::record("at://did:plc:author/app.bsky.feed.post/3k").unwrap();
        let text = labels_report(&pool, &loaded.config, &none).await.unwrap();
        assert!(
            text.contains("labeler public did:web:mod.example\nno labels\n"),
            "{text}"
        );
    }

    #[sqlx::test]
    async fn labels_refuses_a_bad_subject(pool: sqlx::PgPool) {
        let loaded = crate::cli::tests::config_for(&pool).await;
        for bad in [
            "bogus",
            "did:",
            "at://did:plc:a/com.example.other/3k",
            "at://did:plc:a",
        ] {
            assert_eq!(
                labels(&loaded, bad).await,
                ExitCode::from(BAD_ARGUMENT),
                "{bad}"
            );
        }
        use clap::Parser;
        let cli =
            crate::cli::Cli::try_parse_from(["cairn", "admin", "labels", "did:plc:a"]).unwrap();
        assert!(matches!(
            cli.command,
            crate::cli::Command::Admin {
                command: AdminCommand::Labels { .. }
            }
        ));
    }

    /// `cairn admin reindex-note resolve <id> --reason …` resolves as the
    /// operator; an unknown or resolved note exits 65; an empty reason 64.
    #[sqlx::test]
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
             VALUES ('did:plc:a', 'prism_abandoned', true, 0, clock_timestamp()) RETURNING id",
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
    #[sqlx::test]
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
                uri: "at://did:plc:a/app.bsky.feed.post/1".into(),
                cid: "bafyone".into(),
                outcome: Outcome::Verified { proof_kept: true },
            },
            VersionResult {
                uri: "at://did:plc:a/app.bsky.feed.post/2".into(),
                cid: "bafytwo".into(),
                outcome: Outcome::AccountInactive(crate::clients::pds::AccountState::Takendown),
            },
        ]);
        assert_eq!(
            text,
            "at://did:plc:a/app.bsky.feed.post/1\tbafyone\tverified\n\
             at://did:plc:a/app.bsky.feed.post/2\tbafytwo\tunproved: account takendown\n\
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
