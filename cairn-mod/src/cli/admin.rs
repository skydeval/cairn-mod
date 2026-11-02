//! `cairn admin …`: the operator commands. They run against
//! the database directly or through cairn's admin XRPC, and never take the
//! instance lock.

use std::path::Path;
use std::process::ExitCode;

use clap::Subcommand;

use crate::auth::roles::{self, Role};
use crate::db::audit;
use crate::error::exit;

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
}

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

/// The exit code for a refused argument (an invalid DID or role).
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
        AdminCommand::Status => super::not_built("admin status"),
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
    }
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
