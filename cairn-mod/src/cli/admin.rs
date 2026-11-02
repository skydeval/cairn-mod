//! `cairn admin …`: the operator commands. They run against
//! the database directly or through cairn's admin XRPC, and never take the
//! instance lock.

use std::path::Path;
use std::process::ExitCode;

use clap::Subcommand;

/// The admin subcommands.
#[derive(Debug, Subcommand)]
pub enum AdminCommand {
    /// Show holds, frozen outbox rows and the effective mode.
    Status,
}

/// Run one admin command.
pub fn run(command: AdminCommand, _config_path: &Path) -> ExitCode {
    match command {
        AdminCommand::Status => super::not_built("admin status"),
    }
}
