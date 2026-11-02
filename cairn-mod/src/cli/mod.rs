//! The command line: `cairn serve`, `cairn migrate`, `cairn admin …` and
//! `cairn publish-service-record`.
//!
//! `admin` holds the operator commands; each lands with the issue that
//! builds what it drives.

pub mod admin;

use std::process::ExitCode;

use clap::{Parser, Subcommand};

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
    Serve,
    /// Apply the database migrations.
    Migrate,
    /// Operator commands.
    Admin {
        /// The admin command to run.
        #[command(subcommand)]
        command: admin::AdminCommand,
    },
    /// Publish the labeler service record for the current mode.
    PublishServiceRecord,
}

/// Run a parsed command line and return the process exit code.
pub fn run(cli: Cli) -> ExitCode {
    match cli.command {
        Command::Serve => not_built("serve"),
        Command::Migrate => not_built("migrate"),
        Command::Admin { command } => admin::run(command),
        Command::PublishServiceRecord => not_built("publish-service-record"),
    }
}

/// The answer of a subcommand whose implementation has not landed yet.
pub(crate) fn not_built(name: &str) -> ExitCode {
    eprintln!("cairn {name}: not implemented in this build");
    ExitCode::FAILURE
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
            .filter(|n| n != "help")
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
}
