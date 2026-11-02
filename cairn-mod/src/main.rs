//! The `cairn` binary. All behaviour lives in the library; this only parses
//! the command line and hands over.

use std::process::ExitCode;

use clap::Parser;

fn main() -> ExitCode {
    let cli = cairn_mod::cli::Cli::parse();
    cairn_mod::telemetry::init_tracing();
    cairn_mod::cli::run(cli)
}
