#[cfg(feature = "agent-stream")]
mod agent_stream;
mod browser_login;
mod client;
mod commands;
mod config;
mod confirmation;
mod credentials;
mod error_output;
mod expiry;
mod features;
mod integration_masking;
mod interactive;
mod issued;
mod product;
mod rfc3339;
mod surface_patch;
mod surface_validate;
mod tables;
mod tool_gate_preview;

use anyhow::Result;
use clap::{CommandFactory, FromArgMatches};

use commands::{Cli, exit_code, run};

#[tokio::main]
async fn main() {
    let cli = parse();
    let output = cli.output();
    if let Err(error) = execute(cli).await {
        eprintln!("{}", error_output::error_text(&error, output));
        std::process::exit(exit_code(&error));
    }
}

/// The parsed command line. Invalid arguments end the run here, in clap's
/// plain text, whatever --output says.
fn parse() -> Cli {
    let args: Vec<String> = std::env::args().collect();
    for warning in commands::inline_secret_warnings(&args) {
        eprintln!("{warning}");
    }
    let matches = Cli::command().get_matches();
    let cli = Cli::from_arg_matches(&matches).unwrap_or_else(|error| error.exit());
    // Once per run, here, because the interactive shell hands every line its
    // host and token as typed flags.
    if let Some(note) = commands::env_token_and_host_note(&matches) {
        eprintln!("{note}");
    }
    cli
}

async fn execute(cli: Cli) -> Result<()> {
    if cli.is_interactive() {
        interactive::run(cli).await
    } else {
        run(cli).await
    }
}
