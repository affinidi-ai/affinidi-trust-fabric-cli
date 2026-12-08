use anyhow::Result;
use clap::{CommandFactory, Parser, error::ErrorKind};
use rustyline::{DefaultEditor, error::ReadlineError};

use crate::{
    commands::{Cli, Output, inline_secret_warnings, run as run_command},
    error_output::error_text,
    product::remembering_probes,
};

/// Opens the interactive shell of the appliance `initial` is addressed to, and
/// runs every typed line as a command of that appliance, until `exit`, `quit`
/// or the end of input. A host given with `--host` or
/// FABRIC_HOST is the same for every line, so a binary built with the
/// `agent-stream` Cargo feature asks it which product it is once for the
/// whole shell instead of before every line. A binary built without the
/// feature never asks.
pub async fn run(initial: Cli) -> Result<()> {
    remembering_probes(read_lines(initial)).await
}

async fn read_lines(initial: Cli) -> Result<()> {
    let prefix = initial.interactive_prefix();
    let text = initial.shell_text();
    let mut editor = DefaultEditor::new()?;

    println!("{}", text.banner);
    loop {
        match editor.readline(text.prompt) {
            Ok(line) => {
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }
                if matches!(line, "exit" | "quit") {
                    break;
                }
                let warnings = shell_words::split(line)
                    .map(|words| inline_secret_warnings(&words))
                    .unwrap_or_default();
                for warning in &warnings {
                    eprintln!("{warning}");
                }
                // A line that carries a secret is not kept in the shell's history.
                if warnings.is_empty() {
                    editor.add_history_entry(line)?;
                }
                match parse_line(&prefix, line) {
                    Ok(cli) if cli.is_interactive() => {
                        eprintln!("{}", text.already_open);
                    }
                    Ok(mut cli) => {
                        if cli.login_wants_paste_prompt() {
                            match rpassword::prompt_password(text.paste_prompt) {
                                Ok(entry) => {
                                    let token = entry.trim().to_owned();
                                    if token.is_empty() {
                                        eprintln!(
                                            "{}",
                                            shell_error(format!("{} must not be empty", text.token_name), cli.output())
                                        );
                                        continue;
                                    }
                                    cli.set_login_token(token);
                                }
                                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
                                    eprintln!("note: login cancelled");
                                    continue;
                                }
                                Err(error) => {
                                    let message =
                                        format!("could not read the {} without echo: {error}", text.token_name);
                                    eprintln!("{}", shell_error(message, cli.output()));
                                    continue;
                                }
                            }
                        }
                        let output = cli.output();
                        if let Err(error) = run_command(cli).await {
                            eprintln!("{}", error_text(&error, output));
                        }
                    }
                    Err(error) if matches!(error.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion) => {
                        print!("{error}");
                    }
                    Err(error) => eprint!("{error}"),
                }
            }
            Err(ReadlineError::Interrupted) => println!(),
            Err(ReadlineError::Eof) => break,
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

/// The error line the shell prints itself for `message`, in the `output` of
/// the line typed, the same way a failed command prints its error.
fn shell_error(
    message: String,
    output: Output,
) -> String {
    error_text(&anyhow::Error::msg(message), output)
}

fn parse_line(
    prefix: &[String],
    line: &str,
) -> Result<Cli, clap::Error> {
    let words = shell_words::split(line).map_err(|error| Cli::command().error(ErrorKind::InvalidValue, error))?;
    Cli::try_parse_from(
        prefix
            .iter()
            .cloned()
            .chain(words),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shell_prefix() -> Vec<String> {
        Cli::try_parse_from(["fabric", "agent-gateway", "shell"])
            .expect("shell should parse")
            .interactive_prefix()
    }

    #[test]
    fn a_line_typed_with_output_json_reports_its_error_as_one_json_object() {
        let cli = parse_line(&shell_prefix(), "surfaces get s-1 --output json").unwrap();
        let failure = anyhow::Error::msg("surface not found");

        assert_eq!(error_text(&failure, cli.output()), r#"{"error":"surface not found"}"#);
    }

    #[test]
    fn the_shells_own_errors_follow_the_output_of_the_line() {
        assert_eq!(
            shell_error("access token must not be empty".to_owned(), Output::Json),
            r#"{"error":"access token must not be empty"}"#
        );
        assert_eq!(
            shell_error("access token must not be empty".to_owned(), Output::Table),
            "error: access token must not be empty"
        );
    }

    #[test]
    fn parses_interactive_commands_with_quoted_arguments() {
        let cli = parse_line(&shell_prefix(), "surfaces create --name 'Sales Agent'").unwrap();
        assert!(!cli.is_interactive());
    }

    #[test]
    fn later_command_options_override_shell_defaults() {
        let cli = parse_line(&shell_prefix(), "surfaces list --output json").unwrap();
        assert!(!cli.is_interactive());
    }

    #[test]
    fn prefix_names_the_appliance_and_keeps_startup_flags() {
        let cli = Cli::try_parse_from(["fabric", "agent-gateway", "--connection", "production", "shell"])
            .expect("shell should accept global flags");
        assert_eq!(
            cli.interactive_prefix(),
            ["fabric", "agent-gateway", "--connection", "production", "--output", "table"]
        );
    }

    #[test]
    fn shell_typed_inside_the_shell_is_recognised() {
        let cli = parse_line(&shell_prefix(), "shell").unwrap();
        assert!(cli.is_interactive());
    }

    #[test]
    fn help_inside_the_shell_describes_agent_gateway() {
        let error = parse_line(&shell_prefix(), "help").expect_err("help is reported as a clap error");
        assert_eq!(error.kind(), ErrorKind::DisplayHelp);
        let help = error.to_string();
        assert!(help.contains("fabric agent-gateway"), "{help}");
        assert!(help.contains("surfaces"), "{help}");
    }

    #[test]
    fn the_agent_gateway_shell_keeps_its_released_text() {
        let text = Cli::try_parse_from(["fabric", "agent-gateway", "shell"])
            .expect("shell should parse")
            .shell_text();

        assert_eq!(
            text.banner,
            "Fabric Agent Gateway interactive shell. Type `help` for commands; `exit` or `quit` to leave."
        );
        assert_eq!(text.prompt, "fabric agent-gateway> ");
        assert_eq!(text.paste_prompt, "Gateway bearer token: ");
        assert_eq!(text.already_open, "note: already in the interactive shell; type a command such as `surfaces list`");
        assert_eq!(text.token_name, "bearer token");
    }
}
