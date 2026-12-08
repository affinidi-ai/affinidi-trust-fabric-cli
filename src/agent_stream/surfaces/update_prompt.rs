//! The question `surfaces update` asks before it saves, so a change is seen
//! before it reaches the surface.

use std::path::Path;

use super::{UpdateArgs, change_lines};
use crate::{
    client::sanitize_whole,
    commands::{Output, Prompter},
    surface_validate::Change,
};

/// Whether `surfaces update` asks before it saves: only when `prompter` can
/// ask, with table output, and without --yes, --dry-run, or --file -. With no
/// terminal, such as in CI, it saves as it always has instead of refusing, so
/// scripts keep working.
pub(super) fn asks(
    args: &UpdateArgs,
    output: Output,
    prompter: &impl Prompter,
) -> bool {
    matches!(output, Output::Table)
        && !args.yes
        && !args.dry_run
        && args.file.as_deref() != Some(Path::new("-"))
        && prompter.can_ask()
}

/// The question: the change list, then whether to save it to surface `id`.
pub(super) fn question(
    changes: &[Change],
    id: &str,
) -> String {
    let mut lines = vec!["Changes:".to_owned()];
    lines.extend(change_lines(changes));
    lines.push(format!("Save these changes to surface '{}'?", sanitize_whole(id)));
    lines.join("\n")
}

/// The line that says surface `id` was left as it was, after an answer other
/// than yes.
pub(super) fn aborted(id: &str) -> String {
    format!("Aborted. Surface '{}' was not changed.", sanitize_whole(id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_stream::{
        AgentStreamCommand,
        surfaces::SurfaceCommand,
        test_support::{ScriptedPrompter, stream_args},
    };

    /// The arguments of `fabric agent-stream surfaces update <words>`.
    fn update_args(words: &[&str]) -> UpdateArgs {
        let words: Vec<&str> = ["surfaces", "update", "s-1"]
            .into_iter()
            .chain(words.iter().copied())
            .collect();
        match stream_args(&words).command {
            AgentStreamCommand::Surfaces {
                command: SurfaceCommand::Update(args),
            } => args,
            other => panic!("{words:?} is not surfaces update: {other:?}"),
        }
    }

    #[test]
    fn update_asks_only_at_a_terminal_with_table_output_and_no_yes_dry_run_or_file_from_standard_input() {
        let at_terminal = ScriptedPrompter::answering(true);
        let set = ["--set", "name=Renamed"];

        assert!(asks(&update_args(&set), Output::Table, &at_terminal));
        assert!(asks(&update_args(&["--file", "surface.json"]), Output::Table, &at_terminal));
        for (extra, output, prompter) in [
            (&["--yes"][..], Output::Table, &at_terminal),
            (&["--dry-run"][..], Output::Table, &at_terminal),
            (&[][..], Output::Json, &at_terminal),
            (&[][..], Output::Table, &ScriptedPrompter::without_terminal()),
        ] {
            let words: Vec<&str> = set
                .iter()
                .chain(extra)
                .copied()
                .collect();
            assert!(!asks(&update_args(&words), output, prompter), "{words:?} with {output:?}");
        }
        assert!(!asks(&update_args(&["--file", "-"]), Output::Table, &at_terminal));
    }

    #[test]
    fn the_question_and_the_aborted_line_name_the_surface_without_terminal_controls() {
        let id = "s-\u{1b}[2J1";

        assert!(!question(&[], id).contains('\u{1b}'));
        assert!(question(&[], id).starts_with("Changes:\n"));
        assert!(question(&[], id).ends_with("'?"));
        assert!(!aborted(id).contains('\u{1b}'));
        assert!(aborted(id).starts_with("Aborted. Surface 's-"));
    }
}
