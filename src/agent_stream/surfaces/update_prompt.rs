//! The question `surfaces update` asks before it saves, so a change is seen
//! before it reaches the surface.

use std::path::Path;

use serde_json::Value;

use super::{UpdateArgs, change_lines};
use crate::{
    client::sanitize_whole,
    commands::{Output, Prompter},
    surface_validate::Change,
};

/// Whether `surfaces update` asks before it saves: only when `prompter` can
/// ask, which a real run can when standard input and standard error are both
/// a terminal, with table output, and without --yes, --dry-run, or --file -.
/// Otherwise, such as in CI or with standard error sent to a file, it saves as
/// it always has instead of refusing, so scripts keep working.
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

/// The question: the change list, then whether to save it to surface `id`,
/// named as `'name' (id)` when the surface read before the change, `before`,
/// has a name, as the `surfaces delete` question names it.
pub(super) fn question(
    changes: &[Change],
    before: &Value,
    id: &str,
) -> String {
    let id = sanitize_whole(id);
    let target = match before
        .get("name")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
    {
        Some(name) => format!("'{}' ({id})", sanitize_whole(name)),
        None => format!("'{id}'"),
    };
    let mut lines = vec!["Changes:".to_owned()];
    lines.extend(change_lines(changes));
    lines.push(format!("Save these changes to surface {target}?"));
    lines.join("\n")
}

/// The line that says surface `id` was left as it was, after an answer other
/// than yes.
pub(super) fn aborted(id: &str) -> String {
    format!("Aborted. Surface '{}' was not changed.", sanitize_whole(id))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{
        super::{
            tests::{
                GET_LINE, GET_STORED, PUT_LINE, PUT_SAVED, past_lookup, run_surfaces_answering, surface_command,
            },
            update,
        },
        *,
    };
    use crate::agent_stream::{
        AgentStreamCommand,
        surfaces::SurfaceCommand,
        test_support::{ScriptedPrompter, scripted_surfaces, stream_args, test_client},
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
    fn the_question_names_the_surface_by_its_name_and_id_or_by_id_without_a_name() {
        for (before, named) in [
            (json!({"name": "Support bot"}), "'Support bot' (s-4)"),
            (json!({"name": ""}), "'s-4'"),
            (json!({}), "'s-4'"),
        ] {
            assert_eq!(
                question(&[], &before, "s-4"),
                format!("Changes:\n  none\nSave these changes to surface {named}?"),
                "{before}"
            );
        }
    }

    #[tokio::test]
    async fn a_prompter_without_a_terminal_refuses_a_question_as_a_real_run_does() {
        let mut prompter = ScriptedPrompter::without_terminal();

        let error = prompter
            .ask("update", "s-1", async { String::from("Save?") })
            .await
            .expect_err("nobody can answer");

        assert_eq!(error.to_string(), crate::commands::no_terminal_refusal("update", "s-1").to_string());
        assert!(prompter.questions.is_empty());
    }

    #[test]
    fn update_takes_y_for_yes() {
        assert!(update_args(&["--set", "name=Renamed", "-y"]).yes);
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
        let unnamed = json!({});

        assert!(!question(&[], &unnamed, id).contains('\u{1b}'));
        assert!(question(&[], &unnamed, id).starts_with("Changes:\n"));
        assert!(question(&[], &unnamed, id).ends_with("'?"));
        assert!(!question(&[], &json!({"name": "Sa\u{1b}[2Jles"}), "s-1").contains('\u{1b}'));
        assert!(!aborted(id).contains('\u{1b}'));
        assert!(aborted(id).starts_with("Aborted. Surface 's-"));
    }

    const RENAME_QUESTION: &str = "Changes:\n  name: \"Sales\" -> \"Renamed\"\nSave these changes to surface 'Sales' (s-1)?";

    #[tokio::test]
    async fn a_declined_update_shows_the_changes_and_saves_nothing() {
        let mut prompter = ScriptedPrompter::answering(false);

        let (result, requests, _) = run_surfaces_answering(
            &["surfaces", "update", "s-1", "--set", "name=Renamed"],
            vec![GET_STORED, PUT_SAVED],
            &mut prompter,
        )
        .await;

        result.expect("a declined update is not an error");
        assert_eq!(prompter.questions, [RENAME_QUESTION]);
        assert_eq!(prompter.aborted, ["Aborted. Surface 's-1' was not changed."]);
        assert_eq!(past_lookup(&requests), [GET_LINE], "no second read and no PUT");
    }

    #[tokio::test]
    async fn a_confirmed_update_reads_again_after_the_answer_then_prints_only_the_confirmation() {
        let (host, requests) = scripted_surfaces(vec![GET_STORED, PUT_SAVED]).await;
        let SurfaceCommand::Update(args) = surface_command(&["surfaces", "update", "s-1", "--set", "name=Renamed"])
        else {
            unreachable!()
        };
        let mut prompter = ScriptedPrompter::answering(true);

        let printed = update(&test_client(&host).unwrap(), args, Output::Table, &mut prompter)
            .await
            .expect("a confirmed update");

        assert_eq!(prompter.questions, [RENAME_QUESTION]);
        assert_eq!(printed.as_deref(), Some("Updated surface 's-1'"));
        assert_eq!(past_lookup(&requests), [GET_LINE, GET_LINE, PUT_LINE]);
    }

    #[tokio::test]
    async fn an_update_does_not_ask_with_yes_without_a_terminal_or_when_nothing_changes() {
        for (words, mut prompter, expected) in [
            (
                vec!["surfaces", "update", "s-1", "--set", "name=Renamed", "--yes"],
                ScriptedPrompter::answering(false),
                vec![GET_LINE, GET_LINE, PUT_LINE],
            ),
            (
                vec!["surfaces", "update", "s-1", "--set", "name=Renamed"],
                ScriptedPrompter::without_terminal(),
                vec![GET_LINE, GET_LINE, PUT_LINE],
            ),
            (
                vec!["surfaces", "update", "s-1", "--set", "name=Sales"],
                ScriptedPrompter::answering(false),
                vec![GET_LINE],
            ),
        ] {
            let (result, requests, _) =
                run_surfaces_answering(&words, vec![GET_STORED, PUT_SAVED], &mut prompter).await;

            result.unwrap_or_else(|error| panic!("{words:?}: {error:#}"));
            assert!(prompter.questions.is_empty(), "{words:?} asked {:?}", prompter.questions);
            assert_eq!(past_lookup(&requests), expected, "{words:?}");
        }
    }
}
