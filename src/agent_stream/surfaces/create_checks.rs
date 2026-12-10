//! The checks `surfaces create` runs on the pipe type before it sends a new
//! surface, so a surface Agent Stream would refuse is refused here with a
//! clearer message.

use anyhow::{Result, bail};
use serde_json::Value;

use super::pipe_type_of;

/// Refuses a --set that gives `pipe_type.type` when --type gives it too, so
/// the type sent is never down to which flag wins. `patch` is the change the
/// --set flags build. A whole `pipe_type` object given with --set counts only
/// when it holds a `type`, so `--set 'pipe_type={"provider":{...}}'` still
/// works with --type.
pub(super) fn check_type_flag_alone(patch: &Value) -> Result<()> {
    if patch
        .pointer("/pipe_type/type")
        .is_some()
    {
        bail!("--type sets `pipe_type.type`, so leave `pipe_type.type` out of --set, or drop --type");
    }
    Ok(())
}

/// Refuses a new surface without the `pipe_type` settings Agent Stream's
/// `PipeType` deserializer needs for its type: a `provider` object for `llm`,
/// and a `config` object for `ide_catalog`. Checked against Agent Stream
/// commit 7e289c4, `src/pipes/config.rs`, where the deserializer refuses a
/// missing `provider` or `config` with a missing-field error.
pub(super) fn check_type_settings(surface: &Value) -> Result<()> {
    let is_object = |pointer: &str| {
        surface
            .pointer(pointer)
            .is_some_and(Value::is_object)
    };
    match pipe_type_of(surface) {
        Some("llm") if !is_object("/pipe_type/provider") => bail!(
            "an `llm` surface needs `pipe_type.provider` as a JSON object; add --set \
             pipe_type.provider.provider_type=<type> --set pipe_type.provider.model=<model>, or give it in --file; \
             see `fabric agent-stream surfaces create --help` for an example"
        ),
        Some("ide_catalog") if !is_object("/pipe_type/config") => bail!(
            "an `ide_catalog` surface needs `pipe_type.config` as a JSON object; add --set \
             'pipe_type.config={{\"members\":[]}}' for an empty catalog, or give it in --file"
        ),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;
    use serde_json::json;

    use super::{
        super::{CreateArgs, SurfaceCommand, preview_create},
        *,
    };
    use crate::{
        agent_stream::{AgentStreamCommand, test_support::stream_args},
        commands::{Cli, Output},
    };

    const LLM_PROVIDER: &str = "pipe_type.provider.model=m-1";
    const IDE_CONFIG: &str = "pipe_type.config={\"members\":[]}";
    const LLM_REFUSED: &str = "an `llm` surface needs `pipe_type.provider` as a JSON object; add --set \
                               pipe_type.provider.provider_type=<type> --set pipe_type.provider.model=<model>, or \
                               give it in --file; see `fabric agent-stream surfaces create --help` for an example";

    /// The arguments of `fabric agent-stream surfaces create <words>`.
    fn create_args(words: &[&str]) -> CreateArgs {
        let words: Vec<&str> = ["surfaces", "create", "--name", "Sales"]
            .into_iter()
            .chain(words.iter().copied())
            .collect();
        match stream_args(&words).command {
            AgentStreamCommand::Surfaces {
                command: SurfaceCommand::Create(args),
            } => args,
            other => panic!("{words:?} is not `surfaces create`: {other:?}"),
        }
    }

    /// The document a dry run of `surfaces create <words>` prints.
    fn previewed(words: &[&str]) -> Value {
        let printed = preview_create(create_args(words), Output::Table).expect("a create preview");
        serde_json::from_str(&printed).expect("JSON")
    }

    /// Why `surfaces create <words>` is refused before anything is sent.
    fn refusal(words: &[&str]) -> String {
        preview_create(create_args(words), Output::Table)
            .expect_err("refused")
            .to_string()
    }

    #[test]
    fn create_type_sets_the_pipe_type_agent_stream_keeps() {
        for (kind, set, pipe_type) in [("llm", LLM_PROVIDER, "llm"), ("ide", IDE_CONFIG, "ide_catalog")] {
            let printed = previewed(&["--type", kind, "--set", set]);

            assert_eq!(printed["pipe_type"]["type"], pipe_type, "{kind}");
        }
    }

    #[test]
    fn create_type_keeps_the_other_pipe_type_fields_given_with_set() {
        let printed = previewed(&["--type", "llm", "--set", LLM_PROVIDER]);

        assert_eq!(printed["pipe_type"], json!({"type": "llm", "provider": {"model": "m-1"}}));
    }

    #[test]
    fn create_type_takes_a_whole_pipe_type_object_without_a_type() {
        let printed = previewed(&["--type", "llm", "--set", "pipe_type={\"provider\":{\"model\":\"m-1\"}}"]);

        assert_eq!(printed["pipe_type"], json!({"type": "llm", "provider": {"model": "m-1"}}));
    }

    #[test]
    fn create_type_is_refused_with_set_pipe_type_type() {
        for set in ["pipe_type.type=webhook", "pipe_type={\"type\":\"webhook\"}"] {
            assert_eq!(
                refusal(&["--type", "llm", "--set", set]),
                "--type sets `pipe_type.type`, so leave `pipe_type.type` out of --set, or drop --type",
                "{set}"
            );
        }
    }

    #[test]
    fn an_llm_create_without_a_provider_object_is_refused() {
        let attempts: [&[&str]; 3] = [
            &["--type", "llm"],
            &["--type", "llm", "--set", "pipe_type.provider=openai"],
            &["--set", "pipe_type.type=llm"],
        ];

        for words in attempts {
            assert_eq!(refusal(words), LLM_REFUSED, "{words:?}");
        }
    }

    #[test]
    fn a_webhook_create_needs_neither_provider_nor_config() {
        let surface = json!({"pipe_type": {"type": "webhook", "endpoint": "https://hooks.example/in"}});

        assert!(check_type_settings(&surface).is_ok());
    }

    #[test]
    fn create_type_takes_only_llm_or_ide() {
        let error = Cli::try_parse_from([
            "fabric",
            "agent-stream",
            "surfaces",
            "create",
            "--name",
            "Sales",
            "--type",
            "webhook",
        ])
        .expect_err("webhook has no --type value");

        assert_eq!(error.kind(), clap::error::ErrorKind::InvalidValue);
    }
}
