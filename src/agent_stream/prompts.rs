//! `fabric agent-stream prompts`: the prompt templates of an Agent Stream.
//!
//! A template keeps its numbered versions inside one document, and Agent
//! Stream has no route for a single version and no version check, so every
//! change reads the template, changes it on this machine, and saves it
//! through [`records`], as `members` and `teams` do: read again to stop if it
//! was saved meanwhile, then send the whole template back. What is particular
//! to templates stays here: their checks, their versions, and change lists
//! that name a version by its number and never print its messages.

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, anyhow, bail};
use clap::{ArgGroup, Args, Subcommand};
use reqwest::Method;
use serde_json::{Map, Value, json};

use super::{
    prompt_content::{self, Item, TEMPLATE_REVEAL_WARNING},
    records::{self, Kind, Retry, Status, check_fields, known_names, listed, text_field},
};
use crate::{
    client::{GatewayClient, pretty_json_for_terminal, sanitize_for_terminal, sanitize_multiline, sanitize_whole},
    commands::{
        AtTheTerminal, MASKED_VALUE, Output, Prompter, ask_first, confirmation_line, describe_target,
        masked_placeholder_segments, print_list, print_outcome, read_json, refuse_without_terminal,
    },
    surface_validate,
    tables::{self, Scope},
};

/// Where Agent Stream serves its prompt templates, and how messages name
/// them. A template's id is chosen by its author, within Agent Stream's rule
/// of 1 to 128 letters, digits, `-` and `_`, which [`records::check_id`]
/// applies.
const PROMPTS: Kind = Kind {
    path: "/v1/prompts",
    noun: "prompt template",
    short: "template",
    group: "prompts",
    kept: &[],
    limits: &[],
    set_by_agent_stream: &["created_at", "updated_at", "tenant_id"],
    get_prints_only_json: true,
    hidden_content: Some(Item::PromptTemplate),
};

/// The top-level fields of an Agent Stream prompt template, as Agent Stream
/// stores and returns it.
const PROMPT_FIELDS: [&str; 10] = [
    "id",
    "name",
    "description",
    "status",
    "tenant_id",
    "test_fixture",
    "versions",
    "default_version",
    "created_at",
    "updated_at",
];

/// The fields of one version of a template.
const VERSION_FIELDS: [&str; 4] = ["version", "messages", "label", "created_at"];

/// The fields of one message of a version.
const MESSAGE_FIELDS: [&str; 2] = ["role", "content"];

#[derive(Debug, Subcommand)]
pub enum PromptCommand {
    /// List prompt templates.
    ///
    /// Shows each template's id, name, status, version numbers, default
    /// version, and when it was last saved, never its messages. --output json
    /// prints each template as Agent Stream sent it, with the messages of
    /// every version left out; read them with `prompts get --reveal`. Agent Stream
    /// lists enabled templates only, so a disabled one is left out too.
    #[command(after_long_help = LIST_EXAMPLES)]
    List,
    /// Get a prompt template by id, as the JSON document Agent Stream keeps,
    /// with each version's messages hidden.
    ///
    /// Shows the id, name, description, status, default version, and each
    /// version's number, label, and time, and when the template was created
    /// and last saved. The messages of every version are replaced with a
    /// placeholder unless --reveal is given, in table output and with
    /// --output json alike. A disabled template, which `prompts list` leaves
    /// out, is returned too.
    ///
    /// A copy to edit with `update --file`, or to restore later, needs
    /// --reveal: `update`, `create`, and `add-version` refuse a --file
    /// document that still holds the placeholder, since saving it would
    /// replace the messages with it.
    #[command(after_long_help = GET_EXAMPLES)]
    Get {
        /// Id of the template (see `fabric agent-stream prompts list`).
        id: String,
        /// Show each version's messages. When there are any, a warning is
        /// printed on standard error, since they can hold personal data.
        #[arg(long)]
        reveal: bool,
    },
    /// Create a prompt template from flags or a complete JSON document.
    ///
    /// With flags, --id, --name, and at least one --message are required.
    /// Each --message adds one message, in order, to version 1, which becomes
    /// the default version. With --file, the document is sent as it is.
    ///
    /// Before the token or the template is sent, the CLI checks the template
    /// as Agent Stream would: an id of letters, digits, `-`, and `_`, up to 128 characters; a
    /// name; no two versions with one number; at least one message in each
    /// version, each with a role; a default version that exists; and only
    /// field names Agent Stream knows. The CLI also needs at least one
    /// version: Agent Stream would save a template with none, but could not
    /// render it.
    ///
    /// --dry-run prints the template and sends nothing, so it needs no saved
    /// login; with --output json it prints the same preview as `update
    /// --dry-run`. Table output prints the new template's id; --output json
    /// prints the template Agent Stream answered with. Each version's
    /// messages are hidden in all of these, with a note on standard error;
    /// read them with `prompts get --reveal`.
    #[command(after_long_help = CREATE_EXAMPLES)]
    Create(CreateArgs),
    /// Change a template's name, description, or status, or replace it with
    /// a JSON document.
    ///
    /// The CLI reads the template, applies the change on this machine, and
    /// checks it. It then reads the template again, stops if it was saved
    /// meanwhile, and otherwise sends the whole template. Agent Stream has no
    /// version check, so a save that lands in the short gap between that last
    /// read and the send is still overwritten. A change that leaves the
    /// template as it is sends nothing.
    ///
    /// --file replaces the whole template, versions included, so a version
    /// left out of it is removed. A file with no versions is refused by the
    /// CLI, since Agent Stream would save it but could not render it. It must
    /// hold the `updated_at` the template has now, so start it from `prompts
    /// get --reveal`; a copy read before another save is refused, and so is
    /// one whose messages are hidden. The other fields Agent Stream sets, `created_at` and `tenant_id`, are replaced with the
    /// stored ones, with a note for each that differed. When someone else
    /// saved the template meanwhile, run a flag change again; for --file,
    /// start again from a fresh `prompts get --reveal`.
    ///
    /// Table output lists each changed field; --output json prints the
    /// template Agent Stream answered the save with. --dry-run shows the
    /// changes, or with --output json the changes and the whole new template,
    /// and saves nothing. --output json hides each version's messages, with a
    /// note on standard error, as `prompts get` does, so a copy to edit comes
    /// from `prompts get --reveal`, not from that output.
    #[command(after_long_help = UPDATE_EXAMPLES)]
    Update(UpdateArgs),
    /// Delete a prompt template.
    ///
    /// Requests that name the template are refused from then on. A template
    /// with the same id can be created again later.
    ///
    /// The command asks for confirmation first unless you pass --yes. Without
    /// a terminal it refuses before sending anything unless --yes is given.
    #[command(after_long_help = DELETE_EXAMPLES)]
    Delete {
        /// Id of the template (see `fabric agent-stream prompts list`).
        id: String,
        /// Skip the confirmation prompt. Required when running non-interactively.
        #[arg(short, long)]
        yes: bool,
    },
    /// Add a version to a template.
    ///
    /// The version's messages come from --message flags, in order, or from
    /// --file, a JSON object with `messages` and optionally `label` and
    /// `version`. Its number is --version, else the file's `version`, else one
    /// more than the highest version; a number the template already has is
    /// refused, so an existing version is never overwritten.
    ///
    /// Callers that name no version get the default version. --make-default
    /// makes the new version the default. Without it, the default stays as
    /// it is; when the template has no `default_version`, which means callers
    /// get the highest version, the CLI sets `default_version` to the
    /// version they get now, so the new version does not reach them.
    ///
    /// The save works as `prompts update` does, --dry-run included.
    #[command(after_long_help = ADD_VERSION_EXAMPLES)]
    AddVersion(AddVersionArgs),
    /// Set the version callers get when they name no version.
    ///
    /// This is how a template is rolled back: set the default to an earlier
    /// version. It changes what every caller that names no version gets, on
    /// their next request. The save works as `prompts update` does, --dry-run
    /// included.
    #[command(after_long_help = SET_DEFAULT_EXAMPLES)]
    SetDefault(SetDefaultArgs),
    /// Remove a version from a template.
    ///
    /// The version callers get by default can't be removed: the
    /// `default_version`, or the highest version when the template has none.
    /// Set another default first. The last version can't be removed either;
    /// delete the template instead. Agent Stream keeps no copy of a removed
    /// version. The save works as `prompts update` does, --dry-run included.
    ///
    /// The command asks for confirmation first unless you pass --yes or
    /// --dry-run. Without a terminal it refuses before sending anything unless
    /// one of them is given.
    #[command(after_long_help = REMOVE_VERSION_EXAMPLES)]
    RemoveVersion(RemoveVersionArgs),
    /// Show the messages a template gives for some variables, without calling
    /// a model.
    ///
    /// Agent Stream fills each `{{name}}` placeholder from the variables and
    /// returns the messages, with the names of the variables the version
    /// uses. A missing variable is refused, with all the missing names. Table
    /// output prints each message's role and content; --output json prints
    /// Agent Stream's answer. A disabled template can't be rendered.
    #[command(after_long_help = RENDER_EXAMPLES)]
    Render(RenderArgs),
}

/// Examples shown at the bottom of `prompts list --help`.
const LIST_EXAMPLES: &str = r#"Examples:
  List templates:
    fabric agent-stream prompts list

  Print the ids for a script:
    fabric agent-stream prompts list --output json | jq -r '.[].id'"#;

/// Examples shown at the bottom of `prompts get --help`.
const GET_EXAMPLES: &str = r#"Examples:
  Show a template, with its messages hidden:
    fabric agent-stream prompts get support-greeter

  Show its messages too (prints a warning on standard error):
    fabric agent-stream prompts get support-greeter --reveal

  Keep a copy to edit or to restore later, messages included:
    fabric agent-stream prompts get support-greeter --reveal > template.json"#;

/// Examples shown at the bottom of `prompts delete --help`.
const DELETE_EXAMPLES: &str = r#"Examples:
  Keep a copy, messages included, then delete the template after confirming:
    fabric agent-stream prompts get support-greeter --reveal > template.json
    fabric agent-stream prompts delete support-greeter

  Delete without the prompt, for scripts:
    fabric agent-stream prompts delete support-greeter --yes"#;

/// Examples shown at the bottom of `prompts set-default --help`.
const SET_DEFAULT_EXAMPLES: &str = r#"Examples:
  Roll callers back to version 1, after a dry run:
    fabric agent-stream prompts set-default support-greeter 1 --dry-run
    fabric agent-stream prompts set-default support-greeter 1"#;

/// Examples shown at the bottom of `prompts remove-version --help`.
const REMOVE_VERSION_EXAMPLES: &str = r#"Examples:
  Remove version 2, which is not the default, after confirming:
    fabric agent-stream prompts remove-version support-greeter 2

  See what would change, then remove it without the prompt:
    fabric agent-stream prompts remove-version support-greeter 2 --dry-run
    fabric agent-stream prompts remove-version support-greeter 2 --yes"#;

/// Examples shown at the bottom of `prompts create --help`.
const CREATE_EXAMPLES: &str = r#"Examples:
  Create a template from text files, one per message:
    fabric agent-stream prompts create --id support-greeter \
      --name "Support greeter" \
      --message system=system.txt --message user=user.txt

  Check a JSON document without sending it, then create it:
    fabric agent-stream prompts create --file template.json --dry-run
    fabric agent-stream prompts create --file template.json"#;

/// Examples shown at the bottom of `prompts update --help`.
const UPDATE_EXAMPLES: &str = r#"Examples:
  Disable a template:
    fabric agent-stream prompts update support-greeter --status disabled

  Edit the whole document, starting from a copy with its messages:
    fabric agent-stream prompts get support-greeter --reveal > template.json
    fabric agent-stream prompts update support-greeter --file template.json --dry-run
    fabric agent-stream prompts update support-greeter --file template.json"#;

/// Examples shown at the bottom of `prompts add-version --help`.
const ADD_VERSION_EXAMPLES: &str = r#"Examples:
  Add a version from text files, without changing the default:
    fabric agent-stream prompts add-version support-greeter \
      --message system=system-v2.txt --message user=user.txt --label shorter

  Add a version and make it the default, after a dry run:
    fabric agent-stream prompts add-version support-greeter --file v3.json \
      --make-default --dry-run"#;

/// Examples shown at the bottom of `prompts render --help`.
const RENDER_EXAMPLES: &str = r#"Examples:
  Render the default version:
    fabric agent-stream prompts render support-greeter --var product=Widgets

  Render version 2 with variables from a JSON file:
    fabric agent-stream prompts render support-greeter --version 2 \
      --vars-file variables.json"#;

#[derive(Debug, Args)]
#[command(group(ArgGroup::new("source").required(true).args(["file", "id"])))]
pub struct CreateArgs {
    /// Id of the new template, which requests name it by: letters, digits,
    /// `-`, and `_`, up to 128 characters.
    #[arg(long, requires_all = ["name", "message"], conflicts_with = "file")]
    id: Option<String>,
    /// Display name of the template.
    #[arg(long, conflicts_with = "file")]
    name: Option<String>,
    /// What the template is for.
    #[arg(long, conflicts_with = "file")]
    description: Option<String>,
    /// One message of version 1: its role and a text file holding its
    /// content, such as `system=system.txt`. The file is read as UTF-8, and
    /// one line break at its end is dropped. Repeat for each message, in
    /// order.
    #[arg(long, value_name = "ROLE=FILE", conflicts_with = "file")]
    message: Vec<String>,
    /// Label of version 1.
    #[arg(long, conflicts_with = "file")]
    label: Option<String>,
    /// JSON document of the template, or - for standard input. A file copied
    /// from `prompts get --reveal` carries `tenant_id`, `created_at`, and
    /// `updated_at`: drop them. A copy from `prompts get` without --reveal
    /// holds a placeholder in place of the messages and is refused. Agent
    /// Stream sets `created_at` and `updated_at` itself. It
    /// keeps a `tenant_id` from a browser session, so the copy would land in
    /// the original template's tenant, and refuses one from an access token
    /// that names another tenant or belongs to no tenant.
    #[arg(short, long)]
    file: Option<PathBuf>,
    /// Print the template that would be sent, or with --output json the
    /// preview `update --dry-run` prints, and send nothing. Needs no saved
    /// login.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, Args)]
#[command(group(ArgGroup::new("change").required(true).multiple(true).args(["file", "name", "description", "status"])))]
pub struct UpdateArgs {
    /// Id of the template (see `fabric agent-stream prompts list`).
    id: String,
    /// New display name.
    #[arg(long)]
    name: Option<String>,
    /// New description.
    #[arg(long)]
    description: Option<String>,
    /// New status. A disabled template is left out of `prompts list` and
    /// can't be used or rendered. Use `prompts delete` to delete one.
    #[arg(long, value_enum)]
    status: Option<Status>,
    /// Complete template JSON that replaces the stored template, or - for
    /// standard input. Start from a fresh `prompts get --reveal`: a copy
    /// without it holds a placeholder in place of the messages and is
    /// refused.
    #[arg(short, long, conflicts_with_all = ["name", "description", "status"])]
    file: Option<PathBuf>,
    /// Show what would change, and save nothing.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, Args)]
#[command(group(ArgGroup::new("messages").required(true).args(["file", "message"])))]
pub struct AddVersionArgs {
    /// Id of the template (see `fabric agent-stream prompts list`).
    id: String,
    /// One message of the new version: its role and a text file holding its
    /// content, such as `user=user.txt`. The file is read as UTF-8, and one
    /// line break at its end is dropped. Repeat for each message, in order.
    #[arg(long, value_name = "ROLE=FILE")]
    message: Vec<String>,
    /// JSON object of the new version, with `messages` and optionally
    /// `label` and `version`, or - for standard input.
    #[arg(short, long, conflicts_with = "message")]
    file: Option<PathBuf>,
    /// Number of the new version. Defaults to the file's `version`, else one
    /// more than the highest version.
    #[arg(long)]
    version: Option<u32>,
    /// Label of the new version, in place of any label in --file.
    #[arg(long)]
    label: Option<String>,
    /// Make the new version the one callers get when they name no version.
    #[arg(long)]
    make_default: bool,
    /// Show what would change, and save nothing.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, Args)]
pub struct SetDefaultArgs {
    /// Id of the template (see `fabric agent-stream prompts list`).
    id: String,
    /// The version callers get when they name none.
    version: u32,
    /// Show what would change, and save nothing.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, Args)]
pub struct RemoveVersionArgs {
    /// Id of the template (see `fabric agent-stream prompts list`).
    id: String,
    /// The version to remove.
    version: u32,
    /// Show what would change, and save nothing.
    #[arg(long)]
    dry_run: bool,
    /// Skip the confirmation prompt. Required when running non-interactively.
    #[arg(short, long)]
    yes: bool,
}

#[derive(Debug, Args)]
pub struct RenderArgs {
    /// Id of the template (see `fabric agent-stream prompts list`).
    id: String,
    /// Version to render. Defaults to the version callers get when they name
    /// none.
    #[arg(long)]
    version: Option<u32>,
    /// A variable, as `name=value`; the value is used as text. Repeatable,
    /// and given after --vars-file, so it wins over the same name there.
    #[arg(long = "var", value_name = "NAME=VALUE")]
    vars: Vec<String>,
    /// JSON object of variables, or - for standard input. A value that is not
    /// text is filled in as its JSON.
    #[arg(long)]
    vars_file: Option<PathBuf>,
}

/// Runs one `prompts` command. `connect` gives the client of the Agent Stream
/// to talk to, and is only called for a command that sends something, so
/// `create --dry-run` needs no saved login. A `delete`, or a `remove-version`
/// without --dry-run, asks at the terminal first unless --yes is given, and is
/// refused before anything is sent when there is no terminal to ask at.
pub async fn run(
    command: PromptCommand,
    output: Output,
    connect: impl AsyncFnOnce() -> Result<GatewayClient>,
) -> Result<()> {
    match &command {
        PromptCommand::Delete { id, yes } => refuse_without_terminal("delete", id, *yes)?,
        PromptCommand::RemoveVersion(args) => {
            refuse_without_terminal(&remove_verb(args.version), &args.id, args.yes || args.dry_run)?;
        }
        _ => {}
    }
    run_with(command, output, connect, &mut AtTheTerminal).await
}

/// [`run`], with the confirmation of a `delete` or `remove-version` answered by `prompter`.
async fn run_with(
    command: PromptCommand,
    output: Output,
    connect: impl AsyncFnOnce() -> Result<GatewayClient>,
    prompter: &mut impl Prompter,
) -> Result<()> {
    // Read before anything is sent, so a copy of a hidden `prompts get` is
    // refused before the token is.
    let document = match &command {
        PromptCommand::Create(CreateArgs { file: Some(file), .. }) => Some(read_document(file, None)?),
        PromptCommand::Update(UpdateArgs { file: Some(file), id, .. })
        | PromptCommand::AddVersion(AddVersionArgs { file: Some(file), id, .. }) => {
            Some(read_document(file, Some(id.as_str()))?)
        }
        _ => None,
    };
    let command = match command {
        PromptCommand::Create(args) if args.dry_run => {
            let template = create_body(args, document)?;
            println!("{}", preview_create(&template, output)?);
            if let Output::Table = output {
                eprintln!("Dry run: nothing was sent.");
            }
            return Ok(());
        }
        command => command,
    };
    let client = connect().await?;
    match command {
        PromptCommand::List => {
            let templates = client
                .request(Method::GET, PROMPTS.path, None)
                .await?;
            let shown = match output {
                Output::Table => list_rows(&templates)?,
                Output::Json => without_messages(&templates)?,
            };
            print_list(&shown, output, &tables::AGENT_STREAM_PROMPTS, Scope::All)
        }
        PromptCommand::Get { id, reveal } => {
            let mut template = PROMPTS
                .read(&client, &id)
                .await?;
            shown_template(&mut template, reveal);
            println!("{}", pretty_json_for_terminal(&template)?);
            Ok(())
        }
        PromptCommand::Create(args) => {
            let template = create_body(args, document)?;
            let id = text_field(&template, "id").to_owned();
            let answer = client
                .request(Method::POST, PROMPTS.path, Some(template))
                .await
                .map_err(|error| records::unanswered_write(error, || records::lost_save_advice(PROMPTS, &id)))?;
            let answer = match output {
                Output::Json => PROMPTS.shown(&answer, &id),
                Output::Table => answer,
            };
            print_outcome(&answer, output, &confirmation_line("Created", "prompt template", &id))
        }
        PromptCommand::Update(args) => {
            let before = PROMPTS
                .read(&client, &args.id)
                .await?;
            let after = updated(&before, &args, document)?;
            let retry = Retry::for_file(args.file.is_some());
            save(&client, &args.id, &before, after, args.dry_run, retry, output).await
        }
        PromptCommand::Delete { id, yes } => {
            let path = PROMPTS.record_path(&id)?;
            let question = async { format!("Delete prompt template {}?", describe_target(&client, &path, &id).await) };
            let aborted = format!("Aborted. Prompt template '{}' was not deleted.", sanitize_whole(&id));
            if !ask_first(prompter, yes, "delete", &id, question, &aborted).await? {
                return Ok(());
            }
            let answer = client
                .request(Method::DELETE, &path, None)
                .await?;
            print_outcome(&answer, output, &confirmation_line("Deleted", "prompt template", &id))
        }
        PromptCommand::AddVersion(args) => {
            let version = new_version(&args, document)?;
            let before = PROMPTS
                .read(&client, &args.id)
                .await?;
            let after = with_version(&before, version, args.make_default)?;
            save(&client, &args.id, &before, after, args.dry_run, Retry::RunAgain, output).await
        }
        PromptCommand::SetDefault(args) => {
            let before = PROMPTS
                .read(&client, &args.id)
                .await?;
            let after = with_default(&before, args.version)?;
            save(&client, &args.id, &before, after, args.dry_run, Retry::RunAgain, output).await
        }
        PromptCommand::RemoveVersion(args) => {
            let before = PROMPTS
                .read(&client, &args.id)
                .await?;
            let after = without_version(&before, args.version)?;
            // Checked here too, before the question, so a template Agent
            // Stream would refuse is refused without asking.
            check_template(&after, Some(&before))?;
            let question = async {
                format!(
                    "Remove version {} of prompt template {}? Agent Stream keeps no copy of it.",
                    args.version,
                    records::named_target(&client, &before, &args.id)
                )
            };
            let aborted = format!(
                "Aborted. Version {} of prompt template '{}' was not removed.",
                args.version,
                sanitize_whole(&args.id)
            );
            let skip = args.yes || args.dry_run;
            if !ask_first(prompter, skip, &remove_verb(args.version), &args.id, question, &aborted).await? {
                return Ok(());
            }
            save(&client, &args.id, &before, after, args.dry_run, Retry::RunAgain, output).await
        }
        PromptCommand::Render(args) => render(&client, args, output).await,
    }
}

/// How a refusal of `remove-version` names the action, before the template id.
fn remove_verb(version: u32) -> String {
    format!("remove version {version} of")
}

/// What `prompts get` shows of `template`: each version's messages replaced
/// with [`MASKED_VALUE`], or with `reveal` the whole template, with a warning
/// on standard error when it has messages to show.
fn shown_template(
    template: &mut Value,
    reveal: bool,
) {
    if reveal {
        if prompt_content::count(template, Item::PromptTemplate) > 0 {
            eprintln!("{TEMPLATE_REVEAL_WARNING}");
        }
    } else {
        prompt_content::mask(template, Item::PromptTemplate, MASKED_VALUE);
    }
}

/// The JSON document of a --file argument for the template `id`, or `None`
/// for `create`, whose template has no id yet. [`read_json`] refuses one
/// that still holds [`MASKED_VALUE`], as `agent-stream api` refuses a masked
/// secret; the refusal here names the field that holds it, and says it
/// stands for the messages when it sits in `messages`, where `prompts get`
/// puts it.
fn read_document(
    file: &Path,
    id: Option<&str>,
) -> Result<Value> {
    read_json(file).map_err(|error| {
        let Some(segments) = masked_placeholder_segments(&error) else {
            return error;
        };
        hidden_copy_refusal(segments, id)
    })
}

/// The refusal of a --file document holding [`MASKED_VALUE`] at the object
/// keys `segments`, for the template `id`, or `<id>` when it has none yet.
fn hidden_copy_refusal(
    segments: &[String],
    id: Option<&str>,
) -> anyhow::Error {
    let get_reveal =
        format!("fabric agent-stream prompts get {} --reveal", id.map_or_else(|| "<id>".to_owned(), sanitize_whole));
    let field = if segments.is_empty() {
        "as the whole document".to_owned()
    } else {
        format!("at `{}`", segments.join("."))
    };
    if segments
        .iter()
        .any(|segment| segment == "messages")
    {
        anyhow!(
            "the --file document still holds the placeholder {MASKED_VALUE} {field}, which `prompts get` shows in \
             place of the messages, and saving it would replace them with that text; read the template with \
             `{get_reveal}` and use that copy. Neither the token nor the template was sent"
        )
    } else {
        anyhow!(
            "the --file document holds the placeholder {MASKED_VALUE} {field}, and saving it would store that text \
             there; put the real value in its place, or start again from a copy read with `{get_reveal}`. Neither \
             the token nor the template was sent"
        )
    }
}

/// The template `prompts create` sends: the --file `document`, or one built
/// from the flags, checked as Agent Stream would check it.
fn create_body(
    args: CreateArgs,
    document: Option<Value>,
) -> Result<Value> {
    let template = match document {
        Some(document) => document,
        None => {
            let (Some(id), Some(name)) = (args.id, args.name) else {
                bail!("--id and --name are required unless --file is given");
            };
            let mut version = json!({ "version": 1, "messages": messages_from_files(&args.message)? });
            if let Some(label) = args.label {
                version["label"] = Value::String(label);
            }
            let mut template = json!({ "id": id, "name": name, "versions": [version], "default_version": 1 });
            if let Some(description) = args.description {
                template["description"] = Value::String(description);
            }
            template
        }
    };
    check_template(&template, None)?;
    Ok(template)
}

/// The --output json, or table output, of `create --dry-run`: the template,
/// with each version's messages hidden as [`Kind::shown`] hides them.
fn preview_create(
    template: &Value,
    output: Output,
) -> Result<String> {
    let shown = PROMPTS.shown(template, text_field(template, "id"));
    match output {
        Output::Table => pretty_json_for_terminal(&shown),
        Output::Json => records::preview(&listed_changes(&template_changes(&json!({}), template)), &shown, output),
    }
}

/// The messages of `--message ROLE=FILE` flags, in order, each file read as
/// UTF-8 text with one line break at its end dropped.
fn messages_from_files(flags: &[String]) -> Result<Vec<Value>> {
    flags
        .iter()
        .map(|flag| {
            let (role, file) = flag
                .split_once('=')
                .filter(|(role, file)| !role.trim().is_empty() && !file.is_empty())
                .with_context(|| format!("--message '{}' must be ROLE=FILE", sanitize_for_terminal(flag)))?;
            let content = read_text(Path::new(file))?;
            Ok(json!({ "role": role.trim(), "content": content }))
        })
        .collect()
}

/// The text of `path`, with one line break at its end dropped, since editors
/// add one the author did not mean as part of the prompt.
fn read_text(path: &Path) -> Result<String> {
    let mut text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    if text.ends_with('\n') {
        text.pop();
        if text.ends_with('\r') {
            text.pop();
        }
    }
    Ok(text)
}

/// The template `prompts update` would save: `before` with the flags applied,
/// or the --file `document` with the fields Agent Stream keeps put back.
fn updated(
    before: &Value,
    args: &UpdateArgs,
    document: Option<Value>,
) -> Result<Value> {
    if let Some(document) = document {
        return records::replacement(PROMPTS, document, before, &args.id);
    }
    let mut after = before.clone();
    if let Some(name) = &args.name {
        after["name"] = Value::String(name.clone());
    }
    if let Some(description) = &args.description {
        after["description"] = Value::String(description.clone());
    }
    if let Some(status) = args.status {
        after["status"] = Value::String(status.as_str().to_owned());
    }
    Ok(after)
}

/// The version `add-version` adds, from --message flags or the --file
/// `document`, with --version and --label applied. Its number is left out
/// when neither the flag nor the file gives one.
fn new_version(
    args: &AddVersionArgs,
    document: Option<Value>,
) -> Result<Map<String, Value>> {
    let mut version = match document {
        Some(document) => match document {
            Value::Object(version) => version,
            _ => bail!("the --file document must be a JSON object with `messages`"),
        },
        None => {
            let mut version = Map::new();
            version.insert("messages".to_owned(), Value::Array(messages_from_files(&args.message)?));
            version
        }
    };
    if let Some(number) = args.version {
        version.insert("version".to_owned(), json!(number));
    }
    if let Some(label) = &args.label {
        version.insert("label".to_owned(), Value::String(label.clone()));
    }
    Ok(version)
}

/// `before` with `version` added, numbered one more than the highest version
/// when it has no number. A number already in use is refused. The default
/// version moves to the new one with `make_default`; otherwise, a template
/// with no `default_version` gets the one callers get now, so they keep it.
fn with_version(
    before: &Value,
    mut version: Map<String, Value>,
    make_default: bool,
) -> Result<Value> {
    let numbers = version_numbers(before)?;
    let number = match version.get("version") {
        None => {
            let next = numbers
                .last()
                .map_or(Some(1), |highest| highest.checked_add(1))
                .context("the template's highest version number has no next number")?;
            version.insert("version".to_owned(), json!(next));
            next
        }
        Some(value) => as_version_number(value).context("the new version's `version` must be a whole number")?,
    };
    if numbers.contains(&number) {
        bail!("template already has version {number}; give another --version, or leave it out to use the next number");
    }
    let current_default = effective_default(before)?;
    let mut after = before.clone();
    let versions = after
        .as_object_mut()
        .context("the template is not a JSON object")?
        .entry("versions")
        .or_insert_with(|| Value::Array(Vec::new()));
    versions
        .as_array_mut()
        .context("the template's `versions` is not a list")?
        .push(Value::Object(version));
    if make_default {
        after["default_version"] = json!(number);
    } else if before
        .get("default_version")
        .is_none_or(Value::is_null)
        && let Some(current) = current_default
    {
        eprintln!(
            "note: the template has no default_version, so callers get its highest version; this change sets \
             default_version to {current} so they keep it. Use --make-default to give them version {number}."
        );
        after["default_version"] = json!(current);
    }
    Ok(after)
}

/// `before` with `default_version` set to `number`, which must be a version
/// it has.
fn with_default(
    before: &Value,
    number: u32,
) -> Result<Value> {
    if !version_numbers(before)?.contains(&number) {
        bail!("template has no version {number}");
    }
    let mut after = before.clone();
    after["default_version"] = json!(number);
    Ok(after)
}

/// `before` without version `number`. Refused for a version it lacks, the
/// version callers get by default, and its last version.
fn without_version(
    before: &Value,
    number: u32,
) -> Result<Value> {
    let numbers = version_numbers(before)?;
    if !numbers.contains(&number) {
        bail!("template has no version {number}");
    }
    if numbers.len() == 1 {
        bail!("version {number} is the template's last version; delete the template instead");
    }
    if effective_default(before)? == Some(number) {
        bail!(
            "version {number} is the one callers get when they name no version; set another with `prompts \
             set-default` first"
        );
    }
    let mut after = before.clone();
    if let Some(versions) = after
        .get_mut("versions")
        .and_then(Value::as_array_mut)
    {
        versions.retain(|version| {
            version
                .get("version")
                .and_then(as_version_number)
                != Some(number)
        });
    }
    Ok(after)
}

/// The version numbers of `template`, in order. A version without a whole
/// number is refused.
fn version_numbers(template: &Value) -> Result<Vec<u32>> {
    let mut numbers = versions_of(template)
        .iter()
        .map(|version| {
            version
                .get("version")
                .and_then(as_version_number)
                .context("a version of the template has no whole-number `version`")
        })
        .collect::<Result<Vec<u32>>>()?;
    numbers.sort_unstable();
    Ok(numbers)
}

/// The version a caller that names none gets: `default_version`, else the
/// highest version, as Agent Stream picks it.
fn effective_default(template: &Value) -> Result<Option<u32>> {
    match template
        .get("default_version")
        .filter(|value| !value.is_null())
    {
        Some(value) => as_version_number(value)
            .map(Some)
            .context("the template's `default_version` is not a whole number"),
        None => Ok(version_numbers(template)?
            .last()
            .copied()),
    }
}

fn versions_of(template: &Value) -> &[Value] {
    template
        .get("versions")
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn as_version_number(value: &Value) -> Option<u32> {
    value
        .as_u64()
        .and_then(|number| u32::try_from(number).ok())
}

/// Refuses a template Agent Stream would refuse, would save without a field
/// it does not know, or would save but could not render: Agent Stream drops
/// an unknown field without an error, so a mistyped name would be lost, and
/// accepts a template with no versions. A `stored` template means an
/// existing one is being changed. A field name the `stored`
/// template already has counts as known too, at the same level, for a field
/// a newer Agent Stream added.
fn check_template(
    template: &Value,
    stored: Option<&Value>,
) -> Result<()> {
    let Some(fields) = template.as_object() else {
        bail!("a prompt template must be a JSON object");
    };
    let stored_versions = stored.map_or(&[][..], versions_of);
    let stored_messages: Vec<&Value> = stored_versions
        .iter()
        .flat_map(|version| {
            version
                .get("messages")
                .and_then(Value::as_array)
                .map_or(&[][..], Vec::as_slice)
        })
        .collect();
    let template_known = known_names(&PROMPT_FIELDS, stored.into_iter());
    let version_known = known_names(&VERSION_FIELDS, stored_versions.iter());
    let message_known = known_names(&MESSAGE_FIELDS, stored_messages.into_iter());
    check_fields(fields, &template_known, "the template")?;
    match fields.get("id") {
        Some(Value::String(id)) => records::check_id(PROMPTS, id)?,
        _ => bail!("the template needs an `id`"),
    }
    if text_field(template, "name")
        .trim()
        .is_empty()
    {
        bail!("the template needs a `name` that is not blank");
    }
    match fields
        .get("status")
        .filter(|value| !value.is_null())
    {
        None => {}
        Some(Value::String(status)) if status == "enabled" || status == "disabled" => {}
        Some(Value::String(status)) if status == "deleted" => match stored {
            Some(_) => bail!("a template can't be saved as deleted; use `fabric agent-stream prompts delete`"),
            None => bail!("a template can't be created as deleted; its `status` must be \"enabled\" or \"disabled\""),
        },
        Some(other) => bail!(
            "the template's `status` must be \"enabled\" or \"disabled\", not {}",
            sanitize_for_terminal(&other.to_string())
        ),
    }
    if fields
        .get("versions")
        .is_some_and(|versions| !versions.is_array())
    {
        bail!("the template's `versions` must be a list");
    }
    if versions_of(template).is_empty() {
        // Agent Stream saves a template with no versions but can't render
        // it, so the CLI adds this rule of its own.
        let rule = "the template needs at least one version: Agent Stream would save it with none, but could not \
                    render it";
        match stored {
            Some(_) => {
                bail!("{rule}; to remove every version, delete the template with `fabric agent-stream prompts delete`")
            }
            None => bail!("{rule}"),
        }
    }
    let mut seen = BTreeSet::new();
    for version in versions_of(template) {
        let Some(version_fields) = version.as_object() else {
            bail!("each version must be a JSON object");
        };
        let number = version
            .get("version")
            .and_then(as_version_number)
            .context("each version needs a whole-number `version`")?;
        check_fields(version_fields, &version_known, &format!("version {number}"))?;
        if !seen.insert(number) {
            bail!("the template has two versions numbered {number}");
        }
        let messages = version
            .get("messages")
            .and_then(Value::as_array)
            .filter(|messages| !messages.is_empty())
            .with_context(|| format!("version {number} needs at least one message"))?;
        for message in messages {
            let Some(message_fields) = message.as_object() else {
                bail!("each message of version {number} must be a JSON object");
            };
            check_fields(message_fields, &message_known, &format!("a message of version {number}"))?;
            if text_field(message, "role")
                .trim()
                .is_empty()
            {
                bail!("each message of version {number} needs a `role` that is not blank");
            }
            if !message
                .get("content")
                .is_some_and(Value::is_string)
            {
                bail!("each message of version {number} needs a text `content`");
            }
        }
        if version
            .get("label")
            .is_some_and(|label| !label.is_string() && !label.is_null())
        {
            bail!("the label of version {number} must be text");
        }
    }
    if let Some(default) = fields
        .get("default_version")
        .filter(|value| !value.is_null())
    {
        let number = as_version_number(default).context("the template's `default_version` must be a whole number")?;
        if !seen.contains(&number) {
            bail!("the template's default_version {number} is not one of its versions");
        }
    }
    Ok(())
}

/// Saves `after` in place of the template `before`, read as `id`: checks it
/// as Agent Stream would, then saves it through [`records::save_listed`] with
/// its changes listed by [`listed_changes`].
async fn save(
    client: &GatewayClient,
    id: &str,
    before: &Value,
    after: Value,
    dry_run: bool,
    retry: Retry,
    output: Output,
) -> Result<()> {
    check_template(&after, Some(before))?;
    let changes = listed_changes(&template_changes(before, &after));
    if let Some(text) =
        records::save_listed(client, PROMPTS, id, before, after, &changes, dry_run, retry, output).await?
    {
        println!("{text}");
    }
    Ok(())
}

/// One change to a template: a field outside `versions`, or one version
/// added, removed, or changed.
#[derive(Debug, PartialEq)]
enum TemplateChange {
    Field(surface_validate::Change),
    VersionAdded(u32),
    VersionRemoved(u32),
    VersionChanged(u32),
}

/// What differs between `before` and `after`: each field outside `versions`,
/// and each version by number, so a change never prints a version's messages.
fn template_changes(
    before: &Value,
    after: &Value,
) -> Vec<TemplateChange> {
    let without_versions = |template: &Value| {
        let mut copy = template.clone();
        if let Some(fields) = copy.as_object_mut() {
            fields.remove("versions");
        }
        copy
    };
    let mut changes: Vec<TemplateChange> =
        surface_validate::changes(&without_versions(before), &without_versions(after))
            .into_iter()
            .map(TemplateChange::Field)
            .collect();
    let by_number = |template: &Value| {
        versions_of(template)
            .iter()
            .filter_map(|version| {
                version
                    .get("version")
                    .and_then(as_version_number)
                    .map(|number| (number, version.clone()))
            })
            .collect::<std::collections::BTreeMap<u32, Value>>()
    };
    let (old, new) = (by_number(before), by_number(after));
    for (number, version) in &old {
        match new.get(number) {
            None => changes.push(TemplateChange::VersionRemoved(*number)),
            Some(other) if other != version => changes.push(TemplateChange::VersionChanged(*number)),
            Some(_) => {}
        }
    }
    for number in new.keys() {
        if !old.contains_key(number) {
            changes.push(TemplateChange::VersionAdded(*number));
        }
    }
    changes
}

/// The changes of a template as [`records`] lists them: a field outside
/// `versions` as `records` lists any field, and a version by its number, as
/// `  versions: added version 2` and `{"version": 2, "change": "added"}`, so
/// neither a table nor --output json ever prints a version's messages.
fn listed_changes(changes: &[TemplateChange]) -> records::Changes {
    let mut listed = records::Changes::default();
    for change in changes {
        let (number, what) = match change {
            TemplateChange::Field(field) => {
                let one = records::Changes::of_fields(std::slice::from_ref(field));
                listed.extend(one);
                continue;
            }
            TemplateChange::VersionAdded(number) => (number, "added"),
            TemplateChange::VersionRemoved(number) => (number, "removed"),
            TemplateChange::VersionChanged(number) => (number, "changed"),
        };
        listed.push(format!("  versions: {what} version {number}"), json!({ "version": number, "change": what }));
    }
    listed
}

/// One line per change, as table output lists them.
#[cfg(test)]
fn change_lines(changes: &[TemplateChange]) -> Vec<String> {
    listed_changes(changes)
        .lines()
        .to_vec()
}

/// The rows of `prompts list` in table output: each template's own fields
/// with `version_numbers`, such as `1, 2`, in place of its versions, so never
/// its messages.
fn list_rows(templates: &Value) -> Result<Value> {
    let rows = listed(PROMPTS, templates)?
        .iter()
        .map(|template| {
            let numbers: Vec<String> = versions_of(template)
                .iter()
                .filter_map(|version| version.get("version"))
                .map(Value::to_string)
                .collect();
            let mut row = Map::new();
            for field in ["id", "name", "status", "default_version", "updated_at"] {
                if let Some(value) = template.get(field) {
                    row.insert(field.to_owned(), value.clone());
                }
            }
            row.insert("version_numbers".to_owned(), Value::String(numbers.join(", ")));
            Value::Object(row)
        })
        .collect();
    Ok(Value::Array(rows))
}

/// The --output json of `prompts list`: each template as Agent Stream sent
/// it, with the `messages` of every version left out.
fn without_messages(templates: &Value) -> Result<Value> {
    let templates = listed(PROMPTS, templates)?
        .iter()
        .map(|template| {
            let mut template = template.clone();
            if let Some(versions) = template
                .get_mut("versions")
                .and_then(Value::as_array_mut)
            {
                for version in versions {
                    if let Some(version) = version.as_object_mut() {
                        version.remove("messages");
                    }
                }
            }
            template
        })
        .collect();
    Ok(Value::Array(templates))
}

/// `prompts render`: the messages Agent Stream makes of the template for the
/// variables given.
async fn render(
    client: &GatewayClient,
    args: RenderArgs,
    output: Output,
) -> Result<()> {
    let mut variables = match &args.vars_file {
        Some(file) => match read_json(file)? {
            Value::Object(variables) => variables,
            _ => bail!("--vars-file must hold a JSON object of variables"),
        },
        None => Map::new(),
    };
    for flag in &args.vars {
        let (name, value) = flag
            .split_once('=')
            .filter(|(name, _)| !name.trim().is_empty())
            .with_context(|| format!("--var '{}' must be NAME=VALUE", sanitize_for_terminal(flag)))?;
        variables.insert(name.trim().to_owned(), Value::String(value.to_owned()));
    }
    let mut body = json!({ "variables": variables });
    if let Some(version) = args.version {
        body["version"] = json!(version);
    }
    let path = format!("{}/render", PROMPTS.record_path(&args.id)?);
    let answer = client
        .request(Method::POST, &path, Some(body))
        .await?;
    match output {
        Output::Json => println!("{}", pretty_json_for_terminal(&answer)?),
        Output::Table => {
            let messages = answer
                .get("messages")
                .and_then(Value::as_array)
                .context("Agent Stream did not answer with rendered messages")?;
            let shown: Vec<String> = messages
                .iter()
                .map(|message| {
                    format!(
                        "[{}]\n{}",
                        sanitize_for_terminal(text_field(message, "role")),
                        sanitize_multiline(text_field(message, "content"))
                    )
                })
                .collect();
            println!("{}", shown.join("\n\n"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::{
        super::test_support::{
            Route, ScriptedPrompter, TEST_ACCESS_TOKEN as ACCESS_TOKEN, UnusedKeyring, json_file, request_body,
            run_stream, saved_login, scripted_agent_stream, sends_bearer, start_lines, stream_args, test_client,
        },
        *,
    };
    use crate::config::Config;

    /// A stored template with versions 1 and 2, the default 1.
    const STORED: &str = r#"{"id":"greeter","name":"Greeter","status":"enabled","default_version":1,
        "versions":[{"version":1,"messages":[{"role":"system","content":"Be kind to {{name}}"}]},
                    {"version":2,"label":"short","messages":[{"role":"system","content":"Hi {{name}}"}]}],
        "created_at":"2026-11-01T00:00:00Z","updated_at":"2026-11-02T00:00:00Z"}"#;

    /// The same template, saved again by someone else.
    const STORED_LATER: &str = r#"{"id":"greeter","name":"Greeter","status":"enabled","default_version":1,
        "versions":[{"version":1,"messages":[{"role":"system","content":"Be kind to {{name}}"}]},
                    {"version":2,"label":"short","messages":[{"role":"system","content":"Hi {{name}}"}]}],
        "created_at":"2026-11-01T00:00:00Z","updated_at":"2026-11-03T00:00:00Z"}"#;

    /// A stored template with no `default_version`, so callers get version 2.
    const STORED_NO_DEFAULT: &str = r#"{"id":"greeter","name":"Greeter","status":"enabled",
        "versions":[{"version":1,"messages":[{"role":"system","content":"a"}]},
                    {"version":2,"messages":[{"role":"system","content":"b"}]}],
        "updated_at":"2026-11-02T00:00:00Z"}"#;

    const GET_STORED: Route = ("GET /api/v1/prompts/greeter", "HTTP/1.1 200 OK", STORED);
    const PUT_OK: Route = ("PUT /api/v1/prompts/greeter", "HTTP/1.1 200 OK", STORED);

    /// Runs `fabric agent-stream <words>` with a saved access token against
    /// an Agent Stream answering `routes`, and returns the result and the
    /// requests it got.
    async fn run_prompts(
        words: &[&str],
        routes: Vec<Route>,
    ) -> (Result<()>, Arc<Mutex<Vec<String>>>) {
        let (host, requests) = scripted_agent_stream(routes).await;
        let (saved, credentials) = saved_login(&host, ACCESS_TOKEN);
        let result = run_stream(words, saved, &credentials).await;
        (result, requests)
    }

    /// The JSON body of the recorded request at `index`.
    fn body_of(
        requests: &Arc<Mutex<Vec<String>>>,
        index: usize,
    ) -> Value {
        let recorded = requests.lock().unwrap();
        serde_json::from_str(request_body(&recorded[index])).unwrap_or_else(|error| panic!("{error}"))
    }

    fn error_text(result: Result<()>) -> String {
        match result {
            Err(error) => format!("{error:#}"),
            Ok(()) => panic!("expected the command to fail"),
        }
    }

    #[tokio::test]
    async fn list_sends_the_token_to_the_prompts_route() {
        let list = r#"[]"#;
        let (result, requests) =
            run_prompts(&["prompts", "list"], vec![("GET /api/v1/prompts", "HTTP/1.1 200 OK", list)]).await;
        result.unwrap();
        assert_eq!(start_lines(&requests), ["GET /api/v1/prompts HTTP/1.1"]);
        assert!(sends_bearer(&requests.lock().unwrap()[0], ACCESS_TOKEN));
    }

    #[test]
    fn list_rows_keep_metadata_and_version_numbers_but_never_messages() {
        let stored: Value = serde_json::from_str(STORED).unwrap();
        let rows = list_rows(&json!([stored])).unwrap();
        assert_eq!(
            rows,
            json!([{"id":"greeter","name":"Greeter","status":"enabled","default_version":1,
                    "updated_at":"2026-11-02T00:00:00Z","version_numbers":"1, 2"}])
        );
        assert!(
            !rows
                .to_string()
                .contains("Be kind")
        );
    }

    #[test]
    fn list_json_keeps_each_template_but_leaves_out_messages_and_a_non_list_is_refused() {
        let stored: Value = serde_json::from_str(STORED).unwrap();
        let shown = without_messages(&json!([stored])).unwrap();
        assert_eq!(shown[0]["versions"], json!([{"version":1},{"version":2,"label":"short"}]));
        assert_eq!(shown[0]["updated_at"], json!("2026-11-02T00:00:00Z"));
        assert!(
            !shown
                .to_string()
                .contains("Be kind")
        );
        assert!(without_messages(&json!({"error":"x"})).is_err());
        assert!(list_rows(&json!({"error":"x"})).is_err());
    }

    #[tokio::test]
    async fn a_field_a_newer_agent_stream_returns_does_not_block_a_save() {
        let newer = r#"{"id":"greeter","name":"Greeter","owner":"u-1","default_version":1,
            "versions":[{"version":1,"hash":"abc","messages":[{"role":"system","content":"a","cache":true}]},
                        {"version":2,"messages":[{"role":"system","content":"b"}]}],
            "updated_at":"2026-11-02T00:00:00Z"}"#;
        let (result, requests) = run_prompts(
            &["prompts", "set-default", "greeter", "2"],
            vec![("GET /api/v1/prompts/greeter", "HTTP/1.1 200 OK", newer), PUT_OK],
        )
        .await;
        result.unwrap();
        assert_eq!(body_of(&requests, 2)["owner"], json!("u-1"));
    }

    #[test]
    fn a_null_id_or_updated_at_in_an_update_file_counts_as_absent() {
        let before = json!({"id":"greeter","name":"G","versions":[]});
        let after =
            records::replacement(PROMPTS, json!({"id":null,"name":"New","updated_at":null}), &before, "greeter")
                .unwrap();
        assert_eq!(after["id"], json!("greeter"));
        assert_eq!(after["name"], json!("New"));
    }

    #[tokio::test]
    async fn create_from_message_files_sends_version_1_as_the_default_without_the_trailing_line_break() {
        let system = json_file("You greet {{name}}.\n");
        let user = json_file("Hello\r\n");
        let message_system = format!("system={}", system.path().display());
        let message_user = format!("user={}", user.path().display());
        let (result, requests) = run_prompts(
            &[
                "prompts",
                "create",
                "--id",
                "greeter",
                "--name",
                "Greeter",
                "--message",
                &message_system,
                "--message",
                &message_user,
                "--label",
                "first",
            ],
            vec![("POST /api/v1/prompts", "HTTP/1.1 200 OK", STORED)],
        )
        .await;
        result.unwrap();
        assert_eq!(start_lines(&requests), ["POST /api/v1/prompts HTTP/1.1"]);
        assert_eq!(
            body_of(&requests, 0),
            json!({"id":"greeter","name":"Greeter","default_version":1,"versions":[{"version":1,"label":"first",
                   "messages":[{"role":"system","content":"You greet {{name}}."},{"role":"user","content":"Hello"}]}]})
        );
    }

    #[tokio::test]
    async fn create_from_a_file_sends_the_document_as_it_is() {
        let file = json_file(
            r#"{"id":"greeter","name":"Greeter","versions":[{"version":3,"messages":[{"role":"user","content":"x"}]}]}"#,
        );
        let (result, requests) = run_prompts(
            &["prompts", "create", "--file", file.path().to_str().unwrap()],
            vec![("POST /api/v1/prompts", "HTTP/1.1 200 OK", STORED)],
        )
        .await;
        result.unwrap();
        assert_eq!(
            body_of(&requests, 0),
            json!({"id":"greeter","name":"Greeter","versions":[{"version":3,"messages":[{"role":"user","content":"x"}]}]})
        );
    }

    #[tokio::test]
    async fn create_dry_run_needs_no_login_and_sends_nothing() {
        let file = json_file(
            r#"{"id":"greeter","name":"Greeter","versions":[{"version":1,"messages":[{"role":"user","content":"x"}]}]}"#,
        );
        let dir = tempfile::tempdir().unwrap();
        super::super::dispatch_with(
            super::super::test_support::stream_args(&[
                "prompts",
                "create",
                "--file",
                file.path().to_str().unwrap(),
                "--dry-run",
            ]),
            Config::default(),
            &UnusedKeyring,
            &dir.path()
                .join("agent-stream.toml"),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn create_refuses_a_template_agent_stream_would_refuse_or_silently_change_before_sending() {
        let cases = [
            (r#"{"id":"greeter","name":"Greeter","defualt_version":1}"#, "'defualt_version'"),
            (r#"{"id":"bad id","name":"Greeter"}"#, "template id 'bad id'"),
            (r#"{"id":"greeter","name":"  "}"#, "`name` that is not blank"),
            (
                r#"{"id":"greeter","name":"G","default_version":2,"versions":[{"version":1,"messages":[{"role":"user","content":"x"}]}]}"#,
                "default_version 2",
            ),
            (r#"{"id":"greeter","name":"G","versions":[{"version":1,"messages":[]}]}"#, "at least one message"),
            (
                r#"{"id":"greeter","name":"G","versions":[{"version":1,"messages":[{"role":" ","content":"x"}]}]}"#,
                "`role`",
            ),
            (
                r#"{"id":"greeter","name":"G","versions":[{"version":1,"messages":[{"role":"user","content":"x"}]},{"version":1,"messages":[{"role":"user","content":"y"}]}]}"#,
                "two versions numbered 1",
            ),
            (
                r#"{"id":"greeter","name":"G","versions":[{"version":1,"messages":[{"role":"user","content":"x","name":"n"}]}]}"#,
                "'name'",
            ),
            (r#"{"id":"greeter","name":"G","status":"deleted"}"#, "can't be created as deleted"),
            (r#"{"id":"greeter","name":"G"}"#, "needs at least one version"),
            (r#"{"id":"greeter","name":"G","versions":[]}"#, "needs at least one version"),
        ];
        for (document, expected) in cases {
            let file = json_file(document);
            let (result, requests) =
                run_prompts(&["prompts", "create", "--file", file.path().to_str().unwrap()], vec![]).await;
            let text = error_text(result);
            assert!(text.contains(expected), "{document}: {text}");
            assert!(!text.contains("prompts delete"), "a new template has nothing to delete: {text}");
            assert!(start_lines(&requests).is_empty(), "{document}");
        }
    }

    #[tokio::test]
    async fn create_with_no_versions_says_the_rule_is_the_clis_own() {
        let file = json_file(r#"{"id":"greeter","name":"G","versions":[]}"#);
        let (result, _) = run_prompts(&["prompts", "create", "--file", file.path().to_str().unwrap()], vec![]).await;
        assert_eq!(
            error_text(result),
            "the template needs at least one version: Agent Stream would save it with none, but could not render it"
        );
    }

    #[tokio::test]
    async fn create_shows_agent_stream_plain_text_refusal() {
        let file = json_file(
            r#"{"id":"greeter","name":"Greeter","versions":[{"version":1,"messages":[{"role":"user","content":"x"}]}]}"#,
        );
        let (result, _) = run_prompts(
            &["prompts", "create", "--file", file.path().to_str().unwrap()],
            vec![("POST /api/v1/prompts", "HTTP/1.1 409 Conflict", "A prompt with id 'greeter' already exists")],
        )
        .await;
        let text = error_text(result);
        assert!(text.contains("A prompt with id 'greeter' already exists"), "{text}");
        assert!(!text.contains("may have been saved"), "a refusal is an answer: {text}");
        assert!(!text.contains(ACCESS_TOKEN), "{text}");
    }

    /// A local Agent Stream that answers each GET with [`STORED`] and reads
    /// any other request whole, then closes the connection without
    /// answering. Returns its base URL and each request's start line.
    async fn hangs_up_on_saves() -> (String, Arc<Mutex<Vec<String>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let host = format!("http://{}", listener.local_addr().unwrap());
        let starts = Arc::new(Mutex::new(Vec::new()));
        let recorded = starts.clone();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut bytes = Vec::new();
                let mut buf = [0u8; 4096];
                let request = loop {
                    let read = socket
                        .read(&mut buf)
                        .await
                        .unwrap_or(0);
                    bytes.extend_from_slice(&buf[..read]);
                    let text = String::from_utf8_lossy(&bytes).into_owned();
                    let whole = text
                        .split_once("\r\n\r\n")
                        .is_some_and(|(head, body)| {
                            let length = head
                                .lines()
                                .find_map(|line| {
                                    let (name, value) = line.split_once(':')?;
                                    name.eq_ignore_ascii_case("content-length")
                                        .then(|| value.trim().parse().ok())?
                                })
                                .unwrap_or(0);
                            body.len() >= length
                        });
                    if read == 0 || whole {
                        break text;
                    }
                };
                recorded.lock().unwrap().push(
                    request
                        .lines()
                        .next()
                        .unwrap_or_default()
                        .to_owned(),
                );
                if request.starts_with("GET ") {
                    let answer = format!(
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{STORED}",
                        STORED.len()
                    );
                    let _ = socket
                        .write_all(answer.as_bytes())
                        .await;
                    let _ = socket.shutdown().await;
                }
            }
        });
        (host, starts)
    }

    #[tokio::test]
    async fn a_save_that_gets_no_answer_says_to_check_before_running_again() {
        let file = json_file(
            r#"{"id":"greeter","name":"Greeter","versions":[{"version":1,"messages":[{"role":"user","content":"x"}]}]}"#,
        );
        let path = file
            .path()
            .to_str()
            .unwrap()
            .to_owned();
        for (words, sent) in [
            (vec!["prompts", "create", "--file", path.as_str()], "POST /api/v1/prompts HTTP/1.1"),
            (vec!["prompts", "update", "greeter", "--name", "New"], "PUT /api/v1/prompts/greeter HTTP/1.1"),
        ] {
            let (host, starts) = hangs_up_on_saves().await;
            let (saved, credentials) = saved_login(&host, ACCESS_TOKEN);
            let text = error_text(run_stream(&words, saved, &credentials).await);
            assert!(
                text.starts_with(
                    "no answer came back from Agent Stream, so prompt template 'greeter' may have been saved; check \
                     with `fabric agent-stream prompts get greeter` before running the command again"
                ),
                "{words:?}: {text}"
            );
            assert!(!text.contains(ACCESS_TOKEN), "{text}");
            assert_eq!(
                starts
                    .lock()
                    .unwrap()
                    .last()
                    .map(String::as_str),
                Some(sent),
                "{words:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_save_a_proxy_answers_with_502_or_504_says_to_check_before_running_again() {
        for status in ["HTTP/1.1 502 Bad Gateway", "HTTP/1.1 504 Gateway Timeout"] {
            let (result, _) = run_prompts(
                &["prompts", "update", "greeter", "--name", "New"],
                vec![GET_STORED, ("PUT /api/v1/prompts/greeter", status, "<html>Gateway Time-out</html>")],
            )
            .await;
            let text = error_text(result);
            assert!(text.contains("prompt template 'greeter' may have been saved"), "{status}: {text}");
        }
    }

    #[tokio::test]
    async fn a_save_agent_stream_refuses_is_shown_without_the_unanswered_warning() {
        let (result, _) = run_prompts(
            &["prompts", "update", "greeter", "--name", "New"],
            vec![GET_STORED, ("PUT /api/v1/prompts/greeter", "HTTP/1.1 400 Bad Request", "name is too long")],
        )
        .await;
        let text = error_text(result);
        assert!(text.contains("name is too long"), "{text}");
        assert!(!text.contains("may have been saved"), "{text}");
    }

    #[tokio::test]
    async fn get_reads_the_template_by_id() {
        let (result, requests) = run_prompts(&["prompts", "get", "greeter"], vec![GET_STORED]).await;
        result.unwrap();
        assert_eq!(start_lines(&requests), ["GET /api/v1/prompts/greeter HTTP/1.1"]);
    }

    #[test]
    fn get_hides_each_versions_messages_and_keeps_every_other_field() {
        let stored: Value = serde_json::from_str(STORED).unwrap();
        let mut shown = stored.clone();
        shown_template(&mut shown, false);
        assert!(
            !shown
                .to_string()
                .contains("Be kind"),
            "{shown}"
        );
        assert_eq!(shown["versions"][0]["messages"], json!(MASKED_VALUE));
        assert_eq!(shown["versions"][1]["messages"], json!(MASKED_VALUE));
        let mut expected = stored.clone();
        expected["versions"][0]["messages"] = json!(MASKED_VALUE);
        expected["versions"][1]["messages"] = json!(MASKED_VALUE);
        assert_eq!(shown, expected);
    }

    #[test]
    fn get_with_reveal_shows_the_template_as_stored() {
        let stored: Value = serde_json::from_str(STORED).unwrap();
        let mut shown = stored.clone();
        shown_template(&mut shown, true);
        assert_eq!(shown, stored);
    }

    /// A copy of [`STORED`] as `prompts get` prints it without --reveal.
    fn hidden_copy() -> Value {
        let mut copy: Value = serde_json::from_str(STORED).unwrap();
        shown_template(&mut copy, false);
        copy
    }

    /// The refusal of a --file document that still holds [`MASKED_VALUE`]
    /// at `field`, in `messages`, for the template `id`.
    fn hidden_copy_refusal_text(
        field: &str,
        id: &str,
    ) -> String {
        format!(
            "the --file document still holds the placeholder <hidden; pass --reveal to show> at `{field}`, which \
             `prompts get` shows in place of the messages, and saving it would replace them with that text; read the \
             template with `fabric agent-stream prompts get {id} --reveal` and use that copy. Neither the token nor \
             the template was sent"
        )
    }

    #[tokio::test]
    async fn update_file_refuses_a_copy_with_hidden_messages_before_sending_anything() {
        let file = json_file(&hidden_copy().to_string());
        let (result, requests) = run_prompts(
            &["prompts", "update", "greeter", "--file", file.path().to_str().unwrap()],
            vec![GET_STORED, PUT_OK],
        )
        .await;
        assert_eq!(error_text(result), hidden_copy_refusal_text("versions.messages", "greeter"));
        assert!(start_lines(&requests).is_empty(), "{:?}", start_lines(&requests));
    }

    #[tokio::test]
    async fn update_file_refuses_the_placeholder_in_one_message_too() {
        let mut copy: Value = serde_json::from_str(STORED).unwrap();
        copy["versions"][1]["messages"][0]["content"] = json!(MASKED_VALUE);
        let file = json_file(&copy.to_string());
        let (result, requests) = run_prompts(
            &["prompts", "update", "greeter", "--file", file.path().to_str().unwrap(), "--dry-run"],
            vec![GET_STORED],
        )
        .await;
        assert_eq!(error_text(result), hidden_copy_refusal_text("versions.messages.content", "greeter"));
        assert!(start_lines(&requests).is_empty());
    }

    #[tokio::test]
    async fn create_file_refuses_a_copy_with_hidden_messages_dry_run_or_not() {
        let mut copy = hidden_copy();
        let fields = copy.as_object_mut().unwrap();
        for field in ["created_at", "updated_at"] {
            fields.remove(field);
        }
        let file = json_file(&copy.to_string());
        for dry_run in [false, true] {
            let mut words = vec!["prompts", "create", "--file", file.path().to_str().unwrap()];
            if dry_run {
                words.push("--dry-run");
            }
            let (result, requests) =
                run_prompts(&words, vec![("POST /api/v1/prompts", "HTTP/1.1 200 OK", STORED)]).await;
            assert_eq!(error_text(result), hidden_copy_refusal_text("versions.messages", "<id>"), "dry run {dry_run}");
            assert!(start_lines(&requests).is_empty(), "dry run {dry_run}");
        }
    }

    #[tokio::test]
    async fn add_version_file_refuses_a_version_with_hidden_messages() {
        let file = json_file(&json!({"messages": MASKED_VALUE, "label": "copied"}).to_string());
        let (result, requests) = run_prompts(
            &["prompts", "add-version", "greeter", "--file", file.path().to_str().unwrap()],
            vec![GET_STORED, PUT_OK],
        )
        .await;
        assert_eq!(error_text(result), hidden_copy_refusal_text("messages", "greeter"));
        assert!(start_lines(&requests).is_empty());
    }

    #[tokio::test]
    async fn update_file_with_the_placeholder_outside_the_messages_names_that_field() {
        let mut copy: Value = serde_json::from_str(STORED).unwrap();
        copy["description"] = json!(MASKED_VALUE);
        let file = json_file(&copy.to_string());
        let (result, requests) = run_prompts(
            &["prompts", "update", "greeter", "--file", file.path().to_str().unwrap()],
            vec![GET_STORED, PUT_OK],
        )
        .await;
        assert_eq!(
            error_text(result),
            "the --file document holds the placeholder <hidden; pass --reveal to show> at `description`, and saving \
             it would store that text there; put the real value in its place, or start again from a copy read with \
             `fabric agent-stream prompts get greeter --reveal`. Neither the token nor the template was sent"
        );
        assert!(start_lines(&requests).is_empty());
    }

    #[test]
    fn a_save_shows_the_template_with_each_versions_messages_hidden() {
        let stored: Value = serde_json::from_str(STORED).unwrap();
        let shown = PROMPTS.shown(&stored, "greeter");
        let mut expected = stored.clone();
        expected["versions"][0]["messages"] = json!(MASKED_VALUE);
        expected["versions"][1]["messages"] = json!(MASKED_VALUE);
        assert_eq!(shown, expected);
    }

    #[tokio::test]
    async fn update_file_from_a_revealed_copy_restores_the_template_with_its_messages() {
        let mut copy: Value = serde_json::from_str(STORED).unwrap();
        shown_template(&mut copy, true);
        copy["name"] = json!("Restored");
        let file = json_file(&copy.to_string());
        let (result, requests) = run_prompts(
            &["prompts", "update", "greeter", "--file", file.path().to_str().unwrap()],
            vec![GET_STORED, PUT_OK],
        )
        .await;
        result.unwrap();
        let sent = body_of(&requests, 2);
        assert_eq!(sent["name"], json!("Restored"));
        assert_eq!(sent["versions"][0]["messages"][0]["content"], json!("Be kind to {{name}}"));
    }

    #[tokio::test]
    async fn update_with_json_output_prints_the_save_answer_without_reading_again() {
        let (result, requests) =
            run_prompts(&["-o", "json", "prompts", "update", "greeter", "--name", "New"], vec![GET_STORED, PUT_OK])
                .await;
        result.unwrap();
        assert_eq!(
            start_lines(&requests),
            [
                "GET /api/v1/prompts/greeter HTTP/1.1",
                "GET /api/v1/prompts/greeter HTTP/1.1",
                "PUT /api/v1/prompts/greeter HTTP/1.1"
            ]
        );
    }

    #[tokio::test]
    async fn an_update_file_with_no_versions_is_refused_before_saving() {
        let mut document: Value = serde_json::from_str(STORED).unwrap();
        document["versions"] = json!([]);
        document
            .as_object_mut()
            .unwrap()
            .remove("default_version");
        let file = json_file(&document.to_string());
        let (result, requests) = run_prompts(
            &["prompts", "update", "greeter", "--file", file.path().to_str().unwrap()],
            vec![GET_STORED, PUT_OK],
        )
        .await;
        assert_eq!(
            error_text(result),
            "the template needs at least one version: Agent Stream would save it with none, but could not render it; \
             to remove every version, delete the template with `fabric agent-stream prompts delete`"
        );
        assert_eq!(start_lines(&requests), ["GET /api/v1/prompts/greeter HTTP/1.1"]);
    }

    #[tokio::test]
    async fn update_reads_twice_then_sends_the_whole_template_with_the_change() {
        let (result, requests) =
            run_prompts(&["prompts", "update", "greeter", "--status", "disabled"], vec![GET_STORED, PUT_OK]).await;
        result.unwrap();
        assert_eq!(
            start_lines(&requests),
            [
                "GET /api/v1/prompts/greeter HTTP/1.1",
                "GET /api/v1/prompts/greeter HTTP/1.1",
                "PUT /api/v1/prompts/greeter HTTP/1.1"
            ]
        );
        let mut expected: Value = serde_json::from_str(STORED).unwrap();
        expected["status"] = json!("disabled");
        assert_eq!(body_of(&requests, 2), expected);
    }

    #[tokio::test]
    async fn update_stops_when_the_template_was_saved_after_it_was_read() {
        let (result, requests) = run_prompts(
            &["prompts", "update", "greeter", "--name", "New"],
            vec![GET_STORED, ("GET /api/v1/prompts/greeter", "HTTP/1.1 200 OK", STORED_LATER), PUT_OK],
        )
        .await;
        assert_eq!(
            error_text(result),
            "prompt template 'greeter' was saved by someone else after it was read, so nothing was saved; run the \
             command again to apply the change to the template as it is now"
        );
        assert!(
            !start_lines(&requests)
                .iter()
                .any(|line| line.starts_with("PUT"))
        );
    }

    #[tokio::test]
    async fn update_file_stops_when_the_template_was_saved_after_it_was_read_and_says_to_start_fresh() {
        let mut document: Value = serde_json::from_str(STORED).unwrap();
        document["name"] = json!("Renamed");
        let file = json_file(&document.to_string());
        let (result, requests) = run_prompts(
            &["prompts", "update", "greeter", "--file", file.path().to_str().unwrap()],
            vec![GET_STORED, ("GET /api/v1/prompts/greeter", "HTTP/1.1 200 OK", STORED_LATER), PUT_OK],
        )
        .await;
        assert_eq!(
            error_text(result),
            "prompt template 'greeter' was saved by someone else after it was read, so nothing was saved; get a fresh \
             copy with `fabric agent-stream prompts get greeter --reveal`, apply the change to it, and update again"
        );
        assert!(
            !start_lines(&requests)
                .iter()
                .any(|line| line.starts_with("PUT"))
        );
    }

    #[tokio::test]
    async fn an_update_file_with_status_deleted_says_to_use_prompts_delete() {
        let mut document: Value = serde_json::from_str(STORED).unwrap();
        document["status"] = json!("deleted");
        let file = json_file(&document.to_string());
        let (result, _) = run_prompts(
            &["prompts", "update", "greeter", "--file", file.path().to_str().unwrap()],
            vec![GET_STORED, PUT_OK],
        )
        .await;
        assert_eq!(
            error_text(result),
            "a template can't be saved as deleted; use `fabric agent-stream prompts delete`"
        );
    }

    #[tokio::test]
    async fn update_with_no_change_or_a_dry_run_sends_nothing() {
        for words in [
            &["prompts", "update", "greeter", "--name", "Greeter"][..],
            &["prompts", "update", "greeter", "--name", "New", "--dry-run"],
        ] {
            let (result, requests) = run_prompts(words, vec![GET_STORED, PUT_OK]).await;
            result.unwrap();
            assert_eq!(start_lines(&requests), ["GET /api/v1/prompts/greeter HTTP/1.1"], "{words:?}");
        }
    }

    #[tokio::test]
    async fn update_file_read_before_another_save_is_refused() {
        let file = json_file(STORED_LATER);
        let (result, requests) = run_prompts(
            &["prompts", "update", "greeter", "--file", file.path().to_str().unwrap()],
            vec![GET_STORED, PUT_OK],
        )
        .await;
        assert!(error_text(result).contains("updated_at does not match"));
        assert_eq!(start_lines(&requests), ["GET /api/v1/prompts/greeter HTTP/1.1"]);
    }

    #[tokio::test]
    async fn update_file_keeps_the_stored_server_fields() {
        let mut document: Value = serde_json::from_str(STORED).unwrap();
        document["name"] = json!("Renamed");
        document["created_at"] = json!("1999-01-01T00:00:00Z");
        let file = json_file(&document.to_string());
        let (result, requests) = run_prompts(
            &["prompts", "update", "greeter", "--file", file.path().to_str().unwrap()],
            vec![GET_STORED, PUT_OK],
        )
        .await;
        result.unwrap();
        let sent = body_of(&requests, 2);
        assert_eq!(sent["name"], json!("Renamed"));
        assert_eq!(sent["created_at"], json!("2026-11-01T00:00:00Z"));
    }

    #[tokio::test]
    async fn add_version_numbers_the_new_version_after_the_highest_and_keeps_the_default() {
        let file = json_file(r#"{"messages":[{"role":"user","content":"v3"}]}"#);
        let (result, requests) = run_prompts(
            &["prompts", "add-version", "greeter", "--file", file.path().to_str().unwrap(), "--label", "third"],
            vec![GET_STORED, PUT_OK],
        )
        .await;
        result.unwrap();
        let sent = body_of(&requests, 2);
        assert_eq!(sent["default_version"], json!(1));
        assert_eq!(
            sent["versions"][2],
            json!({"version":3,"label":"third","messages":[{"role":"user","content":"v3"}]})
        );
    }

    #[tokio::test]
    async fn add_version_make_default_moves_the_default_to_the_new_version() {
        let file = json_file("Hello");
        let message = format!("user={}", file.path().display());
        let (result, requests) = run_prompts(
            &["prompts", "add-version", "greeter", "--message", &message, "--version", "7", "--make-default"],
            vec![GET_STORED, PUT_OK],
        )
        .await;
        result.unwrap();
        let sent = body_of(&requests, 2);
        assert_eq!(sent["default_version"], json!(7));
        assert_eq!(sent["versions"][2]["version"], json!(7));
    }

    #[test]
    fn add_version_to_a_template_without_a_default_pins_the_version_callers_get_now() {
        let before: Value = serde_json::from_str(STORED_NO_DEFAULT).unwrap();
        let mut version = Map::new();
        version.insert("messages".to_owned(), json!([{"role":"user","content":"c"}]));
        let after = with_version(&before, version, false).unwrap();
        assert_eq!(after["default_version"], json!(2));
        assert_eq!(after["versions"][2]["version"], json!(3));
    }

    #[tokio::test]
    async fn add_version_never_overwrites_an_existing_version() {
        let file = json_file("Hello");
        let message = format!("user={}", file.path().display());
        let (result, requests) = run_prompts(
            &["prompts", "add-version", "greeter", "--message", &message, "--version", "2"],
            vec![GET_STORED, PUT_OK],
        )
        .await;
        assert!(error_text(result).contains("already has version 2"));
        assert_eq!(start_lines(&requests), ["GET /api/v1/prompts/greeter HTTP/1.1"]);
    }

    #[tokio::test]
    async fn set_default_sends_the_new_default_and_refuses_a_missing_version() {
        let (result, requests) =
            run_prompts(&["prompts", "set-default", "greeter", "2"], vec![GET_STORED, PUT_OK]).await;
        result.unwrap();
        assert_eq!(body_of(&requests, 2)["default_version"], json!(2));

        let (result, requests) =
            run_prompts(&["prompts", "set-default", "greeter", "9"], vec![GET_STORED, PUT_OK]).await;
        assert!(error_text(result).contains("no version 9"));
        assert_eq!(start_lines(&requests).len(), 1);
    }

    #[tokio::test]
    async fn remove_version_drops_a_version_but_refuses_the_default_and_the_last() {
        let (result, requests) =
            run_prompts(&["prompts", "remove-version", "greeter", "2", "--yes"], vec![GET_STORED, PUT_OK]).await;
        result.unwrap();
        let sent = body_of(&requests, 2);
        assert_eq!(
            sent["versions"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(sent["versions"][0]["version"], json!(1));

        let (result, _) =
            run_prompts(&["prompts", "remove-version", "greeter", "1", "--yes"], vec![GET_STORED, PUT_OK]).await;
        assert!(error_text(result).contains("set-default"));

        let before: Value = serde_json::from_str(STORED_NO_DEFAULT).unwrap();
        assert!(without_version(&before, 2).is_err(), "the highest is the default without default_version");
        let single = json!({"id":"g","name":"G","versions":[{"version":1,"messages":[]}],"default_version":null});
        assert!(format!("{:#}", without_version(&single, 1).unwrap_err()).contains("delete the template instead"));
    }

    #[tokio::test]
    async fn add_version_on_a_template_without_a_default_pins_it_and_a_dry_run_sends_only_the_read() {
        const GET_NO_DEFAULT: Route = ("GET /api/v1/prompts/greeter", "HTTP/1.1 200 OK", STORED_NO_DEFAULT);
        let file = json_file("Hello again");
        let message = format!("user={}", file.path().display());
        let (result, requests) =
            run_prompts(&["prompts", "add-version", "greeter", "--message", &message], vec![GET_NO_DEFAULT, PUT_OK])
                .await;
        result.unwrap();
        assert_eq!(start_lines(&requests).len(), 3);
        let sent = body_of(&requests, 2);
        assert_eq!(sent["default_version"], json!(2));
        assert_eq!(sent["versions"][2], json!({"version":3,"messages":[{"role":"user","content":"Hello again"}]}));

        let (result, requests) = run_prompts(
            &["prompts", "add-version", "greeter", "--message", &message, "--dry-run"],
            vec![GET_NO_DEFAULT, PUT_OK],
        )
        .await;
        result.unwrap();
        assert_eq!(start_lines(&requests), ["GET /api/v1/prompts/greeter HTTP/1.1"]);
    }

    #[tokio::test]
    async fn render_sends_the_variables_with_typed_vars_winning_over_the_file() {
        let vars = json_file(r#"{"name":"from file","count":2}"#);
        let answer = r#"{"messages":[{"role":"system","content":"Hi Ada"}],"variables":["name"]}"#;
        let (result, requests) = run_prompts(
            &[
                "prompts",
                "render",
                "greeter",
                "--version",
                "2",
                "--vars-file",
                vars.path().to_str().unwrap(),
                "--var",
                "name=Ada",
            ],
            vec![("POST /api/v1/prompts/greeter/render", "HTTP/1.1 200 OK", answer)],
        )
        .await;
        result.unwrap();
        assert_eq!(start_lines(&requests), ["POST /api/v1/prompts/greeter/render HTTP/1.1"]);
        assert_eq!(body_of(&requests, 0), json!({"version":2,"variables":{"name":"Ada","count":2}}));
    }

    #[tokio::test]
    async fn delete_sends_delete_and_a_bad_id_sends_nothing() {
        let (result, requests) = run_prompts(
            &["prompts", "delete", "greeter", "--yes"],
            vec![("DELETE /api/v1/prompts/greeter", "HTTP/1.1 204 No Content", "")],
        )
        .await;
        result.unwrap();
        assert_eq!(start_lines(&requests), ["DELETE /api/v1/prompts/greeter HTTP/1.1"]);

        let (result, requests) = run_prompts(&["prompts", "delete", "../users", "--yes"], vec![]).await;
        let text = error_text(result);
        assert!(text.contains("must be 1 to 128"), "{text}");
        assert!(text.contains("see `fabric agent-stream prompts list`"), "an existing id is looked up there: {text}");
        assert!(start_lines(&requests).is_empty());
    }

    #[tokio::test]
    async fn a_bad_id_for_a_new_template_gives_only_the_rule() {
        let message = json_file("Hi\n");
        let flag = format!("system={}", message.path().display());
        let (result, requests) = run_prompts(
            &["prompts", "create", "--id", "new greeter", "--name", "G", "--message", &flag, "--dry-run"],
            vec![],
        )
        .await;
        let text = error_text(result);
        assert!(text.contains("prompt template id 'new greeter' must be 1 to 128"), "{text}");
        assert!(!text.contains("prompts list"), "a new id is not in the list: {text}");
        assert!(start_lines(&requests).is_empty());
    }

    #[test]
    fn change_lines_name_versions_by_number_and_never_print_messages() {
        let before: Value = serde_json::from_str(STORED).unwrap();
        let mut after = without_version(&before, 2).unwrap();
        after["name"] = json!("New");
        let lines = change_lines(&template_changes(&before, &after));
        assert_eq!(lines, ["  name: \"Greeter\" -> \"New\"", "  versions: removed version 2"]);
    }

    #[test]
    fn prompts_help_renders() {
        use clap::CommandFactory;
        let mut cli = crate::commands::Cli::command();
        cli.build();
        let stream = cli
            .find_subcommand_mut("agent-stream")
            .and_then(|stream| stream.find_subcommand_mut("prompts"))
            .expect("prompts group");
        for name in
            ["list", "get", "create", "update", "delete", "add-version", "set-default", "remove-version", "render"]
        {
            assert!(
                stream
                    .find_subcommand(name)
                    .is_some(),
                "{name}"
            );
        }
    }

    const DELETE_OK: Route = ("DELETE /api/v1/prompts/greeter", "HTTP/1.1 204 No Content", "");
    const GET_LINE: &str = "GET /api/v1/prompts/greeter HTTP/1.1";
    const PUT_LINE: &str = "PUT /api/v1/prompts/greeter HTTP/1.1";

    /// Runs `fabric agent-stream <words>`, a `prompts` command, against
    /// `routes`, with every confirmation answered by `prompter`. Returns the
    /// result, the requests, and the host.
    async fn run_prompts_answering(
        words: &[&str],
        routes: Vec<Route>,
        prompter: &mut ScriptedPrompter,
    ) -> (Result<()>, Arc<Mutex<Vec<String>>>, String) {
        let (host, requests) = scripted_agent_stream(routes).await;
        let super::super::AgentStreamCommand::Prompts { command } = stream_args(words).command else {
            panic!("{words:?} is not a prompts command");
        };
        let result = run_with(command, Output::Table, async || test_client(&host), prompter).await;
        (result, requests, host)
    }

    #[tokio::test]
    async fn a_declined_delete_names_the_template_and_sends_no_delete() {
        let mut prompter = ScriptedPrompter::answering(false);

        let (result, requests, host) =
            run_prompts_answering(&["prompts", "delete", "greeter"], vec![GET_STORED, DELETE_OK], &mut prompter).await;

        result.expect("a declined delete is not an error");
        assert_eq!(prompter.questions, [format!("Delete prompt template 'Greeter' (greeter) on {host}?")]);
        assert_eq!(prompter.aborted, ["Aborted. Prompt template 'greeter' was not deleted."]);
        assert_eq!(start_lines(&requests), [GET_LINE]);
    }

    #[tokio::test]
    async fn a_confirmed_delete_is_sent_and_yes_sends_it_without_asking_or_reading() {
        let mut prompter = ScriptedPrompter::answering(true);
        let (result, requests, _) =
            run_prompts_answering(&["prompts", "delete", "greeter"], vec![GET_STORED, DELETE_OK], &mut prompter).await;
        result.expect("the delete is confirmed");
        assert_eq!(prompter.questions.len(), 1);
        assert_eq!(start_lines(&requests), [GET_LINE, "DELETE /api/v1/prompts/greeter HTTP/1.1"]);

        let mut prompter = ScriptedPrompter::answering(false);
        let (result, requests, _) = run_prompts_answering(
            &["prompts", "delete", "greeter", "--yes"],
            vec![GET_STORED, DELETE_OK],
            &mut prompter,
        )
        .await;
        result.expect("--yes deletes");
        assert!(prompter.questions.is_empty());
        assert_eq!(start_lines(&requests), ["DELETE /api/v1/prompts/greeter HTTP/1.1"]);
    }

    #[tokio::test]
    async fn a_declined_remove_version_names_the_version_and_template_and_saves_nothing() {
        let mut prompter = ScriptedPrompter::answering(false);

        let (result, requests, host) = run_prompts_answering(
            &["prompts", "remove-version", "greeter", "2"],
            vec![GET_STORED, PUT_OK],
            &mut prompter,
        )
        .await;

        result.expect("a declined removal is not an error");
        assert_eq!(
            prompter.questions,
            [format!(
                "Remove version 2 of prompt template 'Greeter' (greeter) on {host}? Agent Stream keeps no copy of it."
            )]
        );
        assert_eq!(prompter.aborted, ["Aborted. Version 2 of prompt template 'greeter' was not removed."]);
        assert!(!start_lines(&requests).contains(&PUT_LINE.to_owned()));
    }

    #[tokio::test]
    async fn remove_version_saves_when_confirmed_and_asks_nothing_with_yes_or_dry_run() {
        for (words, asked, saved) in [
            (&["prompts", "remove-version", "greeter", "2"][..], 1, true),
            (&["prompts", "remove-version", "greeter", "2", "--yes"], 0, true),
            (&["prompts", "remove-version", "greeter", "2", "--dry-run"], 0, false),
        ] {
            let mut prompter = ScriptedPrompter::answering(true);

            let (result, requests, _) = run_prompts_answering(words, vec![GET_STORED, PUT_OK], &mut prompter).await;

            result.unwrap_or_else(|error| panic!("{words:?}: {error:#}"));
            assert_eq!(prompter.questions.len(), asked, "{words:?}");
            assert_eq!(start_lines(&requests).contains(&PUT_LINE.to_owned()), saved, "{words:?}");
        }
    }

    #[tokio::test]
    async fn a_removal_that_leaves_a_template_agent_stream_refuses_is_refused_before_the_question() {
        let stored = r#"{"id":"greeter","name":"Greeter","status":"enabled","default_version":1,
            "versions":[{"version":1,"messages":[{"role":"","content":"Hi"}]},
                        {"version":2,"messages":[{"role":"system","content":"Hello"}]}],
            "created_at":"2026-11-01T00:00:00Z","updated_at":"2026-11-02T00:00:00Z"}"#;
        let mut prompter = ScriptedPrompter::answering(true);

        let (result, requests, _) = run_prompts_answering(
            &["prompts", "remove-version", "greeter", "2"],
            vec![("GET /api/v1/prompts/greeter", "HTTP/1.1 200 OK", stored), PUT_OK],
            &mut prompter,
        )
        .await;

        let error = result.expect_err("version 1 has a message with a blank role");
        assert!(
            error
                .to_string()
                .contains("needs a `role`"),
            "{error:#}"
        );
        assert!(prompter.questions.is_empty(), "{:?}", prompter.questions);
        assert_eq!(start_lines(&requests), [GET_LINE]);
    }

    #[tokio::test]
    async fn a_version_that_cant_be_removed_is_refused_before_anything_is_asked() {
        let mut prompter = ScriptedPrompter::answering(true);

        let (result, requests, _) = run_prompts_answering(
            &["prompts", "remove-version", "greeter", "1"],
            vec![GET_STORED, PUT_OK],
            &mut prompter,
        )
        .await;

        result.expect_err("version 1 is the default");
        assert!(prompter.questions.is_empty());
        assert_eq!(start_lines(&requests), [GET_LINE]);
    }
}
