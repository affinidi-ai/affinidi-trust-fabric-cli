//! `fabric agent-stream providers`: the Model catalog of an Agent Stream, the
//! LLM providers it knows with their endpoints, models, and prices.
//!
//! Agent Stream keeps providers in two stores. Built-in providers can be read,
//! replaced, and deleted one at a time, but a catalog refresh overwrites them.
//! Custom providers survive a refresh, and are changed only by replacing the
//! whole custom catalog. The CLI shows both as one list, adds a new provider
//! to the custom catalog, and changes each provider through the route of the
//! store it is in. Neither store has a version check, so every change reads
//! the store again just before it saves and stops if it changed.
//!
//! The catalog holds no API keys: a provider's key is a secret that a surface
//! names.

mod connect;
mod credential;

use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::{ArgGroup, Args, Subcommand};
use reqwest::{Method, StatusCode};
use serde_json::{Map, Value, json};

use super::{
    records::{self, text_field},
    surfaces::print_change,
};
use crate::{
    client::{GatewayClient, pretty_json_for_terminal, response_status, sanitize_for_terminal, sanitize_whole},
    commands::{
        AtTheTerminal, Output, Prompter, ask_first, entity_path, print_list, read_json, refuse_without_terminal,
    },
    confirmation::stream_confirmation_line,
    surface_patch,
    surface_validate::{self, Change},
    tables::{self, Scope},
};

/// The built-in providers, and the route of one built-in provider below it.
const BUILT_IN_PATH: &str = "/v1/llm-providers";

/// The whole custom catalog, as one document.
const CUSTOM_PATH: &str = "/v1/llm-providers/custom";

/// Longest provider id (`enum_value`) Agent Stream accepts.
const MAX_ID_LEN: usize = 128;

/// Highest price Agent Stream accepts, in USD per 1,000 tokens.
const MAX_PRICE: f64 = 100.0;

/// The values Agent Stream accepts for `api_key_validation`.
const KEY_VALIDATIONS: [&str; 3] = ["mandatory", "optional", "none"];

#[derive(Debug, Subcommand)]
pub enum ProviderCommand {
    /// List the providers of the Model catalog, built-in and custom.
    ///
    /// SOURCE is `built-in` for a provider Agent Stream ships, which a catalog
    /// refresh replaces, and `custom` for one added here or in the dashboard.
    /// ENABLED is `no` only for a provider with `enabled` set to false, since
    /// Agent Stream treats one with no `enabled` as on. MODELS is the number
    /// of models it lists. --output json prints each
    /// provider as Agent Stream keeps it, with `source` added.
    ///
    /// A provider holding a field that looks like a credential gets a
    /// warning on standard error naming the field, never its value, as
    /// `providers create` describes.
    #[command(after_long_help = LIST_EXAMPLES)]
    List,
    /// Get a provider by id, as the JSON document Agent Stream keeps.
    ///
    /// Ids are matched exactly. When a custom provider's id is a built-in
    /// one's in another case, which a catalog refresh can cause, the provider
    /// shown comes with a warning: Agent Stream ignores the custom one, and it
    /// blocks every custom save until it is deleted. A provider holding a
    /// field that looks like a credential gets a warning on standard error
    /// naming the field, never its value, as `providers create` describes.
    #[command(after_long_help = GET_EXAMPLES)]
    Get {
        /// Id of the provider, its `enum_value` (see `fabric agent-stream
        /// providers list`).
        id: String,
    },
    /// Add a provider to the custom catalog, from flags or a JSON document.
    ///
    /// A custom provider survives a catalog refresh. With flags, --id and
    /// --name are required; add endpoints and models afterwards with
    /// `providers update`, or give the whole provider with --file. An id
    /// holds letters, digits, `-`, and `_`, up to 128 characters, and can't be
    /// one another provider, built-in or custom, already has, whatever its
    /// case.
    ///
    /// The provider is saved with `enabled` true, unless --disabled is given
    /// or the --file document sets `enabled` itself. Agent Stream treats a
    /// provider with no `enabled` as on, but some dashboard pages show it as
    /// disabled, so the CLI always writes it.
    ///
    /// Before the token or the provider is sent, the CLI checks the provider
    /// as Agent Stream would: an id and a name; when set, an `api_key_validation` of
    /// mandatory, optional, or none; a name and a path on each endpoint; a
    /// name and a value on each model, with no two models sharing a value;
    /// and prices from 0 to 100 USD per 1,000 tokens. Agent Stream also
    /// requires a base URL that resolves to a public address. A text field
    /// that may hold a credential, at any depth, is refused, because the
    /// catalog keeps it in plain text: one whose name ends in a word such as
    /// `key`, `token`, `secret`, `password`, or `credentials` (`azure_key`,
    /// `github_token`), any text in a list or object under such a name, one
    /// that starts like a provider's API key (`sk-` and others), a URL with a
    /// password in it, a `Bearer` value, or the value of a header or
    /// parameter named like one, such as `{"key": "api-key", "value": ...}`.
    /// A number, true or false, a count such as `max_tokens`, and catalog
    /// names such as a parameter's `key`, `api_key_secret`, or `eos_token`
    /// are not refused for their name alone. Store the key with `secrets
    /// create` instead. `update` and the model
    /// and price commands refuse only such a field the change adds or
    /// changes, so a provider that already holds one, such as a built-in
    /// provider from the catalog, can still be changed elsewhere; `get`,
    /// `list`, and `models` warn about it on standard error.
    ///
    /// The provider is added by reading the custom catalog, adding it, and
    /// sending the whole custom catalog back, as `providers update` does for
    /// a custom provider. --dry-run reads the catalog, checks the provider
    /// and the custom catalog it would send as a save does, shows the new
    /// provider, and saves nothing.
    #[command(after_long_help = CREATE_EXAMPLES)]
    Create(CreateArgs),
    /// Change a provider with --set, --unset, --add and --remove, or replace
    /// it with a JSON document.
    ///
    /// The CLI reads the provider, applies the change on this machine, and
    /// checks it as `create` does, apart from a field that may hold a
    /// credential the provider already held, which is left as it is. It then
    /// reads again and stops if, since
    /// the first read, the provider changed (for a built-in one) or anything
    /// in the custom catalog changed (for a custom one); otherwise it saves. A
    /// built-in provider is replaced on its own. A custom provider is saved by
    /// sending the whole custom catalog with only this provider changed. A
    /// custom catalog that would still hold an entry Agent Stream refuses (an
    /// id that isn't valid, an id a built-in provider also has in any case,
    /// or two custom ids that differ only in case) blocks every custom save,
    /// and the error names the entry; delete it to clear the block. Agent
    /// Stream reports any other problem in the custom catalog itself. Agent
    /// Stream has no version check, so a save that lands in the short gap
    /// between that last read and the send is still overwritten. A change
    /// that leaves the provider as it is sends nothing.
    ///
    /// A flag path is field names joined by `.`, such as `default_base_url`
    /// or `hero.title`; it can't use brackets or a list position. To change a
    /// list, give its path to --add or --remove, or use the model commands.
    /// `enum_value` can't be changed.
    ///
    /// Table output lists each changed field, a model or endpoint by its
    /// `value` or `path`, such as `models[gpt-4o-mini].cost_per_1k_input`;
    /// --output json prints the provider as Agent Stream answered the save.
    /// --dry-run shows the changes, or with --output json the changes and the
    /// whole new provider, and saves nothing; for a custom provider it is
    /// refused, as the save would be, by an entry that blocks every custom
    /// save. A built-in provider changed here is replaced again by the next
    /// catalog refresh.
    #[command(after_long_help = UPDATE_EXAMPLES)]
    Update(UpdateArgs),
    /// Delete a provider.
    ///
    /// A built-in provider is deleted on its own. A custom provider is removed
    /// by sending the custom catalog without it, as `providers update` does.
    /// Deleting a custom provider stops the surfaces that use it, except a
    /// custom entry Agent Stream ignores because a built-in provider has its id
    /// in another case: deleting that one stops nothing. Deleting a built-in
    /// one leaves its surfaces working, since Agent Stream supports those
    /// providers itself, but
    /// without the catalog's prices and model switches, until the next
    /// catalog refresh brings the provider back. A custom entry Agent Stream
    /// refuses blocks every custom save, deletes of other custom providers
    /// included; deleting that entry clears the block when its id differs
    /// from a built-in or another custom id only in case. An entry with an id
    /// that isn't valid, or with exactly a built-in provider's id, has to be
    /// fixed in the dashboard's custom catalog. Table output prints one line;
    /// --output json prints `{"deleted": "<id>"}` for either store.
    ///
    /// The command asks for confirmation first unless you pass --yes. The
    /// question says whether the provider is built-in or custom, and what
    /// deleting it does to its surfaces. Without a terminal the command
    /// refuses before sending anything unless --yes is given.
    #[command(after_long_help = DELETE_EXAMPLES)]
    Delete(DeleteArgs),
    /// List the models of a provider, with their prices.
    ///
    /// ENABLED is `no` only for a model with `enabled` set to false: Agent
    /// Stream treats a model with no `enabled` as enabled. Prices are USD per
    /// 1,000 tokens, and "-" means the catalog sets none. --output json prints
    /// the provider's `models` list. Ids are matched exactly, with a warning
    /// when a custom provider's id is a built-in one's in another case. A
    /// provider holding a field that looks like a credential gets a warning
    /// on standard error naming the field, never its value, as `providers
    /// create` describes.
    #[command(after_long_help = MODELS_EXAMPLES)]
    Models {
        /// Id of the provider (see `fabric agent-stream providers list`).
        id: String,
    },
    /// Enable a model of a provider, so surfaces can choose it.
    ///
    /// Sets the model's `enabled` to true. A model with no `enabled` is
    /// already enabled, as Agent Stream reads it, so nothing is sent. The save
    /// works as `providers update` does, --dry-run included.
    #[command(after_long_help = ENABLE_MODEL_EXAMPLES)]
    EnableModel(ModelArgs),
    /// Disable a model of a provider.
    ///
    /// Sets the model's `enabled` to false. Agent Stream hides a disabled
    /// model from the dashboard's model pickers and refuses to save a surface
    /// that uses it. The save works as `providers update` does, --dry-run
    /// included.
    #[command(after_long_help = DISABLE_MODEL_EXAMPLES)]
    DisableModel(ModelArgs),
    /// Set the input and output prices of a model of a provider.
    ///
    /// Prices are USD per 1,000 tokens, from 0 to 100. Give --input-price,
    /// --output-price, or both. Agent Stream uses a model's catalog prices
    /// only when both are set, so the model must end up with both: give the
    /// other price too when the model has none. An endpoint's own prices win
    /// over the model's. Agent Stream uses them to work out the cost of every
    /// call to the model on a surface that sets no price of its own, so a
    /// change changes every cost and budget figure from then on. The save
    /// works as `providers update` does, --dry-run included.
    #[command(after_long_help = SET_PRICE_EXAMPLES)]
    SetPrice(SetPriceArgs),
    /// Point an LLM surface at a provider, one of its models, and the stored
    /// secret that holds the provider's API key.
    ///
    /// Sets the surface's `pipe_type.provider`: its `provider_type`, `model`,
    /// and `api_key_secret`, and with --base-url its `base_url`. The secret is
    /// named by its id (see `fabric agent-stream secrets list`); its value is
    /// never read, sent, or printed. Before anything is saved, the CLI refuses a
    /// model that is not in the provider's catalog entry or is disabled there,
    /// a --secret that looks like an API key, a --base-url with a user name,
    /// password, or query string, and a --base-url for a provider whose
    /// surface settings have no base URL (such as `anthropic`), since Agent
    /// Stream would drop it. Without --model the surface keeps its model: on
    /// another provider it must pass the same check, and on the same provider
    /// only a disabled one is refused, with a warning for one the catalog
    /// doesn't list, such as a fine-tuned model. A custom provider whose id a
    /// built-in one has in another case is refused, since Agent Stream would
    /// send the surface's calls to the built-in one. Providers a surface
    /// describes with other fields, `azure` and `custom`, are refused; set
    /// those with `surfaces update`. It warns about a provider that is
    /// disabled in the catalog, and about a plain http --base-url, to which
    /// Agent Stream would send the API key unencrypted.
    ///
    /// On a surface already on the provider, whatever the case of its
    /// `provider_type`, its other provider settings and its
    /// `pipe_type.endpoint_path` are kept, and `provider_type` is saved in
    /// the catalog's spelling, so a surface saved as `OpenAI` becomes
    /// `openai` and the changes list `provider_type`. Moving a surface to another
    /// provider keeps only `temperature`, `max_tokens`, `top_p`,
    /// `frequency_penalty`, and `presence_penalty`, and drops the rest, such
    /// as a base URL or an organization id, which belong to the provider it
    /// leaves; without --base-url, Agent Stream then uses its default URL for
    /// the provider (the catalog's, for a custom provider). For a provider
    /// whose calls Agent Stream builds by adding a path to the base URL, such
    /// as `openai` or `ollama`, it also sets `pipe_type.endpoint_path` to the
    /// provider's default chat endpoint in the catalog, as the dashboard
    /// chooses it, such as `/v1/chat/completions`; a provider with no
    /// endpoint in the catalog leaves it unset, with a warning. For a provider
    /// whose calls go to a fixed URL, such as `anthropic` or `gemini`, it
    /// removes `pipe_type.endpoint_path`, which that provider ignores, so the
    /// surface's failover targets don't get the old provider's path. Surface
    /// variants and failover targets that name their own provider are left as
    /// they are.
    ///
    /// The change goes through the same path as `surfaces update`: the CLI
    /// reads the surface, refuses a deleted one or one that is not an LLM
    /// surface, reads it again and stops if it was saved meanwhile, and
    /// otherwise sends the whole surface. In place of the field-name check of
    /// `surfaces update`, it writes only fields the provider takes. A change
    /// that leaves the surface as it is sends nothing. Table output lists each
    /// changed field;
    /// --output json prints the surface as Agent Stream has it after the
    /// save. --dry-run shows the changes, or with --output json the changes
    /// and the whole new surface, and saves nothing.
    ///
    /// Reading the Model catalog needs `llm_catalog.edit`, and reading and
    /// changing the surface need `pipes.view` and `pipes.edit`. Agent Stream
    /// also asks for `secrets.view` on a save that sends a secret somewhere
    /// the surface didn't send it before, which `connect` usually does.
    #[command(after_long_help = connect::CONNECT_EXAMPLES)]
    Connect(connect::ConnectArgs),
}

/// Examples shown at the bottom of `providers list --help`.
const LIST_EXAMPLES: &str = r#"Examples:
  List providers:
    fabric agent-stream providers list

  Print the ids of the custom providers:
    fabric agent-stream providers list --output json | jq -r \
      '.[] | select(.source == "custom") | .enum_value'"#;

/// Examples shown at the bottom of `providers get --help`.
const GET_EXAMPLES: &str = r#"Examples:
  Show a provider:
    fabric agent-stream providers get openai

  Keep a copy to edit:
    fabric agent-stream providers get openai > provider.json"#;

/// Examples shown at the bottom of `providers create --help`.
const CREATE_EXAMPLES: &str = r#"Examples:
  Add a self-hosted, OpenAI-compatible provider:
    fabric agent-stream providers create --id acme-llm --name "Acme LLM" \
      --base-url https://llm.acme.example --api-schema openai

  Check a whole provider document, then add it:
    fabric agent-stream providers create --file provider.json --dry-run
    fabric agent-stream providers create --file provider.json"#;

/// Examples shown at the bottom of `providers update --help`.
const UPDATE_EXAMPLES: &str = r#"Examples:
  Change the base URL, after a dry run:
    fabric agent-stream providers update acme-llm \
      --set default_base_url=https://llm2.acme.example --dry-run

  Add a model:
    fabric agent-stream providers update acme-llm \
      --add 'models={"name":"Acme Large","value":"acme-large"}'

  Replace the whole provider:
    fabric agent-stream providers get acme-llm > provider.json
    fabric agent-stream providers update acme-llm --file provider.json"#;

/// Examples shown at the bottom of `providers delete --help`.
const DELETE_EXAMPLES: &str = r#"Examples:
  Keep a copy, then delete a custom provider after confirming:
    fabric agent-stream providers get acme-llm > provider.json
    fabric agent-stream providers delete acme-llm

  Delete without the prompt, for scripts:
    fabric agent-stream providers delete acme-llm --yes"#;

/// Examples shown at the bottom of `providers models --help`.
const MODELS_EXAMPLES: &str = r#"Examples:
  List the models of a provider:
    fabric agent-stream providers models openai"#;

/// Examples shown at the bottom of `providers enable-model --help`.
const ENABLE_MODEL_EXAMPLES: &str = r#"Examples:
  Enable a model:
    fabric agent-stream providers enable-model openai gpt-4o-mini"#;

/// Examples shown at the bottom of `providers disable-model --help`.
const DISABLE_MODEL_EXAMPLES: &str = r#"Examples:
  Disable a model, after a dry run:
    fabric agent-stream providers disable-model openai gpt-4o --dry-run
    fabric agent-stream providers disable-model openai gpt-4o"#;

/// Examples shown at the bottom of `providers set-price --help`.
const SET_PRICE_EXAMPLES: &str = r#"Examples:
  Set both prices of a model, in USD per 1,000 tokens:
    fabric agent-stream providers set-price openai gpt-4o-mini \
      --input-price 0.00015 --output-price 0.0006"#;

#[derive(Debug, Args)]
#[command(group(ArgGroup::new("source").required(true).args(["file", "id"])))]
pub struct CreateArgs {
    /// Id of the new provider, its `enum_value`: letters, digits, `-`, and
    /// `_`, up to 128 characters. A surface names the provider by it.
    #[arg(long, requires = "name", conflicts_with = "file")]
    id: Option<String>,
    /// Display name of the provider.
    #[arg(long, conflicts_with = "file")]
    name: Option<String>,
    /// The provider's API address (`default_base_url`), without `/v1`.
    #[arg(long, conflicts_with = "file")]
    base_url: Option<String>,
    /// The API format the provider speaks (`api_schema`), such as `openai`.
    #[arg(long, conflicts_with = "file")]
    api_schema: Option<String>,
    /// What the provider is.
    #[arg(long, conflicts_with = "file")]
    description: Option<String>,
    /// Save the provider with `enabled` false, so it is in the catalog but
    /// turned off.
    #[arg(long, conflicts_with = "file")]
    disabled: bool,
    /// JSON document of the provider, or - for standard input. When it has no
    /// `enabled`, the provider is saved with `enabled` true.
    #[arg(short, long)]
    file: Option<PathBuf>,
    /// Show the new provider, and save nothing. The catalog is still read, to
    /// check the id is free.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, Args)]
#[command(group(ArgGroup::new("change").required(true).multiple(true).args(["file", "set", "unset", "add", "remove"])))]
pub struct UpdateArgs {
    /// Id of the provider (see `fabric agent-stream providers list`).
    id: String,
    /// Complete provider JSON that replaces the stored provider, or - for
    /// standard input. Its `enum_value` must be the provider's id. A provider
    /// has no version or `updated_at`, so the CLI can't tell whether the file
    /// was copied before someone else saved the provider, and would overwrite
    /// that save: start from a fresh `providers get` and save soon after.
    #[arg(short, long, conflicts_with_all = ["set", "unset", "add", "remove"])]
    file: Option<PathBuf>,
    /// Set a field, as a dot path such as `default_base_url` and a value read
    /// as JSON when it parses (`100`, `true`, `{"title":"x"}`) and as plain
    /// text otherwise. Repeatable.
    #[arg(long, value_name = "PATH=VALUE")]
    set: Vec<String>,
    /// Remove a field, as a dot path such as `hero`. Repeatable.
    #[arg(long, value_name = "PATH")]
    unset: Vec<String>,
    /// Add one item to a list, as the list's dot path and the item, read the
    /// same way as a --set value, such as
    /// `models={"name":"Acme Large","value":"acme-large"}`. An item equal to
    /// one already in the list is refused, and so is a second model with the
    /// same value. Repeatable.
    #[arg(long, value_name = "PATH=ITEM")]
    add: Vec<String>,
    /// Remove one item from a list: text by its value, an object by some of
    /// its fields as JSON, such as `models={"value":"acme-large"}`. Removes run
    /// before adds. Repeatable.
    #[arg(long, value_name = "PATH=ITEM")]
    remove: Vec<String>,
    /// Show what would change, and save nothing.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, Args)]
pub struct DeleteArgs {
    /// Id of the provider (see `fabric agent-stream providers list`).
    id: String,
    /// Skip the confirmation prompt. Required when running non-interactively.
    #[arg(short, long)]
    yes: bool,
}

#[derive(Debug, Args)]
pub struct ModelArgs {
    /// Id of the provider (see `fabric agent-stream providers list`).
    id: String,
    /// The model, by its `value` (see `fabric agent-stream providers models`).
    model: String,
    /// Show what would change, and save nothing.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, Args)]
#[command(group(ArgGroup::new("price").required(true).multiple(true).args(["input_price", "output_price"])))]
pub struct SetPriceArgs {
    /// Id of the provider (see `fabric agent-stream providers list`).
    id: String,
    /// The model, by its `value` (see `fabric agent-stream providers models`).
    model: String,
    /// Price of 1,000 input tokens, in USD (`cost_per_1k_input`).
    #[arg(long)]
    input_price: Option<f64>,
    /// Price of 1,000 output tokens, in USD (`cost_per_1k_output`).
    #[arg(long)]
    output_price: Option<f64>,
    /// Show what would change, and save nothing.
    #[arg(long)]
    dry_run: bool,
}

/// Runs one `providers` command against the Agent Stream `client` gives. A
/// `delete` without --yes asks at the terminal first, and is refused before
/// anything is sent when there is no terminal to ask at.
pub async fn run(
    command: ProviderCommand,
    output: Output,
    connect: impl AsyncFnOnce() -> Result<GatewayClient>,
) -> Result<()> {
    if let ProviderCommand::Delete(args) = &command {
        refuse_without_terminal("delete", &args.id, args.yes)?;
    }
    run_with(command, output, connect, &mut AtTheTerminal).await
}

/// [`run`], with the confirmation of a `delete` answered by `prompter`.
async fn run_with(
    command: ProviderCommand,
    output: Output,
    connect: impl AsyncFnOnce() -> Result<GatewayClient>,
    prompter: &mut impl Prompter,
) -> Result<()> {
    let client = connect().await?;
    match command {
        ProviderCommand::List => {
            let catalog = Catalog::read(&client).await?;
            let rows: Vec<Value> = catalog
                .listed()
                .into_iter()
                .map(|(source, row)| {
                    warn_held_credential(&row, matches!(source, Source::BuiltIn));
                    row
                })
                .collect();
            match output {
                Output::Json => println!("{}", pretty_json_for_terminal(&Value::Array(rows))?),
                Output::Table => {
                    let rows = rows
                        .iter()
                        .map(list_row)
                        .collect();
                    print_list(&Value::Array(rows), output, &tables::AGENT_STREAM_PROVIDERS, Scope::All)?;
                }
            }
            Ok(())
        }
        ProviderCommand::Get { id } => {
            let found = Catalog::read(&client)
                .await?
                .find_to_read(&id)?;
            warn_held_credential(&found.provider, matches!(found.source, Source::BuiltIn));
            let provider = found.provider;
            println!("{}", pretty_json_for_terminal(&provider)?);
            Ok(())
        }
        ProviderCommand::Models { id } => {
            let found = Catalog::read(&client)
                .await?
                .find_to_read(&id)?;
            warn_held_credential(&found.provider, matches!(found.source, Source::BuiltIn));
            let provider = found.provider;
            let models = provider
                .get("models")
                .cloned()
                .unwrap_or_else(|| json!([]));
            let shown = match output {
                Output::Json => models,
                Output::Table => Value::Array(
                    models
                        .as_array()
                        .map_or(&[][..], Vec::as_slice)
                        .iter()
                        .map(model_row)
                        .collect(),
                ),
            };
            print_list(&shown, output, &tables::AGENT_STREAM_MODELS, Scope::All)
        }
        ProviderCommand::Create(args) => create(&client, args, output).await,
        ProviderCommand::Update(args) => {
            check_flag_paths(&args.set, &args.unset, &args.add, &args.remove)?;
            let found = Catalog::read(&client)
                .await?
                .find(&args.id)?;
            let after = updated(&found.provider, &args)?;
            save(&client, found, after, args.dry_run, output).await
        }
        ProviderCommand::Delete(args) => delete(&client, &args.id, args.yes, output, prompter).await,
        ProviderCommand::EnableModel(args) => set_enabled(&client, args, true, output).await,
        ProviderCommand::DisableModel(args) => set_enabled(&client, args, false, output).await,
        ProviderCommand::SetPrice(args) => set_price(&client, args, output).await,
        ProviderCommand::Connect(args) => print_change(connect::run(&client, args, output).await?),
    }
}

/// Which store a provider is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    BuiltIn,
    Custom,
}

impl Source {
    fn label(self) -> &'static str {
        match self {
            Self::BuiltIn => "built-in",
            Self::Custom => "custom",
        }
    }
}

/// Both stores of the Model catalog as Agent Stream has them now.
#[derive(Debug)]
struct Catalog {
    built_in: Vec<Value>,
    /// The custom catalog document as Agent Stream stores it.
    custom: Value,
}

/// The built-in providers as Agent Stream has them now.
async fn read_built_in(client: &GatewayClient) -> Result<Vec<Value>> {
    client
        .request(Method::GET, BUILT_IN_PATH, None)
        .await?
        .get("providers")
        .and_then(Value::as_array)
        .cloned()
        .context("Agent Stream did not answer with its built-in providers")
}

/// A provider, with the store it is in, read from a [`Catalog`].
#[derive(Debug)]
struct Found {
    provider: Value,
    source: Source,
    /// The custom catalog the provider was read from, for a custom provider.
    custom: Value,
    /// The built-in providers read with it, for a dry run's check of the
    /// custom catalog it would send.
    built_in: Vec<Value>,
}

impl Catalog {
    /// Reads both stores.
    async fn read(client: &GatewayClient) -> Result<Self> {
        let built_in = read_built_in(client).await?;
        let custom = read_custom(client).await?;
        Ok(Self { built_in, custom })
    }

    /// Every provider, built-in first, each with its store and with `source`
    /// added.
    fn listed(&self) -> Vec<(Source, Value)> {
        let with_source = |provider: &Value, source: Source| {
            let mut provider = provider.clone();
            if let Some(fields) = provider.as_object_mut() {
                fields.insert("source".to_owned(), Value::String(source.label().to_owned()));
            }
            (source, provider)
        };
        self.built_in
            .iter()
            .map(|provider| with_source(provider, Source::BuiltIn))
            .chain(
                custom_providers(&self.custom)
                    .iter()
                    .map(|provider| with_source(provider, Source::Custom)),
            )
            .collect()
    }

    /// The provider `id` to change, from whichever store has it, matched
    /// exactly. An id both stores have exactly is refused, since the change
    /// could reach the wrong provider. A custom entry whose id a built-in
    /// provider has in another case doesn't block a change to the built-in
    /// one, which never touches the custom catalog.
    fn find(
        self,
        id: &str,
    ) -> Result<Found> {
        check_id(id)?;
        let exact = |provider: &Value| enum_value(provider) == id;
        if self
            .built_in
            .iter()
            .any(exact)
            && custom_providers(&self.custom)
                .iter()
                .any(exact)
        {
            bail!(
                "'{id}' names both a built-in provider and a custom one, so the CLI can't tell which to change; \
                 change the custom one in the dashboard's custom catalog"
            );
        }
        self.locate(id)
    }

    /// The provider `id` to read, matched exactly, with a warning when a
    /// custom provider's id is a built-in one's in another case.
    fn find_to_read(
        self,
        id: &str,
    ) -> Result<Found> {
        check_id(id)?;
        // Only the other store's matches are used below: a built-in one when
        // the custom provider is shown, and a custom one, the same id
        // included, when the built-in provider is shown.
        let same_but_case = |provider: &&Value| enum_value(provider).eq_ignore_ascii_case(id);
        let built_in_twin = self
            .built_in
            .iter()
            .find(same_but_case)
            .map(|provider| enum_value(provider).to_owned());
        let custom_twin = custom_providers(&self.custom)
            .iter()
            .find(same_but_case)
            .map(|provider| enum_value(provider).to_owned());
        let found = self.locate(id)?;
        match (found.source, built_in_twin, custom_twin) {
            (Source::BuiltIn, _, Some(custom)) => eprintln!(
                "warning: custom provider '{}' has this built-in provider's id, in any case; Agent Stream ignores it, \
                 and it blocks every custom save until it is deleted",
                sanitize_for_terminal(&custom)
            ),
            (Source::Custom, Some(built_in), _) => eprintln!(
                "warning: Agent Stream ignores custom provider '{id}' while built-in provider '{}' exists, so these are \
                 not the models and prices in use; it also blocks every custom save until it is deleted",
                sanitize_for_terminal(&built_in)
            ),
            _ => {}
        }
        Ok(found)
    }

    /// The provider `id`, built-in first. Ids are matched exactly, as a
    /// surface names them.
    fn locate(
        self,
        id: &str,
    ) -> Result<Found> {
        if let Some(provider) = self
            .built_in
            .iter()
            .find(|provider| enum_value(provider) == id)
        {
            return Ok(Found {
                provider: provider.clone(),
                source: Source::BuiltIn,
                custom: self.custom,
                built_in: self.built_in.clone(),
            });
        }
        if let Some(provider) = custom_providers(&self.custom)
            .iter()
            .find(|provider| enum_value(provider) == id)
        {
            return Ok(Found {
                provider: provider.clone(),
                source: Source::Custom,
                custom: self.custom.clone(),
                built_in: self.built_in.clone(),
            });
        }
        bail!("the Model catalog has no provider '{id}'; see `fabric agent-stream providers list`")
    }

    /// Whether a custom provider has exactly the id `id`, as one an earlier
    /// `create` added would.
    fn has_exact_custom_id(
        &self,
        id: &str,
    ) -> bool {
        custom_providers(&self.custom)
            .iter()
            .any(|provider| enum_value(provider) == id)
    }

    /// Whether a built-in provider has exactly the id `id`.
    fn has_exact_built_in_id(
        &self,
        id: &str,
    ) -> bool {
        self.built_in
            .iter()
            .any(|provider| enum_value(provider) == id)
    }

    /// Whether any provider, built-in or custom, has the id `id` in any case,
    /// which Agent Stream refuses for a new one.
    fn has_id(
        &self,
        id: &str,
    ) -> bool {
        self.built_in
            .iter()
            .chain(custom_providers(&self.custom))
            .any(|provider| enum_value(provider).eq_ignore_ascii_case(id))
    }
}

/// The custom catalog document as Agent Stream stores it. Its `raw` text is
/// read rather than its parsed `providers`, which leave out any entry Agent
/// Stream can't use, so a save never drops one without a word.
async fn read_custom(client: &GatewayClient) -> Result<Value> {
    let answer = client
        .request(Method::GET, CUSTOM_PATH, None)
        .await?;
    let raw = answer
        .get("raw")
        .and_then(Value::as_str)
        .context("Agent Stream did not answer with its custom catalog")?;
    if raw.trim().is_empty() {
        return Ok(json!({ "providers": [] }));
    }
    let document: Value = serde_json::from_str(raw).context(
        "Agent Stream's custom catalog is not valid JSON; fix it in the dashboard's Custom Model (JSON) tab first",
    )?;
    if !document
        .get("providers")
        .is_some_and(Value::is_array)
    {
        bail!("Agent Stream's custom catalog has no `providers` list; fix it in the dashboard first");
    }
    Ok(document)
}

fn custom_providers(custom: &Value) -> &[Value] {
    custom
        .get("providers")
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn enum_value(provider: &Value) -> &str {
    text_field(provider, "enum_value")
}

/// Refuses an id Agent Stream would refuse: empty, longer than
/// [`MAX_ID_LEN`], or holding anything but ASCII letters, digits, `-` and `_`.
fn check_id(id: &str) -> Result<()> {
    let allowed = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
    if id.is_empty() || id.len() > MAX_ID_LEN || !id.chars().all(allowed) {
        bail!("provider id '{}' must be 1 to {MAX_ID_LEN} letters, digits, '-', or '_'", sanitize_for_terminal(id));
    }
    Ok(())
}

/// `providers create`: checks the new provider and adds it to the custom
/// catalog.
async fn create(
    client: &GatewayClient,
    args: CreateArgs,
    output: Output,
) -> Result<()> {
    let dry_run = args.dry_run;
    let mut provider = match args.file {
        Some(file) => read_json(&file)?,
        None => {
            let (Some(id), Some(name)) = (args.id, args.name) else {
                bail!("--id and --name are required unless --file is given");
            };
            let mut provider = Map::new();
            provider.insert("enum_value".to_owned(), Value::String(id));
            provider.insert("name".to_owned(), Value::String(name));
            for (field, value) in [
                ("default_base_url", args.base_url),
                ("api_schema", args.api_schema),
                ("description", args.description),
            ] {
                if let Some(value) = value {
                    provider.insert(field.to_owned(), Value::String(value));
                }
            }
            Value::Object(provider)
        }
    };
    if let Some(fields) = provider.as_object_mut() {
        fields
            .entry("enabled")
            .or_insert(Value::Bool(!args.disabled));
    }
    check_provider(&provider)?;
    refuse_new_credential(None, &provider)?;
    let id = enum_value(&provider).to_owned();
    let catalog = Catalog::read(client).await?;
    if catalog.has_exact_built_in_id(&id) {
        bail!(
            "'{id}' is a built-in provider; choose another id, or change the built-in one with `fabric agent-stream providers \
             update {id}` (the next catalog refresh undoes that change)"
        );
    }
    if catalog.has_exact_custom_id(&id) {
        bail!(
            "provider '{id}' already exists, perhaps from an earlier run of this command whose save reached Agent \
             Stream; see it with `fabric agent-stream providers get {id}`"
        );
    }
    if catalog.has_id(&id) {
        bail!("the Model catalog already has a provider '{id}' in another case; choose another id");
    }
    let change = Change {
        path: format!("providers.{id}"),
        before: None,
        after: Some(provider.clone()),
    };
    if dry_run {
        let custom = edited_custom(&catalog.custom, |providers| providers.push(provider.clone()));
        refuse_blocking_entries(&catalog.built_in, &custom)?;
        println!("{}", preview(&[change], &provider, output)?);
        return Ok(());
    }
    let new = provider.clone();
    let answer = edit_custom(client, &id, &catalog.custom, |providers| providers.push(new)).await?;
    match output {
        Output::Table => println!("{}", stream_confirmation_line("Created", "custom provider", &id)),
        Output::Json => println!("{}", pretty_json_for_terminal(&saved_custom_provider(&answer, &id)?)?),
    }
    Ok(())
}

/// The provider `providers update` would save: `before` with the flags
/// applied, or the --file document.
fn updated(
    before: &Value,
    args: &UpdateArgs,
) -> Result<Value> {
    let id = enum_value(before);
    if let Some(file) = &args.file {
        let document = read_json(file)?;
        if !document.is_object() {
            bail!("the --file document must be a JSON object");
        }
        if enum_value(&document) != id {
            bail!(
                "the --file document's enum_value must be '{id}'; a provider's id can't be changed, so create a new \
                 provider instead"
            );
        }
        return Ok(document);
    }
    let patch = surface_patch::build_patch(&args.set, &args.unset, &args.add, &args.remove, before)?;
    let mut after = before.clone();
    surface_validate::merge(&mut after, &patch);
    Ok(after)
}

/// Refuses a flag path a provider can't take, before anything is read: an
/// empty one, one with brackets or a list position, which only Agent Gateway
/// paths use, or one in `enum_value`, the provider's id.
fn check_flag_paths(
    sets: &[String],
    unsets: &[String],
    adds: &[String],
    removes: &[String],
) -> Result<()> {
    let value_path = |given: &String| {
        given
            .split_once('=')
            .map_or(given.clone(), |(path, _)| path.to_owned())
    };
    let item_path =
        |given: &String| surface_patch::split_flag(given).map_or(given.clone(), |(path, _)| path.to_owned());
    let paths = sets
        .iter()
        .map(|given| ("--set", value_path(given)))
        .chain(
            unsets
                .iter()
                .map(|given| ("--unset", given.clone())),
        )
        .chain(
            adds.iter()
                .map(|given| ("--add", item_path(given))),
        )
        .chain(
            removes
                .iter()
                .map(|given| ("--remove", item_path(given))),
        );
    for (flag, path) in paths {
        if path.is_empty() {
            bail!("{flag} needs a field path, such as default_base_url");
        }
        if path.contains('[')
            || path.split('.').any(|key| {
                !key.is_empty()
                    && key
                        .chars()
                        .all(|c| c.is_ascii_digit())
            })
        {
            bail!(
                "{flag} path '{}' can't name a list item: a provider path is field names joined by '.', such as \
                 hero.title; give a list's own path to --add or --remove, or use enable-model, disable-model, or \
                 set-price for a model",
                tables::flatten(&path)
            );
        }
        if path.split('.').next() == Some("enum_value") {
            bail!("{flag} can't change `enum_value`, the provider's id; create a new provider instead");
        }
    }
    Ok(())
}

/// The model `model` of `provider`, to change in place.
fn model_mut<'a>(
    provider: &'a mut Value,
    id: &str,
    model: &str,
) -> Result<&'a mut Map<String, Value>> {
    provider
        .get_mut("models")
        .and_then(Value::as_array_mut)
        .and_then(|models| {
            models
                .iter_mut()
                .find(|candidate| text_field(candidate, "value") == model)
        })
        .and_then(Value::as_object_mut)
        .with_context(|| {
            format!(
                "provider '{id}' has no model '{}'; see `fabric agent-stream providers models {id}`",
                sanitize_for_terminal(model)
            )
        })
}

/// `providers enable-model` and `disable-model`.
async fn set_enabled(
    client: &GatewayClient,
    args: ModelArgs,
    enabled: bool,
    output: Output,
) -> Result<()> {
    let found = Catalog::read(client)
        .await?
        .find(&args.id)?;
    let mut after = found.provider.clone();
    let model = model_mut(&mut after, &args.id, &args.model)?;
    // Agent Stream treats a model with no `enabled` as enabled, so enabling
    // one leaves it as it is and sends nothing.
    if !enabled || model.contains_key("enabled") {
        model.insert("enabled".to_owned(), json!(enabled));
    }
    save(client, found, after, args.dry_run, output).await
}

/// `providers set-price`: checks the prices, then sets them on the model.
async fn set_price(
    client: &GatewayClient,
    args: SetPriceArgs,
    output: Output,
) -> Result<()> {
    for price in [args.input_price, args.output_price]
        .into_iter()
        .flatten()
    {
        check_price_value(price)?;
    }
    let found = Catalog::read(client)
        .await?
        .find(&args.id)?;
    let mut after = found.provider.clone();
    let model = model_mut(&mut after, &args.id, &args.model)?;
    if let Some(input) = args.input_price {
        model.insert("cost_per_1k_input".to_owned(), json!(input));
    }
    if let Some(price) = args.output_price {
        model.insert("cost_per_1k_output".to_owned(), json!(price));
    }
    for (missing, flag) in [("cost_per_1k_input", "--input-price"), ("cost_per_1k_output", "--output-price")] {
        if !model.contains_key(missing) {
            bail!(
                "model '{}' would have only one of its two prices, and Agent Stream uses a model's catalog prices \
                 only when both are set; give {flag} too",
                sanitize_for_terminal(&args.model)
            );
        }
    }
    save(client, found, after, args.dry_run, output).await
}

/// Refuses a price Agent Stream would refuse.
fn check_price_value(price: f64) -> Result<()> {
    if !price.is_finite() || !(0.0..=MAX_PRICE).contains(&price) {
        bail!("a price must be a number from 0 to {MAX_PRICE} USD per 1,000 tokens, not {price}");
    }
    Ok(())
}

/// Refuses a provider Agent Stream would refuse. Agent Stream keeps a field it
/// does not know, so other field names are not checked.
fn check_provider(provider: &Value) -> Result<()> {
    let Some(fields) = provider.as_object() else {
        bail!("a provider must be a JSON object");
    };
    match fields.get("enum_value") {
        Some(Value::String(id)) => check_id(id)?,
        _ => bail!("the provider needs an `enum_value`, its id"),
    }
    if text_field(provider, "name")
        .trim()
        .is_empty()
    {
        bail!("the provider needs a `name` that is not blank");
    }
    for flag in ["enabled", "api_key_required", "requires_forward_caller_token"] {
        if fields
            .get(flag)
            .is_some_and(|value| !value.is_boolean())
        {
            bail!("the provider's `{flag}` must be true or false");
        }
    }
    if let Some(validation) = fields.get("api_key_validation")
        && !validation
            .as_str()
            .is_some_and(|value| KEY_VALIDATIONS.contains(&value))
    {
        bail!("the provider's `api_key_validation` must be mandatory, optional, or none");
    }
    let mut model_values = std::collections::BTreeSet::new();
    for model in fields
        .get("models")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice)
    {
        let value = text_field(model, "value");
        if !value.is_empty() && !model_values.insert(value) {
            bail!(
                "the provider has two models with the value '{}'; a model is named by its value, so each must be \
                 unique",
                sanitize_for_terminal(value)
            );
        }
    }
    for (list, required) in [("endpoints", ["name", "path"]), ("models", ["name", "value"])] {
        let Some(entries) = fields.get(list) else {
            continue;
        };
        let Some(entries) = entries.as_array() else {
            bail!("the provider's `{list}` must be a list");
        };
        for entry in entries {
            if !entry.is_object() {
                bail!("each of the provider's `{list}` must be a JSON object");
            }
            for field in required {
                if text_field(entry, field)
                    .trim()
                    .is_empty()
                {
                    bail!("each of the provider's `{list}` needs a `{field}` that is not blank");
                }
            }
            for price in ["cost_per_1k_input", "cost_per_1k_output"] {
                if let Some(value) = entry.get(price) {
                    let value = value
                        .as_f64()
                        .with_context(|| format!("`{price}` must be a number"))?;
                    check_price_value(value)?;
                }
            }
            if entry
                .get("enabled")
                .is_some_and(|value| !value.is_boolean())
            {
                bail!("the `enabled` of each of the provider's `{list}` must be true or false");
            }
        }
    }
    Ok(())
}

/// Warns on standard error, once, when `provider` holds a field that may hold
/// a credential ([`held_credential_warning`]).
fn warn_held_credential(
    provider: &Value,
    built_in: bool,
) {
    if let Some(warning) = held_credential_warning(provider, built_in) {
        eprintln!("{warning}");
    }
}

/// The warning for a `provider` that holds a field that may hold a credential
/// ([`credential::credential_fields`]), naming its first path and never its
/// value. A built-in provider's field comes from the catalog Agent Stream
/// ships, which a refresh puts back, so `--unset` is not suggested for it.
fn held_credential_warning(
    provider: &Value,
    built_in: bool,
) -> Option<String> {
    let (path, _) = credential::credential_fields(provider)
        .into_iter()
        .next()?;
    let id = sanitize_for_terminal(enum_value(provider));
    let path = sanitize_for_terminal(&path);
    let remove = if built_in {
        ": it comes from the catalog Agent Stream ships, so ask whoever manages that catalog to remove it, since \
         `--unset` lasts only until the next catalog refresh"
            .to_owned()
    } else if path.contains('[') {
        format!(" with `fabric agent-stream providers update {id} --file`")
    } else {
        format!(" with `fabric agent-stream providers update {id} --unset {path}`")
    };
    Some(format!(
        "warning: provider '{id}' holds a field that looks like a credential at `{path}`; rotate that key, then \
         remove the field{remove}"
    ))
}

/// Refuses `after` when it adds or changes a field that may hold a credential
/// compared with `before`, the provider as read before the change, or with
/// nothing on `create` ([`credential::new_credential_field`]). A field the
/// provider already held is left alone, so a built-in provider the catalog
/// ships with one can still be changed. The error names the field, never its
/// value. Run after [`check_provider`], so a mistyped catalog field gets its
/// own error first.
fn refuse_new_credential(
    before: Option<&Value>,
    after: &Value,
) -> Result<()> {
    if let Some(path) = credential::new_credential_field(before, after) {
        bail!(
            "the provider's `{}` looks like it holds a credential, and the Model catalog keeps every field in plain \
             text, where `providers get` and `list` print it; leave it out, store the key with `fabric agent-stream \
             secrets create`, and point a surface at it with `fabric agent-stream providers connect --secret`",
            sanitize_for_terminal(&path)
        );
    }
    Ok(())
}

/// Saves `after` in place of the provider `found`: checks it, shows the
/// changes, and stops with nothing sent on a dry run, on no change, or when
/// the provider's store changed since `found` was read. A dry run of a custom
/// provider is refused, as the save would be, when the custom catalog it
/// would send still holds an entry that blocks every custom save.
async fn save(
    client: &GatewayClient,
    found: Found,
    after: Value,
    dry_run: bool,
    output: Output,
) -> Result<()> {
    check_provider(&after)?;
    refuse_new_credential(Some(&found.provider), &after)?;
    let id = enum_value(&found.provider).to_owned();
    let changes = provider_changes(&found.provider, &after);
    if dry_run {
        if matches!(found.source, Source::Custom) {
            let custom = edited_custom(&found.custom, |providers| replace_provider(providers, &id, after.clone()));
            refuse_blocking_entries(&found.built_in, &custom)?;
        }
        println!("{}", preview(&changes, &after, output)?);
        return Ok(());
    }
    if changes.is_empty() {
        eprintln!("Provider '{id}' already matches, so nothing was sent.");
        if let Output::Json = output {
            println!("{}", pretty_json_for_terminal(&found.provider)?);
        }
        return Ok(());
    }
    // Agent Stream answers a save with what it stored: the provider, for a
    // built-in one, and the whole custom catalog, for a custom one.
    let saved = match found.source {
        Source::BuiltIn => {
            let path = entity_path(BUILT_IN_PATH, &id);
            let current = read_built_in(client).await?;
            if !current.contains(&found.provider) {
                bail!(stale_message(&id));
            }
            client
                .request(Method::PUT, &path, Some(after))
                .await
                .map_err(|error| may_have_saved(error, &id))?
        }
        Source::Custom => {
            edit_custom(client, &id, &found.custom, |providers| replace_provider(providers, &id, after)).await?
        }
    };
    match output {
        Output::Table => {
            let mut lines = vec!["Changes:".to_owned()];
            lines.extend(change_lines(&changes));
            lines.push(stream_confirmation_line("Updated", &format!("{} provider", found.source.label()), &id));
            println!("{}", lines.join("\n"));
        }
        Output::Json => {
            let saved = match found.source {
                Source::BuiltIn => saved,
                Source::Custom => saved_custom_provider(&saved, &id)?,
            };
            println!("{}", pretty_json_for_terminal(&saved)?);
        }
    }
    Ok(())
}

/// Saves the custom catalog `before` with `edit` applied to its providers,
/// through [`save_custom`], and returns Agent Stream's answer. `id` is the
/// provider the edit is for, named if the connection fails after the send.
async fn edit_custom(
    client: &GatewayClient,
    id: &str,
    before: &Value,
    edit: impl FnOnce(&mut Vec<Value>),
) -> Result<Value> {
    save_custom(client, id, before, edited_custom(before, edit)).await
}

/// Puts `provider` in place of the one in `providers` whose id is exactly
/// `id`.
fn replace_provider(
    providers: &mut [Value],
    id: &str,
    provider: Value,
) {
    if let Some(slot) = providers
        .iter_mut()
        .find(|provider| enum_value(provider) == id)
    {
        *slot = provider;
    }
}

/// The custom catalog `before` with `edit` applied to its providers.
fn edited_custom(
    before: &Value,
    edit: impl FnOnce(&mut Vec<Value>),
) -> Value {
    let mut after = before.clone();
    if let Some(providers) = after
        .get_mut("providers")
        .and_then(Value::as_array_mut)
    {
        edit(providers);
    }
    after
}

/// Sends `after` as the whole custom catalog, once a fresh read shows the
/// catalog is still `before`, and returns Agent Stream's answer. Agent Stream
/// checks the whole catalog it is sent, so entries in `after` that it would
/// refuse in any save are named first: an id that isn't valid, an id a
/// built-in provider also has in any case, and two custom ids that differ
/// only in case. Agent Stream reports any other problem itself.
async fn save_custom(
    client: &GatewayClient,
    id: &str,
    before: &Value,
    after: Value,
) -> Result<Value> {
    let built_in = read_built_in(client).await?;
    refuse_blocking_entries(&built_in, &after)?;
    if &read_custom(client).await? != before {
        bail!(
            "the custom catalog was saved by someone else after it was read, so nothing was saved; run the command \
             again to change the new version"
        );
    }
    client
        .request(Method::PUT, CUSTOM_PATH, Some(after))
        .await
        .map_err(|error| may_have_saved(error, id))
}

/// `error` from sending a change for the provider `id`. A refusal from Agent
/// Stream, which carries an HTTP status, saved nothing and is returned as it
/// is. When Agent Stream's answer was lost instead, after a timeout, a dropped
/// connection, or a 502 or 504 from a proxy in front of it, the change may
/// have been saved: the error says so, and how to check before the command is
/// run again.
fn may_have_saved(
    error: anyhow::Error,
    id: &str,
) -> anyhow::Error {
    if !matches!(response_status(&error), None | Some(StatusCode::BAD_GATEWAY | StatusCode::GATEWAY_TIMEOUT)) {
        return error;
    }
    error.context(format!(
        "no answer came back from Agent Stream after the change was sent, so it may have saved it; check with \
         `fabric agent-stream providers get {id}` before running this command again"
    ))
}

/// Fails when the custom catalog `after` would hold entries Agent Stream
/// refuses in any save, given the `built_in` providers, naming them.
fn refuse_blocking_entries(
    built_in: &[Value],
    after: &Value,
) -> Result<()> {
    let blocking = blocking_entries(built_in, after);
    if !blocking.is_empty() {
        bail!(
            "the custom catalog would still hold entries Agent Stream refuses, which block every custom save: {} \
             (an id that is not 1 to {MAX_ID_LEN} letters, digits, '-', or '_', an id a built-in provider also has \
             in any case, or two custom ids that differ only in case); delete one whose id differs only in case \
             with `fabric agent-stream providers delete <id>`, and fix an id that isn't valid, or that exactly \
             matches a built-in id, in the dashboard's custom catalog",
            blocking.join(", ")
        );
    }
    Ok(())
}

/// The entries of the custom catalog `custom` that Agent Stream refuses in
/// any save, quoted for an error.
fn blocking_entries(
    built_in: &[Value],
    custom: &Value,
) -> Vec<String> {
    let providers = custom_providers(custom);
    providers
        .iter()
        .enumerate()
        .map(|(index, provider)| (index, enum_value(provider)))
        .filter(|(index, id)| {
            check_id(id).is_err()
                || built_in
                    .iter()
                    .any(|provider| enum_value(provider).eq_ignore_ascii_case(id))
                || providers
                    .iter()
                    .enumerate()
                    .any(|(other, provider)| other != *index && enum_value(provider).eq_ignore_ascii_case(id))
        })
        .map(|(_, id)| format!("'{}'", sanitize_for_terminal(id)))
        .collect()
}

/// The provider `id` from Agent Stream's answer to a custom catalog save,
/// which lists every custom provider it stored.
fn saved_custom_provider(
    answer: &Value,
    id: &str,
) -> Result<Value> {
    custom_providers(answer)
        .iter()
        .find(|provider| enum_value(provider) == id)
        .cloned()
        .with_context(|| format!("provider '{id}' was saved, but Agent Stream's answer did not include it"))
}

fn stale_message(id: &str) -> String {
    format!(
        "provider '{id}' was saved by someone else after it was read, so nothing was saved; run the command again to \
         change the new version"
    )
}

/// `providers delete`: deletes a built-in provider on its own, or sends the
/// custom catalog without a custom one.
async fn delete(
    client: &GatewayClient,
    id: &str,
    yes: bool,
    output: Output,
    prompter: &mut impl Prompter,
) -> Result<()> {
    let catalog = Catalog::read(client).await?;
    let built_in = catalog.built_in.clone();
    let same_built_in = built_in
        .iter()
        .map(enum_value)
        .find(|built_in| built_in.eq_ignore_ascii_case(id))
        .map(str::to_owned);
    let found = catalog.find(id)?;
    let remove = |providers: &mut Vec<Value>| providers.retain(|provider| enum_value(provider) != id);
    // A custom delete that the entries left behind would block is refused
    // before the question, not after a yes. `save_custom` checks again on a
    // fresh read, for a catalog changed meanwhile.
    if found.source == Source::Custom {
        refuse_blocking_entries(&built_in, &edited_custom(&found.custom, remove))?;
    }
    let question = async { Ok(delete_question(client, &found, same_built_in.as_deref(), id)) };
    let aborted = format!("Aborted. Provider '{}' was not deleted.", sanitize_whole(id));
    if !ask_first(prompter, yes, "delete", id, question, &aborted).await? {
        return Ok(());
    }
    let answer = match found.source {
        Source::BuiltIn => client
            .request(Method::DELETE, &entity_path(BUILT_IN_PATH, id), None)
            .await
            .map_err(|error| may_have_saved(error, id))?,
        Source::Custom => {
            edit_custom(client, id, &found.custom, remove).await?;
            json!({ "deleted": id })
        }
    };
    match output {
        Output::Table => {
            println!("{}", stream_confirmation_line("Deleted", &format!("{} provider", found.source.label()), id))
        }
        Output::Json => println!("{}", pretty_json_for_terminal(&answer)?),
    }
    Ok(())
}

/// The question `providers delete` asks: the provider, by name when it has
/// one, whether it is built-in or custom, and what deleting it does to the
/// surfaces that use it. `same_built_in` is the id of the built-in provider
/// whose id is `id` in any case, if there is one: Agent Stream ignores a
/// custom provider with that id, so deleting it stops no surface.
fn delete_question(
    client: &GatewayClient,
    found: &Found,
    same_built_in: Option<&str>,
    id: &str,
) -> String {
    let target = records::named_target(client, &found.provider, id);
    match (found.source, same_built_in) {
        (Source::BuiltIn, _) => format!(
            "Delete built-in provider {target}? Its surfaces keep working, without the catalog's prices and model \
             switches, until the next catalog refresh."
        ),
        (Source::Custom, Some(built_in)) => format!(
            "Delete custom provider {target}? Agent Stream ignores it, because built-in provider '{}' has the same \
             id in another case, so no surface stops working, and deleting it clears its block on custom saves.",
            sanitize_whole(built_in)
        ),
        (Source::Custom, None) => format!("Delete custom provider {target}? The surfaces that use it stop working."),
    }
}

/// What differs between the providers `before` and `after`. Models are
/// matched by `value` and endpoints by `path`, so a change to one names it,
/// such as `models[gpt-4o-mini].cost_per_1k_input`, and an added or removed
/// one shows whole. A list whose items can't be matched that way (an item
/// without the key, or a key twice), or whose only change is its order, is
/// compared whole.
fn provider_changes(
    before: &Value,
    after: &Value,
) -> Vec<Change> {
    const LISTS: [(&str, &str); 2] = [("models", "value"), ("endpoints", "path")];
    let without_lists = |provider: &Value| {
        let mut copy = provider.clone();
        if let Some(fields) = copy.as_object_mut() {
            for (list, _) in LISTS {
                fields.remove(list);
            }
        }
        copy
    };
    let mut changes = surface_validate::changes(&without_lists(before), &without_lists(after));
    for (list, key) in LISTS {
        let (old, new) = (before.get(list), after.get(list));
        if old == new {
            continue;
        }
        let keyed = |items: Option<&Value>| -> Option<Vec<(String, Value)>> {
            let items = match items {
                None => return Some(Vec::new()),
                Some(items) => items.as_array()?,
            };
            let mut seen = std::collections::BTreeSet::new();
            items
                .iter()
                .map(|item| {
                    let name = text_field(item, key);
                    (!name.is_empty() && seen.insert(name)).then(|| (name.to_owned(), item.clone()))
                })
                .collect()
        };
        let mut item_changes = Vec::new();
        if let (Some(old_items), Some(new_items)) = (keyed(old), keyed(new)) {
            for (name, item) in &old_items {
                let path = format!("{list}[{name}]");
                match new_items
                    .iter()
                    .find(|(other, _)| other == name)
                {
                    None => item_changes.push(Change {
                        path,
                        before: Some(item.clone()),
                        after: None,
                    }),
                    Some((_, new_item)) => item_changes.extend(
                        surface_validate::changes(item, new_item)
                            .into_iter()
                            .map(|change| Change {
                                path: format!("{path}.{}", change.path),
                                ..change
                            }),
                    ),
                }
            }
            for (name, item) in &new_items {
                if !old_items
                    .iter()
                    .any(|(other, _)| other == name)
                {
                    item_changes.push(Change {
                        path: format!("{list}[{name}]"),
                        before: None,
                        after: Some(item.clone()),
                    });
                }
            }
        }
        if item_changes.is_empty() {
            item_changes.push(Change {
                path: list.to_owned(),
                before: old.cloned(),
                after: new.cloned(),
            });
        }
        changes.extend(item_changes);
    }
    changes
}

/// What a dry run prints: the changes, or with --output json the changes and
/// the whole provider that would be saved.
fn preview(
    changes: &[Change],
    after: &Value,
    output: Output,
) -> Result<String> {
    match output {
        Output::Json => {
            let changes: Vec<Value> = changes
                .iter()
                .map(|change| json!({ "path": change.path, "before": change.before, "after": change.after }))
                .collect();
            pretty_json_for_terminal(&json!({ "dry_run": true, "changes": changes, "after": after }))
        }
        Output::Table => {
            let mut lines = vec!["Changes:".to_owned()];
            lines.extend(change_lines(changes));
            lines.push("\nDry run: nothing was saved.".to_owned());
            Ok(lines.join("\n"))
        }
    }
}

/// One line per changed field, `  path: old -> new`, or `  none`.
fn change_lines(changes: &[Change]) -> Vec<String> {
    if changes.is_empty() {
        return vec!["  none".to_owned()];
    }
    changes
        .iter()
        .map(|change| {
            format!(
                "  {}: {} -> {}",
                tables::flatten_capped(&change.path),
                describe(change.before.as_ref()),
                describe(change.after.as_ref())
            )
        })
        .collect()
}

fn describe(value: Option<&Value>) -> String {
    value.map_or_else(|| "(absent)".to_owned(), |value| tables::flatten_capped(&value.to_string()))
}

/// The row of `providers list` in table output: the dashboard's schema,
/// status, endpoint count, and model count, with the source and the ENABLED
/// the CLI already showed.
fn list_row(provider: &Value) -> Value {
    let count = |field: &str| {
        provider
            .get(field)
            .and_then(Value::as_array)
            .map_or(0, Vec::len)
    };
    // Agent Stream treats a provider with no `enabled` as on.
    let on = provider.get("enabled") != Some(&Value::Bool(false));
    json!({
        "enum_value": enum_value(provider),
        "name": text_field(provider, "name"),
        "source": text_field(provider, "source"),
        "api_schema": text_field(provider, "api_schema"),
        "enabled": if on { "yes" } else { "no" },
        "status": if on { "enabled" } else { "disabled" },
        "endpoint_count": count("endpoints"),
        "model_count": count("models"),
    })
}

/// The row of `providers models` in table output.
fn model_row(model: &Value) -> Value {
    let enabled = if model.get("enabled") == Some(&Value::Bool(false)) {
        "no"
    } else {
        "yes"
    };
    let mut row = json!({
        "value": text_field(model, "value"),
        "name": text_field(model, "name"),
        "enabled": enabled,
    });
    for price in ["cost_per_1k_input", "cost_per_1k_output"] {
        if let Some(value) = model.get(price) {
            row[price] = value.clone();
        }
    }
    row
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::{
        super::test_support::{
            Route, ScriptedPrompter, TEST_ACCESS_TOKEN, json_file, request_body, run_stream, saved_login,
            scripted_agent_stream, sends_bearer, start_lines, stream_args, test_client,
        },
        *,
    };

    const BUILT_IN: &str = r#"{"providers":[{"enum_value":"openai","name":"OpenAI","enabled":true,
        "models":[{"name":"GPT-4o mini","value":"gpt-4o-mini","cost_per_1k_input":0.00015},
                  {"name":"GPT-4o","value":"gpt-4o","enabled":false}]}]}"#;
    const BUILT_IN_LATER: &str = r#"{"providers":[{"enum_value":"openai","name":"OpenAI v2","enabled":true,
        "models":[{"name":"GPT-4o mini","value":"gpt-4o-mini","cost_per_1k_input":0.00015},
                  {"name":"GPT-4o","value":"gpt-4o","enabled":false}]}]}"#;
    const CUSTOM: &str = r#"{"raw":"{\"providers\":[{\"enum_value\":\"acme\",\"name\":\"Acme\",\"models\":[{\"name\":\"A\",\"value\":\"a\"}]},{\"enum_value\":\"other\",\"name\":\"Other\",\"extra\":1}]}","providers":[]}"#;
    const CUSTOM_LATER: &str =
        r#"{"raw":"{\"providers\":[{\"enum_value\":\"acme\",\"name\":\"Acme 2\"}]}","providers":[]}"#;

    const GET_BUILT_IN: Route = ("GET /api/v1/llm-providers", "HTTP/1.1 200 OK", BUILT_IN);
    const GET_CUSTOM: Route = ("GET /api/v1/llm-providers/custom", "HTTP/1.1 200 OK", CUSTOM);
    const PUT_CUSTOM: Route = ("PUT /api/v1/llm-providers/custom", "HTTP/1.1 200 OK", r#"{"providers":[]}"#);
    const PUT_OPENAI: Route = ("PUT /api/v1/llm-providers/openai", "HTTP/1.1 200 OK", "{}");

    async fn run_providers(
        words: &[&str],
        routes: Vec<Route>,
    ) -> (Result<()>, Arc<Mutex<Vec<String>>>) {
        let (host, requests) = scripted_agent_stream(routes).await;
        let (saved, credentials) = saved_login(&host, TEST_ACCESS_TOKEN);
        let result = run_stream(words, saved, &credentials).await;
        (result, requests)
    }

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

    fn sent_writes(requests: &Arc<Mutex<Vec<String>>>) -> usize {
        start_lines(requests)
            .iter()
            .filter(|line| line.starts_with("PUT") || line.starts_with("DELETE"))
            .count()
    }

    #[tokio::test]
    async fn list_reads_both_stores_with_the_token() {
        let (result, requests) = run_providers(&["providers", "list"], vec![GET_BUILT_IN, GET_CUSTOM]).await;
        result.unwrap();
        assert_eq!(
            start_lines(&requests),
            ["GET /api/v1/llm-providers HTTP/1.1", "GET /api/v1/llm-providers/custom HTTP/1.1"]
        );
        assert!(sends_bearer(&requests.lock().unwrap()[0], TEST_ACCESS_TOKEN));
    }

    #[test]
    fn the_list_marks_each_provider_with_its_source_and_reads_custom_from_the_raw_document() {
        let catalog = Catalog {
            built_in: serde_json::from_str::<Value>(BUILT_IN).unwrap()["providers"]
                .as_array()
                .unwrap()
                .clone(),
            custom: serde_json::from_str(
                serde_json::from_str::<Value>(CUSTOM).unwrap()["raw"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap(),
        };
        let rows: Vec<Value> = catalog
            .listed()
            .iter()
            .map(|(_, row)| list_row(row))
            .collect();
        assert_eq!(
            rows,
            [
                json!({"enum_value":"openai","name":"OpenAI","source":"built-in","api_schema":"","enabled":"yes",
                    "status":"enabled","endpoint_count":0,"model_count":2}),
                json!({"enum_value":"acme","name":"Acme","source":"custom","api_schema":"","enabled":"yes",
                    "status":"enabled","endpoint_count":0,"model_count":1}),
                json!({"enum_value":"other","name":"Other","source":"custom","api_schema":"","enabled":"yes",
                    "status":"enabled","endpoint_count":0,"model_count":0}),
            ]
        );
        assert!(catalog.has_id("OpenAI"));
        assert!(!catalog.has_id("new"));
    }

    #[test]
    fn the_list_table_shows_the_schema_status_and_endpoint_count_as_the_dashboard_does() {
        let rows = vec![
            list_row(&json!({"enum_value": "openai", "name": "OpenAI", "source": "built-in", "api_schema": "openai",
                "endpoints": [{"path": "/v1/chat/completions"}, {"path": "/v1/embeddings"}], "models": [{}]})),
            list_row(&json!({"enum_value": "acme", "name": "Acme", "source": "custom", "enabled": false})),
        ];

        assert_eq!(
            tables::render_list(&tables::AGENT_STREAM_PROVIDERS, &rows),
            [
                "ID      NAME    SOURCE    SCHEMA  ENABLED  STATUS    ENDPOINTS  MODELS",
                "openai  OpenAI  built-in  openai  yes      enabled   2          1",
                "acme    Acme    custom    -       no       disabled  0          0",
            ]
        );
    }

    #[tokio::test]
    async fn create_adds_the_provider_to_the_custom_catalog_after_a_second_read() {
        let (result, requests) = run_providers(
            &["providers", "create", "--id", "new-llm", "--name", "New", "--base-url", "https://llm.example"],
            vec![GET_BUILT_IN, GET_CUSTOM, PUT_CUSTOM],
        )
        .await;
        result.unwrap();
        assert_eq!(
            start_lines(&requests),
            [
                "GET /api/v1/llm-providers HTTP/1.1",
                "GET /api/v1/llm-providers/custom HTTP/1.1",
                "GET /api/v1/llm-providers HTTP/1.1",
                "GET /api/v1/llm-providers/custom HTTP/1.1",
                "PUT /api/v1/llm-providers/custom HTTP/1.1",
            ]
        );
        let sent = body_of(&requests, 4);
        let providers = sent["providers"]
            .as_array()
            .unwrap();
        assert_eq!(providers.len(), 3);
        assert_eq!(providers[1], json!({"enum_value":"other","name":"Other","extra":1}));
        assert_eq!(
            providers[2],
            json!({"enum_value":"new-llm","name":"New","default_base_url":"https://llm.example","enabled":true})
        );
    }

    #[tokio::test]
    async fn create_refuses_an_id_in_use_in_any_case_and_a_dry_run_sends_nothing() {
        let (result, requests) = run_providers(
            &["providers", "create", "--id", "OpenAI", "--name", "Copy"],
            vec![GET_BUILT_IN, GET_CUSTOM, PUT_CUSTOM],
        )
        .await;
        let text = error_text(result);
        assert!(text.contains("already has a provider 'OpenAI' in another case; choose another id"), "{text}");
        assert_eq!(sent_writes(&requests), 0);

        let (result, requests) = run_providers(
            &["providers", "create", "--id", "new-llm", "--name", "New", "--dry-run"],
            vec![GET_BUILT_IN, GET_CUSTOM, PUT_CUSTOM],
        )
        .await;
        result.unwrap();
        assert_eq!(sent_writes(&requests), 0);
    }

    #[tokio::test]
    async fn create_refuses_an_id_that_exists_exactly_and_says_how_to_see_it() {
        for id in ["acme"] {
            let (result, requests) = run_providers(
                &["providers", "create", "--id", id, "--name", "Again"],
                vec![GET_BUILT_IN, GET_CUSTOM, PUT_CUSTOM],
            )
            .await;
            let text = error_text(result);
            assert!(text.contains(&format!("provider '{id}' already exists")), "{text}");
            assert!(text.contains(&format!("`fabric agent-stream providers get {id}`")), "{text}");
            assert!(!text.contains("choose another id"), "{text}");
            assert_eq!(sent_writes(&requests), 0);
        }
    }

    #[tokio::test]
    async fn create_with_a_built_in_id_says_it_is_built_in_not_from_an_earlier_run() {
        let (result, requests) = run_providers(
            &["providers", "create", "--id", "openai", "--name", "Again"],
            vec![GET_BUILT_IN, GET_CUSTOM, PUT_CUSTOM],
        )
        .await;
        let text = error_text(result);
        assert!(text.contains("'openai' is a built-in provider; choose another id"), "{text}");
        assert!(text.contains("the next catalog refresh undoes that change"), "{text}");
        assert!(!text.contains("earlier run"), "{text}");
        assert_eq!(sent_writes(&requests), 0);
    }

    #[tokio::test]
    async fn a_proxy_502_or_504_after_a_change_is_said_to_have_maybe_saved() {
        for status in ["HTTP/1.1 502 Bad Gateway", "HTTP/1.1 504 Gateway Timeout"] {
            let (result, _) = run_providers(
                &["providers", "delete", "openai", "--yes"],
                vec![GET_BUILT_IN, GET_CUSTOM, ("DELETE /api/v1/llm-providers/openai", status, "<html>timeout</html>")],
            )
            .await;
            let text = error_text(result);
            assert!(text.contains("may have saved it"), "{status}: {text}");
        }
    }

    #[tokio::test]
    async fn create_refuses_a_provider_agent_stream_would_refuse_before_reading_anything() {
        for (document, expected) in [
            (r#"{"name":"X"}"#, "`enum_value`"),
            (r#"{"enum_value":"bad id","name":"X"}"#, "provider id 'bad id'"),
            (r#"{"enum_value":"x","name":" "}"#, "`name` that is not blank"),
            (r#"{"enum_value":"x","name":"X","api_key_validation":"always"}"#, "mandatory, optional, or none"),
            (r#"{"enum_value":"x","name":"X","models":[{"name":"M"}]}"#, "`value`"),
            (r#"{"enum_value":"x","name":"X","endpoints":[{"name":"E"}]}"#, "`path`"),
            (
                r#"{"enum_value":"x","name":"X","models":[{"name":"M","value":"m","cost_per_1k_output":101}]}"#,
                "from 0 to 100",
            ),
        ] {
            let file = json_file(document);
            let (result, requests) =
                run_providers(&["providers", "create", "--file", file.path().to_str().unwrap()], vec![]).await;
            assert!(error_text(result).contains(expected), "{document}");
            assert!(start_lines(&requests).is_empty(), "{document}");
        }
    }

    const PROVIDER_KEY: &str = "sk-proj-0123456789abcdef0123456789abcdef";

    /// A credential with no shape of its own, found only by where it sits.
    const PLAIN_SECRET: &str = "plain-do-not-print";

    #[tokio::test]
    async fn create_refuses_a_field_that_may_hold_a_credential_without_printing_it() {
        for (field, document) in [
            ("api_key", json!({"enum_value":"x","name":"X","api_key":PROVIDER_KEY})),
            ("apiKey", json!({"enum_value":"x","name":"X","apiKey":PROVIDER_KEY})),
            ("key2", json!({"enum_value":"x","name":"X","key2":PROVIDER_KEY})),
            ("settings.token", json!({"enum_value":"x","name":"X","settings":{"token":PROVIDER_KEY}})),
            (
                "models[0].api_keys[0]",
                json!({"enum_value":"x","name":"X","models":[{"name":"M","value":"m","api_keys":[PROVIDER_KEY]}]}),
            ),
            (
                "default_base_url",
                json!({"enum_value":"x","name":"X","default_base_url":format!("https://user:{PROVIDER_KEY}@llm.example")}),
            ),
            (
                "hero.headers[0]",
                json!({"enum_value":"x","name":"X","hero":{"headers":[format!("Authorization: Bearer {PROVIDER_KEY}")]}}),
            ),
            ("extra", json!({"enum_value":"x","name":"X","extra":PROVIDER_KEY})),
            (
                "headers[0].value",
                json!({"enum_value":"x","name":"X","headers":[{"name":"x-api-key","value":PROVIDER_KEY}]}),
            ),
            ("azure_key", json!({"enum_value":"x","name":"X","azure_key":PLAIN_SECRET})),
            ("github_token", json!({"enum_value":"x","name":"X","github_token":PLAIN_SECRET})),
            ("webhook_secret", json!({"enum_value":"x","name":"X","webhook_secret":PLAIN_SECRET})),
            ("credential", json!({"enum_value":"x","name":"X","credential":PLAIN_SECRET})),
            ("api_key.value", json!({"enum_value":"x","name":"X","api_key":{"value":PLAIN_SECRET}})),
            ("secrets.primary", json!({"enum_value":"x","name":"X","secrets":{"primary":PLAIN_SECRET}})),
            ("credentials.openai", json!({"enum_value":"x","name":"X","credentials":{"openai":PLAIN_SECRET}})),
            (
                "query_params[0].value",
                json!({"enum_value":"x","name":"X","query_params":[{"key":"api-key","value":PLAIN_SECRET}]}),
            ),
        ] {
            let file = json_file(&document.to_string());
            let (result, requests) =
                run_providers(&["providers", "create", "--file", file.path().to_str().unwrap()], vec![]).await;
            let text = error_text(result);
            assert!(
                text.starts_with(&format!("the provider's `{field}` looks like it holds a credential")),
                "{field}: {text}"
            );
            assert!(!text.contains(PROVIDER_KEY), "{field}: {text}");
            assert!(!text.contains(PLAIN_SECRET), "{field}: {text}");
            assert!(start_lines(&requests).is_empty(), "{field}");
        }
    }

    #[tokio::test]
    async fn update_refuses_a_key_given_with_set() {
        let (result, requests) = run_providers(
            &["providers", "update", "acme", "--set", &format!("api_key={PROVIDER_KEY}")],
            vec![GET_BUILT_IN, GET_CUSTOM, PUT_CUSTOM],
        )
        .await;
        let text = error_text(result);
        assert!(text.starts_with("the provider's `api_key` looks like it holds a credential"), "{text}");
        assert!(!text.contains(PROVIDER_KEY), "{text}");
        assert_eq!(sent_writes(&requests), 0);
    }

    /// A built-in catalog whose `openai` holds a key-like field, as a catalog
    /// refresh or the dashboard could leave it.
    const BUILT_IN_WITH_KEY: &str = r#"{"providers":[{"enum_value":"openai","name":"OpenAI","enabled":true,
        "api_key":"sk-proj-0123456789abcdef0123456789abcdef",
        "models":[{"name":"GPT-4o mini","value":"gpt-4o-mini"}]}]}"#;

    /// A custom catalog whose `acme` holds a key-like field.
    const CUSTOM_WITH_KEY: &str = r#"{"raw":"{\"providers\":[{\"enum_value\":\"acme\",\"name\":\"Acme\",\"api_key\":\"sk-proj-0123456789abcdef0123456789abcdef\"}]}","providers":[]}"#;

    #[test]
    fn a_provider_holding_a_key_gets_a_warning_naming_the_path_and_never_the_value() {
        let provider = json!({"enum_value": "acme", "name": "Acme", "api_key": PROVIDER_KEY});
        let custom = held_credential_warning(&provider, false).unwrap();
        let built_in = held_credential_warning(&provider, true).unwrap();
        let in_a_list = held_credential_warning(&json!({"enum_value": "acme", "keys": [PROVIDER_KEY]}), false).unwrap();

        assert_eq!(
            custom,
            "warning: provider 'acme' holds a field that looks like a credential at `api_key`; rotate that key, then \
             remove the field with `fabric agent-stream providers update acme --unset api_key`"
        );
        assert!(built_in.contains("comes from the catalog Agent Stream ships"), "{built_in}");
        assert!(!built_in.contains("--unset api_key"), "{built_in}");
        assert!(in_a_list.ends_with("providers update acme --file`"), "{in_a_list}");
        for warning in [custom, built_in, in_a_list] {
            assert!(!warning.contains(PROVIDER_KEY), "{warning}");
        }
        assert_eq!(held_credential_warning(&json!({"enum_value": "acme", "max_tokens": 10}), false), None);
    }

    #[tokio::test]
    async fn set_price_on_a_built_in_provider_already_holding_a_key_sends_the_change() {
        let get_built_in = ("GET /api/v1/llm-providers", "HTTP/1.1 200 OK", BUILT_IN_WITH_KEY);
        let (result, requests) = run_providers(
            &["providers", "set-price", "openai", "gpt-4o-mini", "--input-price", "0.5", "--output-price", "1.5"],
            vec![get_built_in, GET_CUSTOM, PUT_OPENAI],
        )
        .await;

        result.unwrap();
        assert_eq!(sent_writes(&requests), 1);
        let sent = body_of(&requests, 3);
        assert_eq!(sent["models"][0]["cost_per_1k_input"], json!(0.5));
        assert_eq!(sent["api_key"], json!(PROVIDER_KEY));
    }

    #[tokio::test]
    async fn update_refuses_a_new_value_for_a_key_the_built_in_provider_already_holds() {
        let get_built_in = ("GET /api/v1/llm-providers", "HTTP/1.1 200 OK", BUILT_IN_WITH_KEY);
        let new_key = "sk-proj-ffffffffffffffffffffffffffffffff";
        let (result, requests) = run_providers(
            &["providers", "update", "openai", "--set", &format!("api_key={new_key}")],
            vec![get_built_in, GET_CUSTOM, PUT_OPENAI],
        )
        .await;

        let text = error_text(result);
        assert!(text.starts_with("the provider's `api_key` looks like it holds a credential"), "{text}");
        assert!(!text.contains(new_key) && !text.contains(PROVIDER_KEY), "{text}");
        assert!(!text.contains("--unset"), "{text}");
        assert_eq!(sent_writes(&requests), 0);
    }

    #[tokio::test]
    async fn update_of_another_field_on_a_custom_provider_already_holding_a_key_is_saved() {
        let get_custom = ("GET /api/v1/llm-providers/custom", "HTTP/1.1 200 OK", CUSTOM_WITH_KEY);
        let (result, requests) = run_providers(
            &["providers", "update", "acme", "--set", "name=Acme 2"],
            vec![GET_BUILT_IN, get_custom, PUT_CUSTOM],
        )
        .await;

        result.unwrap();
        assert_eq!(sent_writes(&requests), 1);
        let sent = body_of(&requests, 4);
        assert_eq!(sent["providers"][0]["name"], json!("Acme 2"));
    }

    #[tokio::test]
    async fn create_dry_run_takes_token_counts_and_parameter_keys_for_what_they_are() {
        let document = json!({
            "enum_value": "thinker", "name": "Thinker",
            "models": [{
                "name": "T", "value": "t", "context_window_tokens": 200000, "cost_per_1m_tokens": 3.0,
                "request_profile": {
                    "required_params": {"thinking": {"type": "enabled", "budget_tokens": 2048}},
                    "param_aliases": {"max_tokens": "max_completion_tokens"}
                },
                "model_parameters": [{"key": "temperature"}, {"max_tokens": {"min": 1, "max": 4096}}]
            }]
        });
        let file = json_file(&document.to_string());

        let (result, requests) = run_providers(
            &["providers", "create", "--file", file.path().to_str().unwrap(), "--dry-run"],
            vec![GET_BUILT_IN, GET_CUSTOM],
        )
        .await;

        result.unwrap();
        assert_eq!(sent_writes(&requests), 0);
    }

    #[test]
    fn the_catalog_s_own_fields_are_not_taken_for_a_credential() {
        let provider = json!({
            "enum_value": "acme", "name": "Acme", "enabled": true, "description": "Needs an API key",
            "api_schema": "openai", "api_version_prefix": "/v1", "default_base_url": "https://llm.acme.example",
            "api_key_label": "API key", "api_key_required": true, "api_key_validation": "mandatory",
            "requires_forward_caller_token": false, "filter_tag": "llm", "icon": "acme.svg",
            "hero": {"logo_path": "acme.svg", "width": 40, "height": 40},
            "provider_capabilities": {"supports_json_mode": true, "supports_realtime": false},
            "rate_limiting": {"requests_per_minute": 60, "tokens_per_minute": 90000},
            "endpoints": [{"name": "Chat", "path": "/chat/completions", "is_default": true, "capabilities": ["chat"]}],
            "models": [{
                "name": "A", "value": "a", "enabled": true, "cost_per_1k_input": 0.1, "cost_per_1k_output": 0.2,
                "zero_price_confirmed": false, "max_input_tokens": 128000, "max_output_tokens": 4096,
                "request_profile": {"unsupported_params": ["top_p"], "reasoning": {"type": "effort"},
                    "param_aliases": {"max_tokens": "max_completion_tokens"}, "required_params": {"max_tokens": 4096}},
                "model_parameters": [{"label": "Max tokens", "min": 1, "max": 4096, "step": 1, "default": 1024}]
            }]
        });

        check_provider(&provider).unwrap();
        refuse_new_credential(None, &provider).unwrap();
    }

    #[tokio::test]
    async fn disable_model_on_a_built_in_provider_replaces_that_provider_only() {
        let (result, requests) = run_providers(
            &["providers", "disable-model", "openai", "gpt-4o-mini"],
            vec![GET_BUILT_IN, GET_CUSTOM, PUT_OPENAI],
        )
        .await;
        result.unwrap();
        let lines = start_lines(&requests);
        assert_eq!(lines.len(), 4, "{lines:?}");
        assert_eq!(lines[3], "PUT /api/v1/llm-providers/openai HTTP/1.1");
        let sent = body_of(&requests, 3);
        assert_eq!(sent["models"][0]["enabled"], json!(false));
        assert_eq!(sent["models"][0]["cost_per_1k_input"], json!(0.00015));
    }

    #[tokio::test]
    async fn set_price_on_a_custom_provider_sends_the_whole_custom_catalog_with_only_that_model_changed() {
        let (result, requests) = run_providers(
            &["providers", "set-price", "acme", "a", "--input-price", "0.5", "--output-price", "1.5"],
            vec![GET_BUILT_IN, GET_CUSTOM, PUT_CUSTOM],
        )
        .await;
        result.unwrap();
        let lines = start_lines(&requests);
        assert_eq!(lines[4], "PUT /api/v1/llm-providers/custom HTTP/1.1");
        assert_eq!(
            body_of(&requests, 4),
            json!({"providers":[
                {"enum_value":"acme","name":"Acme","models":[{"name":"A","value":"a","cost_per_1k_input":0.5,"cost_per_1k_output":1.5}]},
                {"enum_value":"other","name":"Other","extra":1}]})
        );
    }

    #[tokio::test]
    async fn a_price_out_of_range_or_an_unknown_model_is_refused_before_saving() {
        let (result, requests) = run_providers(
            &["providers", "set-price", "acme", "a", "--input-price", "250"],
            vec![GET_BUILT_IN, GET_CUSTOM],
        )
        .await;
        assert!(error_text(result).contains("from 0 to 100"));
        assert!(start_lines(&requests).is_empty());

        let (result, requests) =
            run_providers(&["providers", "enable-model", "acme", "nope"], vec![GET_BUILT_IN, GET_CUSTOM]).await;
        assert!(error_text(result).contains("has no model 'nope'"));
        assert_eq!(sent_writes(&requests), 0);
    }

    #[tokio::test]
    async fn a_store_saved_after_it_was_read_stops_the_save() {
        let (result, requests) = run_providers(
            &["providers", "update", "acme", "--set", "description=x"],
            vec![
                GET_BUILT_IN,
                GET_CUSTOM,
                ("GET /api/v1/llm-providers/custom", "HTTP/1.1 200 OK", CUSTOM_LATER),
                PUT_CUSTOM,
            ],
        )
        .await;
        assert!(error_text(result).contains("custom catalog was saved by someone else"));
        assert_eq!(sent_writes(&requests), 0);

        let (result, requests) = run_providers(
            &["providers", "enable-model", "openai", "gpt-4o"],
            vec![
                GET_BUILT_IN,
                GET_CUSTOM,
                ("GET /api/v1/llm-providers", "HTTP/1.1 200 OK", BUILT_IN_LATER),
                PUT_OPENAI,
            ],
        )
        .await;
        assert!(error_text(result).contains("provider 'openai' was saved by someone else"));
        assert_eq!(sent_writes(&requests), 0);
    }

    #[tokio::test]
    async fn update_flags_can_t_name_a_list_item_or_the_id_and_a_file_can_t_rename() {
        for (flag, expected) in [
            ("models[a].enabled=false", "can't name a list item"),
            ("models.0.enabled=false", "can't name a list item"),
            ("enum_value=renamed", "can't change `enum_value`"),
        ] {
            let (result, requests) =
                run_providers(&["providers", "update", "acme", "--set", flag], vec![GET_BUILT_IN, GET_CUSTOM]).await;
            assert!(error_text(result).contains(expected), "{flag}");
            assert!(start_lines(&requests).is_empty(), "{flag}: checked before anything is read");
        }
        let file = json_file(r#"{"enum_value":"renamed","name":"Acme"}"#);
        let (result, requests) = run_providers(
            &["providers", "update", "acme", "--file", file.path().to_str().unwrap()],
            vec![GET_BUILT_IN, GET_CUSTOM],
        )
        .await;
        assert!(error_text(result).contains("enum_value must be 'acme'"));
        assert_eq!(sent_writes(&requests), 0);
    }

    #[tokio::test]
    async fn update_with_no_change_or_a_dry_run_sends_nothing() {
        for words in [
            &["providers", "update", "acme", "--set", "name=Acme"][..],
            &["providers", "update", "acme", "--set", "name=New", "--dry-run"],
        ] {
            let (result, requests) = run_providers(words, vec![GET_BUILT_IN, GET_CUSTOM, PUT_CUSTOM]).await;
            result.unwrap();
            assert_eq!(start_lines(&requests).len(), 2, "{words:?}");
        }
    }

    #[tokio::test]
    async fn delete_uses_the_route_of_the_store_the_provider_is_in() {
        let (result, requests) = run_providers(
            &["providers", "delete", "openai", "--yes"],
            vec![
                GET_BUILT_IN,
                GET_CUSTOM,
                ("DELETE /api/v1/llm-providers/openai", "HTTP/1.1 200 OK", r#"{"deleted":"openai"}"#),
            ],
        )
        .await;
        result.unwrap();
        assert_eq!(start_lines(&requests)[2], "DELETE /api/v1/llm-providers/openai HTTP/1.1");

        let (result, requests) =
            run_providers(&["providers", "delete", "acme", "--yes"], vec![GET_BUILT_IN, GET_CUSTOM, PUT_CUSTOM]).await;
        result.unwrap();
        assert_eq!(body_of(&requests, 4), json!({"providers":[{"enum_value":"other","name":"Other","extra":1}]}));
    }

    #[tokio::test]
    async fn a_custom_catalog_that_is_not_json_is_reported_and_nothing_is_saved() {
        let broken = r#"{"raw":"{not json","providers":[]}"#;
        let (result, requests) = run_providers(
            &["providers", "list"],
            vec![GET_BUILT_IN, ("GET /api/v1/llm-providers/custom", "HTTP/1.1 200 OK", broken)],
        )
        .await;
        assert!(error_text(result).contains("custom catalog is not valid JSON"));
        assert_eq!(sent_writes(&requests), 0);
    }

    #[tokio::test]
    async fn get_finds_a_custom_provider_and_an_unknown_one_is_refused() {
        let (result, _) = run_providers(&["providers", "get", "acme"], vec![GET_BUILT_IN, GET_CUSTOM]).await;
        result.unwrap();
        let (result, _) = run_providers(&["providers", "get", "nope"], vec![GET_BUILT_IN, GET_CUSTOM]).await;
        assert!(error_text(result).contains("has no provider 'nope'"));
    }

    #[tokio::test]
    async fn an_update_file_for_a_built_in_provider_replaces_it() {
        let file = json_file(r#"{"enum_value":"openai","name":"OpenAI","description":"new","models":[]}"#);
        let (result, requests) = run_providers(
            &["providers", "update", "openai", "--file", file.path().to_str().unwrap()],
            vec![GET_BUILT_IN, GET_CUSTOM, PUT_OPENAI],
        )
        .await;
        result.unwrap();
        assert_eq!(
            body_of(&requests, 3),
            json!({"enum_value":"openai","name":"OpenAI","description":"new","models":[]})
        );
    }

    #[tokio::test]
    async fn a_second_model_with_the_same_value_is_refused() {
        let (result, requests) = run_providers(
            &["providers", "update", "acme", "--add", r#"models={"name":"Other name","value":"a"}"#],
            vec![GET_BUILT_IN, GET_CUSTOM, PUT_CUSTOM],
        )
        .await;
        assert!(error_text(result).contains("two models with the value 'a'"));
        assert_eq!(sent_writes(&requests), 0);
    }

    #[tokio::test]
    async fn a_custom_entry_whose_id_a_built_in_has_in_another_case_blocks_custom_saves_until_deleted() {
        let clashing = r#"{"raw":"{\"providers\":[{\"enum_value\":\"acme\",\"name\":\"Acme\"},{\"enum_value\":\"OPENAI\",\"name\":\"Copy\"}]}","providers":[]}"#;
        let get_clashing: Route = ("GET /api/v1/llm-providers/custom", "HTTP/1.1 200 OK", clashing);
        let routes = || {
            vec![
                GET_BUILT_IN,
                get_clashing,
                PUT_CUSTOM,
                PUT_OPENAI,
                ("DELETE /api/v1/llm-providers/openai", "HTTP/1.1 200 OK", r#"{"deleted":"openai"}"#),
            ]
        };

        // A custom save that would keep the clashing entry is refused, naming it.
        let (result, requests) =
            run_providers(&["providers", "update", "acme", "--set", "description=x"], routes()).await;
        let text = error_text(result);
        assert!(text.contains("block every custom save: 'OPENAI'"), "{text}");
        assert_eq!(sent_writes(&requests), 0);

        // A dry run of an update or a create is refused the same way.
        for words in [
            &["providers", "update", "acme", "--set", "description=x", "--dry-run"][..],
            &["providers", "create", "--id", "new-llm", "--name", "New", "--dry-run"],
        ] {
            let (result, requests) = run_providers(words, routes()).await;
            let text = error_text(result);
            assert!(text.contains("block every custom save: 'OPENAI'"), "{words:?}: {text}");
            assert_eq!(sent_writes(&requests), 0, "{words:?}");
        }

        // Deleting the clashing entry is allowed, and sends the catalog without it.
        let (result, requests) = run_providers(&["providers", "delete", "OPENAI", "--yes"], routes()).await;
        result.unwrap();
        let lines = start_lines(&requests);
        assert_eq!(lines.last().unwrap(), "PUT /api/v1/llm-providers/custom HTTP/1.1");
        assert_eq!(body_of(&requests, lines.len() - 1), json!({"providers":[{"enum_value":"acme","name":"Acme"}]}));

        // Changes to the built-in provider never touch the custom catalog, so they go ahead.
        let (result, requests) =
            run_providers(&["providers", "disable-model", "openai", "gpt-4o-mini"], routes()).await;
        result.unwrap();
        assert_eq!(
            start_lines(&requests)
                .last()
                .unwrap(),
            "PUT /api/v1/llm-providers/openai HTTP/1.1"
        );

        // Reads match the id exactly.
        let catalog = || Catalog {
            built_in: serde_json::from_str::<Value>(BUILT_IN).unwrap()["providers"]
                .as_array()
                .unwrap()
                .clone(),
            custom: json!({"providers":[{"enum_value":"OPENAI","name":"Copy"}]}),
        };
        assert_eq!(
            catalog()
                .find_to_read("openai")
                .unwrap()
                .source,
            Source::BuiltIn
        );
        let custom = catalog()
            .find_to_read("OPENAI")
            .unwrap();
        assert_eq!(custom.source, Source::Custom);
        assert_eq!(custom.provider["name"], json!("Copy"));
    }

    #[test]
    fn an_id_both_stores_have_exactly_is_refused_for_changes() {
        let catalog = Catalog {
            built_in: serde_json::from_str::<Value>(BUILT_IN).unwrap()["providers"]
                .as_array()
                .unwrap()
                .clone(),
            custom: json!({"providers":[{"enum_value":"openai","name":"Copy"}]}),
        };
        let text = format!(
            "{:#}",
            catalog
                .find("openai")
                .unwrap_err()
        );
        assert!(text.contains("names both a built-in provider and a custom one"), "{text}");
    }

    #[test]
    fn blocking_entries_name_bad_ids_built_in_ids_and_custom_ids_twice_ignoring_case() {
        let built_in = vec![json!({"enum_value":"openai"})];
        let custom = json!({"providers":[
            {"enum_value":"ok"}, {"enum_value":"bad id"}, {"enum_value":"OpenAI"},
            {"enum_value":"dup"}, {"enum_value":"DUP"}]});
        assert_eq!(blocking_entries(&built_in, &custom), ["'bad id'", "'OpenAI'", "'dup'", "'DUP'"]);
        assert!(blocking_entries(&built_in, &json!({"providers":[{"enum_value":"ok"}]})).is_empty());
    }

    #[tokio::test]
    async fn enabling_a_model_enabled_by_default_sends_nothing() {
        let (result, requests) = run_providers(
            &["providers", "enable-model", "openai", "gpt-4o-mini"],
            vec![GET_BUILT_IN, GET_CUSTOM, PUT_OPENAI],
        )
        .await;
        result.unwrap();
        assert_eq!(sent_writes(&requests), 0);
        assert_eq!(start_lines(&requests).len(), 2);
    }

    #[test]
    fn a_dry_run_in_json_shows_dry_run_the_changes_and_the_whole_provider() {
        let before = json!({"enum_value":"acme","name":"Acme"});
        let after = json!({"enum_value":"acme","name":"Acme","description":"x"});
        let changes = surface_validate::changes(&before, &after);
        let printed: Value = serde_json::from_str(&preview(&changes, &after, Output::Json).unwrap()).unwrap();
        assert_eq!(
            printed,
            json!({"dry_run":true,"changes":[{"path":"description","before":null,"after":"x"}],"after":after})
        );
        let table = preview(&changes, &after, Output::Table).unwrap();
        assert_eq!(table, "Changes:\n  description: (absent) -> \"x\"\n\nDry run: nothing was saved.");
    }

    #[tokio::test]
    async fn an_empty_custom_catalog_reads_as_no_custom_providers() {
        let (result, _) = run_providers(
            &["providers", "get", "openai"],
            vec![
                GET_BUILT_IN,
                ("GET /api/v1/llm-providers/custom", "HTTP/1.1 200 OK", r#"{"raw":"  ","providers":[]}"#),
            ],
        )
        .await;
        result.unwrap();
    }

    #[tokio::test]
    async fn create_saves_enabled_unless_disabled_or_set_by_the_file() {
        let last_provider = |requests: &Arc<Mutex<Vec<String>>>| {
            let index = start_lines(requests).len() - 1;
            body_of(requests, index)["providers"][2].clone()
        };
        let (result, requests) = run_providers(
            &["providers", "create", "--id", "off-llm", "--name", "Off", "--disabled"],
            vec![GET_BUILT_IN, GET_CUSTOM, PUT_CUSTOM],
        )
        .await;
        result.unwrap();
        assert_eq!(last_provider(&requests), json!({"enum_value":"off-llm","name":"Off","enabled":false}));

        let file = json_file(r#"{"enum_value":"file-llm","name":"File","enabled":false}"#);
        let (result, requests) = run_providers(
            &["providers", "create", "--file", file.path().to_str().unwrap()],
            vec![GET_BUILT_IN, GET_CUSTOM, PUT_CUSTOM],
        )
        .await;
        result.unwrap();
        assert_eq!(last_provider(&requests)["enabled"], json!(false));

        let file = json_file(r#"{"enum_value":"plain-llm","name":"Plain"}"#);
        let (result, requests) = run_providers(
            &["providers", "create", "--file", file.path().to_str().unwrap()],
            vec![GET_BUILT_IN, GET_CUSTOM, PUT_CUSTOM],
        )
        .await;
        result.unwrap();
        assert_eq!(last_provider(&requests)["enabled"], json!(true));
    }

    #[test]
    fn model_and_endpoint_changes_name_the_item_they_change() {
        let before = json!({"enum_value":"openai","name":"OpenAI",
            "models":[{"name":"Mini","value":"gpt-4o-mini","cost_per_1k_input":0.00015,"cost_per_1k_output":0.0006},
                      {"name":"Old","value":"old"}],
            "endpoints":[{"name":"Chat","path":"/v1/chat"}]});
        let mut after = before.clone();
        after["models"][0]["cost_per_1k_input"] = json!(0.0002);
        after["models"][1] = json!({"name":"New","value":"new"});
        after["endpoints"][0]["name"] = json!("Chat completions");
        let changes = provider_changes(&before, &after);
        assert_eq!(
            change_lines(&changes),
            [
                "  models[gpt-4o-mini].cost_per_1k_input: 0.00015 -> 0.0002",
                "  models[old]: {\"name\":\"Old\",\"value\":\"old\"} -> (absent)",
                "  models[new]: (absent) -> {\"name\":\"New\",\"value\":\"new\"}",
                "  endpoints[/v1/chat].name: \"Chat\" -> \"Chat completions\"",
            ]
        );
        let printed: Value = serde_json::from_str(&preview(&changes, &after, Output::Json).unwrap()).unwrap();
        assert_eq!(
            printed["changes"][0],
            json!({"path":"models[gpt-4o-mini].cost_per_1k_input","before":0.00015,"after":0.0002})
        );

        // A list whose only change is its order is shown whole.
        let mut reordered = before.clone();
        reordered["models"] = json!([before["models"][1], before["models"][0]]);
        assert_eq!(provider_changes(&before, &reordered)[0].path, "models");
    }

    #[tokio::test]
    async fn a_set_price_dry_run_names_the_model_and_saves_nothing() {
        let (result, requests) = run_providers(
            &["providers", "set-price", "acme", "a", "--input-price", "0.5", "--output-price", "1.5", "--dry-run"],
            vec![GET_BUILT_IN, GET_CUSTOM, PUT_CUSTOM],
        )
        .await;
        result.unwrap();
        assert_eq!(sent_writes(&requests), 0);

        // The preview the dry run prints names the model and each price.
        let before = json!({"enum_value":"acme","name":"Acme","models":[{"name":"A","value":"a"}]});
        let mut after = before.clone();
        after["models"][0]["cost_per_1k_input"] = json!(0.5);
        after["models"][0]["cost_per_1k_output"] = json!(1.5);
        let printed = preview(&provider_changes(&before, &after), &after, Output::Table).unwrap();
        assert!(printed.contains("  models[a].cost_per_1k_input: (absent) -> 0.5"), "{printed}");
        assert!(printed.contains("  models[a].cost_per_1k_output: (absent) -> 1.5"), "{printed}");
        assert!(printed.ends_with("Dry run: nothing was saved."), "{printed}");
    }

    #[tokio::test]
    async fn set_price_refuses_to_leave_a_model_with_only_one_price() {
        let (result, requests) = run_providers(
            &["providers", "set-price", "openai", "gpt-4o-mini", "--input-price", "0.0002"],
            vec![GET_BUILT_IN, GET_CUSTOM, PUT_OPENAI],
        )
        .await;
        let text = error_text(result);
        assert!(text.contains("only one of its two prices"), "{text}");
        assert!(text.contains("give --output-price too"), "{text}");
        assert_eq!(sent_writes(&requests), 0);

        let (result, requests) = run_providers(
            &["providers", "set-price", "openai", "gpt-4o-mini", "--output-price", "0.0006"],
            vec![GET_BUILT_IN, GET_CUSTOM, PUT_OPENAI],
        )
        .await;
        result.unwrap();
        let sent = body_of(&requests, start_lines(&requests).len() - 1);
        assert_eq!(sent["models"][0]["cost_per_1k_output"], json!(0.0006));
    }

    #[tokio::test]
    async fn json_output_after_a_save_comes_from_agent_stream_s_answer_with_no_extra_read() {
        let stored = r#"{"providers":[{"enum_value":"acme","name":"Acme","description":"x"},{"enum_value":"other","name":"Other","extra":1}]}"#;
        let (result, requests) = run_providers(
            &["-o", "json", "providers", "update", "acme", "--set", "description=x"],
            vec![GET_BUILT_IN, GET_CUSTOM, ("PUT /api/v1/llm-providers/custom", "HTTP/1.1 200 OK", stored)],
        )
        .await;
        result.unwrap();
        assert_eq!(
            start_lines(&requests)
                .last()
                .unwrap(),
            "PUT /api/v1/llm-providers/custom HTTP/1.1"
        );

        let (result, requests) = run_providers(
            &["-o", "json", "providers", "create", "--id", "new-llm", "--name", "New"],
            vec![
                GET_BUILT_IN,
                GET_CUSTOM,
                (
                    "PUT /api/v1/llm-providers/custom",
                    "HTTP/1.1 200 OK",
                    r#"{"providers":[{"enum_value":"new-llm","name":"New","enabled":true}]}"#,
                ),
            ],
        )
        .await;
        result.unwrap();
        assert_eq!(
            start_lines(&requests)
                .last()
                .unwrap(),
            "PUT /api/v1/llm-providers/custom HTTP/1.1"
        );

        let (result, requests) = run_providers(
            &["-o", "json", "providers", "disable-model", "openai", "gpt-4o-mini"],
            vec![GET_BUILT_IN, GET_CUSTOM, PUT_OPENAI],
        )
        .await;
        result.unwrap();
        assert_eq!(
            start_lines(&requests)
                .last()
                .unwrap(),
            "PUT /api/v1/llm-providers/openai HTTP/1.1"
        );

        assert_eq!(
            saved_custom_provider(&serde_json::from_str(stored).unwrap(), "acme").unwrap(),
            json!({"enum_value":"acme","name":"Acme","description":"x"})
        );
        let missing = format!("{:#}", saved_custom_provider(&json!({"providers":[]}), "acme").unwrap_err());
        assert!(missing.contains("was saved, but Agent Stream's answer did not include it"), "{missing}");
    }

    #[tokio::test]
    async fn agent_stream_s_refusal_of_a_custom_save_reaches_the_user() {
        let refusal = r#"{"error":"default_base_url 'https://10.0.0.1' must resolve to a public address"}"#;
        let (result, _) = run_providers(
            &["providers", "update", "acme", "--set", "default_base_url=https://10.0.0.1"],
            vec![GET_BUILT_IN, GET_CUSTOM, ("PUT /api/v1/llm-providers/custom", "HTTP/1.1 400 Bad Request", refusal)],
        )
        .await;
        let text = error_text(result);
        assert!(text.contains("must resolve to a public address"), "{text}");
        assert!(!text.contains(TEST_ACCESS_TOKEN), "{text}");
    }

    /// A local Agent Stream that answers the two catalog reads and drops the
    /// connection on any write, after reading it, as a timeout or a network
    /// failure would after the change was sent.
    async fn drops_writes() -> (String, Arc<Mutex<Vec<String>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let host = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = requests.clone();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut bytes = Vec::new();
                let mut buf = [0u8; 4096];
                let head_end = loop {
                    let read = socket
                        .read(&mut buf)
                        .await
                        .unwrap_or(0);
                    if read == 0 {
                        break None;
                    }
                    bytes.extend_from_slice(&buf[..read]);
                    if let Some(end) = bytes
                        .windows(4)
                        .position(|window| window == b"\r\n\r\n")
                    {
                        break Some(end + 4);
                    }
                };
                let Some(head_end) = head_end else { continue };
                let head = String::from_utf8_lossy(&bytes[..head_end]).into_owned();
                let length = head
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| {
                                value
                                    .trim()
                                    .parse::<usize>()
                                    .ok()
                            })?
                    })
                    .unwrap_or(0);
                while bytes.len() < head_end + length {
                    let read = socket
                        .read(&mut buf)
                        .await
                        .unwrap_or(0);
                    if read == 0 {
                        break;
                    }
                    bytes.extend_from_slice(&buf[..read]);
                }
                let start = head
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .to_owned();
                recorded
                    .lock()
                    .unwrap()
                    .push(start.clone());
                let body = if start.starts_with("GET /api/v1/llm-providers/custom ") {
                    CUSTOM
                } else if start.starts_with("GET /api/v1/llm-providers ") {
                    BUILT_IN
                } else {
                    drop(socket);
                    continue;
                };
                let response =
                    format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
                let _ = socket
                    .write_all(response.as_bytes())
                    .await;
                let _ = socket.shutdown().await;
            }
        });
        (host, requests)
    }

    #[tokio::test]
    async fn a_write_whose_connection_fails_says_it_may_have_been_saved_and_how_to_check() {
        let cases: [(&[&str], &str, &str); 4] = [
            (
                &["providers", "create", "--id", "new-llm", "--name", "New"],
                "new-llm",
                "PUT /api/v1/llm-providers/custom ",
            ),
            (&["providers", "update", "acme", "--set", "name=Acme 2"], "acme", "PUT /api/v1/llm-providers/custom "),
            (&["providers", "disable-model", "openai", "gpt-4o-mini"], "openai", "PUT /api/v1/llm-providers/openai "),
            (&["providers", "delete", "openai", "--yes"], "openai", "DELETE /api/v1/llm-providers/openai "),
        ];
        for (words, id, write) in cases {
            let (host, requests) = drops_writes().await;
            let (saved, credentials) = saved_login(&host, TEST_ACCESS_TOKEN);
            let text = error_text(run_stream(words, saved, &credentials).await);
            assert!(text.contains("may have saved it"), "{words:?}: {text}");
            assert!(
                text.contains(&format!("check with `fabric agent-stream providers get {id}` before running")),
                "{words:?}: {text}"
            );
            assert!(!text.contains(TEST_ACCESS_TOKEN), "{text}");
            let recorded = requests.lock().unwrap();
            assert!(
                recorded
                    .iter()
                    .any(|line| line.starts_with(write)),
                "{words:?}: {recorded:?}"
            );
        }

        let (host, _) = drops_writes().await;
        let (saved, credentials) = saved_login(&host, TEST_ACCESS_TOKEN);
        let text = error_text(run_stream(&["providers", "delete", "acme", "--yes"], saved, &credentials).await);
        assert!(text.contains("check with `fabric agent-stream providers get acme`"), "{text}");
    }

    #[tokio::test]
    async fn a_refusal_with_a_status_is_not_said_to_have_maybe_saved() {
        let (result, _) = run_providers(
            &["providers", "delete", "openai", "--yes"],
            vec![
                GET_BUILT_IN,
                GET_CUSTOM,
                ("DELETE /api/v1/llm-providers/openai", "HTTP/1.1 409 Conflict", r#"{"error":"in use"}"#),
            ],
        )
        .await;
        let text = error_text(result);
        assert!(text.contains("in use"), "{text}");
        assert!(!text.contains("may have saved"), "{text}");
    }

    #[test]
    fn no_providers_flag_takes_a_key() {
        use clap::CommandFactory;
        let mut cli = crate::commands::Cli::command();
        cli.build();
        let providers = cli
            .find_subcommand("agent-stream")
            .and_then(|stream| stream.find_subcommand("providers"))
            .expect("providers group");
        for command in providers.get_subcommands() {
            for arg in command.get_arguments() {
                let name = arg
                    .get_long()
                    .unwrap_or_default();
                if command.get_name() == "connect" && name == "secret" {
                    // `connect --secret` takes the id of a stored secret.
                    let help = arg
                        .get_help()
                        .map(ToString::to_string)
                        .unwrap_or_default();
                    assert!(help.contains("not the key itself"), "{help}");
                    continue;
                }
                assert!(!name.contains("key") && !name.contains("secret"), "{} --{name}", command.get_name());
            }
        }
    }

    const DELETE_BUILT_IN: Route = ("DELETE /api/v1/llm-providers/openai", "HTTP/1.1 204 No Content", "");

    /// Runs `fabric agent-stream <words>`, a `providers` command, against
    /// `routes`, with every confirmation answered by `prompter`. Returns the
    /// result, the requests, and the host.
    async fn run_providers_answering(
        words: &[&str],
        routes: Vec<Route>,
        prompter: &mut ScriptedPrompter,
    ) -> (Result<()>, Arc<Mutex<Vec<String>>>, String) {
        let (host, requests) = scripted_agent_stream(routes).await;
        let super::super::AgentStreamCommand::Providers { command } = stream_args(words).command else {
            panic!("{words:?} is not a providers command");
        };
        let result = run_with(command, Output::Table, async || test_client(&host), prompter).await;
        (result, requests, host)
    }

    #[tokio::test]
    async fn a_declined_delete_says_what_it_does_to_the_surfaces_and_sends_nothing() {
        for (id, question) in [
            (
                "openai",
                "Delete built-in provider 'OpenAI' (openai) on {host}? Its surfaces keep working, without the \
                 catalog's prices and model switches, until the next catalog refresh.",
            ),
            ("acme", "Delete custom provider 'Acme' (acme) on {host}? The surfaces that use it stop working."),
        ] {
            let mut prompter = ScriptedPrompter::answering(false);

            let (result, requests, host) = run_providers_answering(
                &["providers", "delete", id],
                vec![GET_BUILT_IN, GET_CUSTOM, PUT_CUSTOM, DELETE_BUILT_IN],
                &mut prompter,
            )
            .await;

            result.expect("a declined delete is not an error");
            assert_eq!(prompter.questions, [question.replace("{host}", &host)]);
            assert_eq!(prompter.aborted, [format!("Aborted. Provider '{id}' was not deleted.")]);
            assert!(
                start_lines(&requests)
                    .iter()
                    .all(|line| line.starts_with("GET ")),
                "{id}: {:?}",
                start_lines(&requests)
            );
        }
    }

    #[tokio::test]
    async fn a_declined_delete_of_a_custom_entry_agent_stream_ignores_says_no_surface_stops() {
        let clashing = r#"{"raw":"{\"providers\":[{\"enum_value\":\"OPENAI\",\"name\":\"Copy\"}]}","providers":[]}"#;
        let mut prompter = ScriptedPrompter::answering(false);

        let (result, requests, host) = run_providers_answering(
            &["providers", "delete", "OPENAI"],
            vec![GET_BUILT_IN, ("GET /api/v1/llm-providers/custom", "HTTP/1.1 200 OK", clashing), PUT_CUSTOM],
            &mut prompter,
        )
        .await;

        result.expect("a declined delete is not an error");
        assert_eq!(
            prompter.questions,
            [format!(
                "Delete custom provider 'Copy' (OPENAI) on {host}? Agent Stream ignores it, because built-in \
                 provider 'openai' has the same id in another case, so no surface stops working, and deleting it \
                 clears its block on custom saves."
            )]
        );
        assert_eq!(sent_writes(&requests), 0);
    }

    #[tokio::test]
    async fn a_custom_delete_the_entries_left_behind_would_block_is_refused_before_the_question() {
        let clashing = r#"{"raw":"{\"providers\":[{\"enum_value\":\"acme\",\"name\":\"Acme\"},{\"enum_value\":\"OPENAI\",\"name\":\"Copy\"}]}","providers":[]}"#;
        let mut prompter = ScriptedPrompter::answering(true);

        let (result, requests, _) = run_providers_answering(
            &["providers", "delete", "acme"],
            vec![GET_BUILT_IN, ("GET /api/v1/llm-providers/custom", "HTTP/1.1 200 OK", clashing), PUT_CUSTOM],
            &mut prompter,
        )
        .await;

        let text = error_text(result);
        assert!(text.contains("block every custom save: 'OPENAI'"), "{text}");
        assert!(prompter.questions.is_empty(), "{:?}", prompter.questions);
        assert_eq!(sent_writes(&requests), 0);
    }

    #[tokio::test]
    async fn a_confirmed_delete_or_yes_sends_the_change_and_only_the_prompt_asks() {
        for (words, answer, asked, write) in [
            (&["providers", "delete", "acme"][..], true, 1, "PUT /api/v1/llm-providers/custom HTTP/1.1"),
            (&["providers", "delete", "acme", "--yes"], false, 0, "PUT /api/v1/llm-providers/custom HTTP/1.1"),
            (&["providers", "delete", "openai"], true, 1, "DELETE /api/v1/llm-providers/openai HTTP/1.1"),
            (&["providers", "delete", "openai", "-y"], false, 0, "DELETE /api/v1/llm-providers/openai HTTP/1.1"),
        ] {
            let mut prompter = ScriptedPrompter::answering(answer);

            let (result, requests, _) = run_providers_answering(
                words,
                vec![GET_BUILT_IN, GET_CUSTOM, PUT_CUSTOM, DELETE_BUILT_IN],
                &mut prompter,
            )
            .await;

            result.unwrap_or_else(|error| panic!("{words:?}: {error:#}"));
            assert_eq!(prompter.questions.len(), asked, "{words:?}");
            assert!(start_lines(&requests).contains(&write.to_owned()), "{words:?}: {:?}", start_lines(&requests));
        }
    }
}
