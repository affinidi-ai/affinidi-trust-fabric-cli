//! `fabric agent-stream providers connect`: point an LLM surface at a
//! provider of the Model catalog, one of its models, and the stored secret
//! that holds the provider's API key.
//!
//! A surface keeps its provider in `pipe_type.provider`, whose fields depend
//! on the provider: most take `model` and `api_key_secret`, and only some
//! keep a `base_url`. Agent Stream drops a field a provider doesn't take
//! without an error, so the CLI writes only the fields that provider takes,
//! and saves through the same path as `surfaces update`. A surface moved to a
//! provider whose calls Agent Stream builds by adding a path to the base URL
//! also gets that provider's path in `pipe_type.endpoint_path`, chosen from
//! its catalog entry the way the dashboard chooses it.

use anyhow::{Result, bail};
use clap::Args;
use reqwest::Url;
use serde_json::{Map, Value};

use super::{Catalog, enum_value};
use crate::{
    agent_stream::surfaces::change_surface,
    client::{GatewayClient, sanitize_for_terminal},
    commands::Output,
};

/// Longest secret id Agent Stream can look up.
const MAX_SECRET_ID_LEN: usize = 256;

/// The settings every provider of a surface takes, which `connect` keeps when
/// it switches the surface to another provider.
const SHARED_SETTINGS: [&str; 5] = ["temperature", "max_tokens", "top_p", "frequency_penalty", "presence_penalty"];

/// Providers Agent Stream knows by name whose surface settings keep a
/// `base_url`.
const KEEP_BASE_URL: [&str; 15] = [
    "openai",
    "groq",
    "xai",
    "openrouter",
    "fireworks",
    "cerebras",
    "deepseek",
    "moonshot",
    "sambanova",
    "hyperbolic",
    "nvidia",
    "nebius",
    "bedrock",
    "ollama",
    "m365_copilot",
];

/// Providers Agent Stream knows by name whose surface settings have no
/// `base_url`.
const NO_BASE_URL: [&str; 7] = ["anthropic", "gemini", "cohere", "mistral", "together_ai", "replicate", "huggingface"];

/// Providers Agent Stream knows by name whose calls it builds by adding the
/// surface's `pipe_type.endpoint_path` to the base URL. `bedrock` does too,
/// except for a Claude model, which has a whole URL of its own.
const APPENDS_PATH: [&str; 16] = [
    "openai",
    "groq",
    "xai",
    "openrouter",
    "fireworks",
    "cerebras",
    "deepseek",
    "moonshot",
    "sambanova",
    "hyperbolic",
    "nvidia",
    "nebius",
    "mistral",
    "together_ai",
    "cohere",
    "ollama",
];

/// Providers Agent Stream knows by name whose calls go to a fixed URL, so it
/// ignores the surface's `pipe_type.endpoint_path`.
const FIXED_PATH: [&str; 5] = ["anthropic", "gemini", "replicate", "huggingface", "m365_copilot"];

/// The `api_schema` values for which a provider Agent Stream doesn't know by
/// name, such as a custom one, keeps no `base_url` on a surface.
const SCHEMAS_WITHOUT_BASE_URL: [&str; 2] = ["anthropic", "gemini"];

/// The `api_schema` values for which such a provider's calls go to a fixed
/// URL, ignoring `pipe_type.endpoint_path`.
const SCHEMAS_WITH_FIXED_PATH: [&str; 3] = ["anthropic", "gemini", "copilot"];

/// Providers a surface describes with other fields than a model and an API
/// key secret, each with what it needs instead.
const OTHER_SETTINGS: [(&str, &str); 2] = [
    ("azure", "`deployment_name`, `endpoint`, and `api_version`"),
    ("custom", "`name`, `endpoint`, and `auth_secret`"),
];

/// The start of API keys that providers hand out, which a secret id never
/// needs, to catch a key given in place of the id of the secret holding it.
const KEY_PREFIXES: [&str; 9] = ["sk-", "sk_", "gsk_", "xai-", "AIza", "hf_", "r8_", "nvapi-", "pplx-"];

/// The shortest text [`KEY_PREFIXES`] apply to. Provider keys are longer, so
/// a short secret id that happens to start the same way, such as
/// `sk-prod-openai`, is still accepted.
const KEY_MIN_LEN: usize = 32;

/// Whether `text` is shaped like an API key a provider hands out: at least
/// [`KEY_MIN_LEN`] characters with no white space, starting with one of
/// [`KEY_PREFIXES`], such as `sk-proj-` followed by the rest of the key.
pub(super) fn looks_like_a_provider_key(text: &str) -> bool {
    text.len() >= KEY_MIN_LEN
        && !text.contains(char::is_whitespace)
        && KEY_PREFIXES
            .iter()
            .any(|prefix| text.starts_with(prefix))
}

/// Examples shown at the bottom of `providers connect --help`.
pub(super) const CONNECT_EXAMPLES: &str = r#"Examples:
  Point a surface at an OpenAI model, after a dry run:
    fabric agent-stream providers connect openai --surface s-1a2b3c4d5e6f \
      --secret openai-key --model gpt-4o-mini --dry-run
    fabric agent-stream providers connect openai --surface s-1a2b3c4d5e6f \
      --secret openai-key --model gpt-4o-mini

  Give the surface another key, keeping its provider and model:
    fabric agent-stream providers connect openai --surface s-1a2b3c4d5e6f \
      --secret openai-key-2"#;

#[derive(Debug, Args)]
pub struct ConnectArgs {
    /// Id of the provider, its `enum_value` (see `fabric agent-stream
    /// providers list`).
    provider: String,
    /// ID of the LLM surface to change (see `fabric agent-stream surfaces
    /// list`).
    #[arg(long, value_name = "ID")]
    surface: String,
    /// Id of the stored secret that holds the provider's API key (see
    /// `fabric agent-stream secrets list`), not the key itself. The surface
    /// keeps only this id; the key is never read, sent, or printed.
    #[arg(long, value_name = "SECRET_ID")]
    secret: String,
    /// The model, by its `value` (see `fabric agent-stream providers
    /// models`). It must be in the provider's catalog entry and enabled
    /// there. Without it, the surface keeps its model: on another provider
    /// that model must pass the same check, and on the same provider only a
    /// disabled one is refused, with a warning for one the catalog doesn't
    /// list.
    #[arg(long)]
    model: Option<String>,
    /// Base URL the surface sends the provider's calls to, instead of Agent
    /// Stream's default for the provider (the catalog's, for a custom
    /// provider). Give the host without the API version, such as
    /// https://llm.example.com rather than https://llm.example.com/v1, since
    /// Agent Stream adds the version path itself. Only providers that keep a
    /// base URL on a surface take it.
    #[arg(long, value_name = "URL")]
    base_url: Option<String>,
    /// Show what would change, and save nothing.
    #[arg(long)]
    dry_run: bool,
}

/// Runs `providers connect` and returns the text to print, if any.
pub(super) async fn run(
    client: &GatewayClient,
    args: ConnectArgs,
    output: Output,
) -> Result<Option<String>> {
    check_secret_id(&args.secret)?;
    if let Some(url) = &args.base_url {
        check_base_url(url)?;
    }
    if let Some((_, needs)) = OTHER_SETTINGS
        .iter()
        .find(|(id, _)| *id == args.provider)
    {
        bail!(
            "a surface describes provider '{}' with {needs} rather than a model and an API key secret, so `connect` \
             can't set it; use `fabric agent-stream surfaces update {} --allow-new-field --set \
             pipe_type.provider.<field>=<value>`",
            args.provider,
            sanitize_for_terminal(&args.surface)
        );
    }
    let catalog = Catalog::read(client).await?;
    refuse_shadowed(&catalog, &args.provider)?;
    let entry = catalog
        .find_to_read(&args.provider)?
        .provider;
    if entry.get("enabled") == Some(&Value::Bool(false)) {
        eprintln!(
            "warning: provider '{0}' is disabled in the Model catalog; turn it on with `fabric agent-stream providers \
             update {0} --set enabled=true`",
            args.provider
        );
    }
    if args.base_url.is_some() && !keeps_base_url(&entry) {
        bail!(
            "a surface on provider '{}' has no base URL, and Agent Stream would drop it without an error; leave out \
             --base-url",
            args.provider
        );
    }
    let target = Target {
        provider: enum_value(&entry).to_owned(),
        catalog_entry: entry,
        secret: args.secret,
        model: args.model,
        base_url: args.base_url,
    };
    change_surface(client, &args.surface, args.dry_run, output, |before| target.apply(&args.surface, before)).await
}

/// Refuses a custom provider whose id a built-in provider has in another case,
/// such as custom `OpenAI` beside built-in `openai`: Agent Stream leaves that
/// custom entry out of its catalog and matches a surface's provider to the
/// built-in one whatever its case, so the surface would call the built-in
/// provider with the custom entry's model. An id no custom provider has is
/// left for the catalog lookup to report as unknown.
fn refuse_shadowed(
    catalog: &Catalog,
    id: &str,
) -> Result<()> {
    if catalog.has_exact_built_in_id(id) || !catalog.has_exact_custom_id(id) {
        return Ok(());
    }
    if let Some(built_in) = catalog
        .built_in
        .iter()
        .map(enum_value)
        .find(|built_in| built_in.eq_ignore_ascii_case(id))
    {
        bail!(
            "Agent Stream ignores custom provider '{}' while built-in provider '{}' exists, and would send the \
             surface's calls to the built-in one; connect '{}' instead, or delete the custom one with `fabric \
             agent-stream providers delete {}`",
            sanitize_for_terminal(id),
            sanitize_for_terminal(built_in),
            sanitize_for_terminal(built_in),
            sanitize_for_terminal(id)
        );
    }
    Ok(())
}

/// What `connect` sets on the surface.
struct Target {
    provider: String,
    catalog_entry: Value,
    secret: String,
    model: Option<String>,
    base_url: Option<String>,
}

impl Target {
    /// The surface `before` with its provider settings pointing at this
    /// target. A surface already on the provider, whose `provider_type` Agent
    /// Stream matches to it in any case, keeps its other provider settings and
    /// its `pipe_type.endpoint_path`, and gets the catalog's spelling of the
    /// id. One on another provider
    /// keeps only [`SHARED_SETTINGS`]. Its `endpoint_path`, which Agent Stream
    /// adds to the base URL for a provider that [`appends_path`], becomes the
    /// new provider's default from [`default_endpoint_path`], or is removed,
    /// with a warning, when the catalog entry lists no endpoint, so Agent
    /// Stream uses `/v1/chat/completions`. For a provider whose calls go to a
    /// fixed URL it is removed, since that provider ignores it and the
    /// surface's failover targets would otherwise get the old provider's path.
    fn apply(
        &self,
        surface_id: &str,
        before: &Value,
    ) -> Result<Value> {
        let kind = before
            .pointer("/pipe_type/type")
            .and_then(Value::as_str);
        if kind != Some("llm") {
            bail!(
                "surface '{surface_id}' is not an LLM surface (its `pipe_type.type` is {}), so it has no provider to \
                 connect",
                kind.map_or_else(|| "missing".to_owned(), |kind| format!("`{}`", sanitize_for_terminal(kind)))
            );
        }
        let current = before
            .pointer("/pipe_type/provider")
            .and_then(Value::as_object);
        let same_provider = current
            .and_then(|settings| settings.get("provider_type"))
            .and_then(Value::as_str)
            .is_some_and(|stored| stored.eq_ignore_ascii_case(&self.provider));
        let model = self.model(surface_id, current, same_provider)?;
        let mut settings = match current {
            Some(settings) if same_provider => settings.clone(),
            _ => {
                let mut kept = Map::new();
                for field in SHARED_SETTINGS {
                    if let Some(value) = current.and_then(|settings| settings.get(field)) {
                        kept.insert(field.to_owned(), value.clone());
                    }
                }
                kept
            }
        };
        settings.insert("provider_type".to_owned(), Value::String(self.provider.clone()));
        settings.insert("model".to_owned(), Value::String(model.clone()));
        settings.insert("api_key_secret".to_owned(), Value::String(self.secret.clone()));
        if let Some(url) = &self.base_url {
            settings.insert("base_url".to_owned(), Value::String(url.clone()));
        }
        let mut after = before.clone();
        if let Some(pipe_type) = after
            .get_mut("pipe_type")
            .and_then(Value::as_object_mut)
        {
            pipe_type.insert("provider".to_owned(), Value::Object(settings));
            if !same_provider {
                let path = appends_path(&self.catalog_entry, &model)
                    .then(|| default_endpoint_path(&self.catalog_entry))
                    .flatten();
                match path {
                    Some(path) => {
                        pipe_type.insert("endpoint_path".to_owned(), Value::String(path));
                    }
                    None => {
                        pipe_type.remove("endpoint_path");
                        if appends_path(&self.catalog_entry, &model) {
                            eprintln!(
                                "warning: provider '{}' lists no endpoint in the Model catalog, so the surface's \
                                 `pipe_type.endpoint_path` is left unset and Agent Stream calls \
                                 `/v1/chat/completions` under the base URL; to set another, run `fabric agent-stream \
                                 surfaces update {} --allow-new-field --set pipe_type.endpoint_path=<path>`",
                                sanitize_for_terminal(&self.provider),
                                sanitize_for_terminal(surface_id)
                            );
                        }
                    }
                }
            }
        }
        Ok(after)
    }

    /// The model to set: --model, else the surface's own. A model the
    /// provider's catalog entry has disabled is refused, since Agent Stream
    /// refuses to save a surface on it. A model the entry doesn't list is
    /// refused too, except the surface's own on the same provider, which
    /// Agent Stream accepts, such as a fine-tuned model: that gets a warning.
    fn model(
        &self,
        surface_id: &str,
        current: Option<&Map<String, Value>>,
        same_provider: bool,
    ) -> Result<String> {
        let model = match &self.model {
            Some(model) => model.clone(),
            None => match current
                .and_then(|settings| settings.get("model"))
                .and_then(Value::as_str)
            {
                Some(model) => model.to_owned(),
                None => bail!("surface '{surface_id}' has no model yet; give one with --model"),
            },
        };
        let listed = self
            .catalog_entry
            .get("models")
            .and_then(Value::as_array)
            .and_then(|models| {
                models.iter().find(|listed| {
                    listed
                        .get("value")
                        .and_then(Value::as_str)
                        == Some(model.as_str())
                })
            });
        let shown = sanitize_for_terminal(&model);
        let given = if self.model.is_some() {
            "model"
        } else {
            "the surface's model"
        };
        match listed {
            None if self.model.is_none() && same_provider => {
                eprintln!(
                    "warning: the surface's model '{shown}' is not in provider '{}' of the Model catalog, so the \
                     catalog's prices and model switches don't apply to it",
                    sanitize_for_terminal(&self.provider)
                );
                Ok(model)
            }
            None => bail!(
                "{given} '{shown}' is not in provider '{}' of the Model catalog; choose one with --model from `fabric \
                 agent-stream providers models {}`",
                self.provider,
                self.provider
            ),
            Some(listed) if listed.get("enabled") == Some(&Value::Bool(false)) => bail!(
                "{given} '{shown}' is disabled in provider '{}', and Agent Stream refuses to save a surface on a disabled \
                 model; enable it with `fabric agent-stream providers enable-model {} {shown}`, or choose another with \
                 --model",
                self.provider,
                self.provider
            ),
            Some(_) => Ok(model),
        }
    }
}

/// The upstream path a surface on the provider of `entry` calls by default,
/// chosen as the dashboard chooses it: the endpoint marked `is_default` among
/// those with the `chat_completions` capability, else the first of those,
/// else the endpoint marked `is_default`, else the first endpoint. The
/// provider's `api_version_prefix` goes in front unless the path already
/// starts with it. `None` when the entry lists no endpoint with a path.
fn default_endpoint_path(entry: &Value) -> Option<String> {
    let endpoints: Vec<&Value> = entry
        .get("endpoints")
        .and_then(Value::as_array)?
        .iter()
        .filter(|endpoint| {
            endpoint
                .get("path")
                .and_then(Value::as_str)
                .is_some()
        })
        .collect();
    let is_default = |endpoint: &&&Value| endpoint.get("is_default") == Some(&Value::Bool(true));
    let chat: Vec<&Value> = endpoints
        .iter()
        .copied()
        .filter(|endpoint| {
            endpoint
                .get("capabilities")
                .and_then(Value::as_array)
                .is_some_and(|capabilities| capabilities.contains(&Value::from("chat_completions")))
        })
        .collect();
    let chosen = chat
        .iter()
        .find(is_default)
        .or_else(|| chat.first())
        .or_else(|| {
            endpoints
                .iter()
                .find(is_default)
        })
        .or_else(|| endpoints.first())?;
    let path = chosen
        .get("path")
        .and_then(Value::as_str)?;
    let prefix = entry
        .get("api_version_prefix")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if prefix.is_empty() || path.starts_with(prefix) {
        Some(path.to_owned())
    } else {
        Some(format!("{prefix}{path}"))
    }
}

/// Whether a surface on the provider of `entry` keeps a `base_url`. A
/// provider Agent Stream doesn't know by name, such as a custom one, keeps it
/// unless its `api_schema` is one of [`SCHEMAS_WITHOUT_BASE_URL`], in any
/// case, as Agent Stream reads it.
fn keeps_base_url(entry: &Value) -> bool {
    let id = enum_value(entry);
    if KEEP_BASE_URL.contains(&id) {
        return true;
    }
    if NO_BASE_URL.contains(&id) {
        return false;
    }
    !schema_is_one_of(entry, &SCHEMAS_WITHOUT_BASE_URL)
}

/// Whether Agent Stream builds the calls of a surface on the provider of
/// `entry`, running `model`, by adding the surface's
/// `pipe_type.endpoint_path` to the base URL. A provider it doesn't know by
/// name does unless its `api_schema` is one of [`SCHEMAS_WITH_FIXED_PATH`].
fn appends_path(
    entry: &Value,
    model: &str,
) -> bool {
    let id = enum_value(entry);
    if APPENDS_PATH.contains(&id) {
        return true;
    }
    if FIXED_PATH.contains(&id) {
        return false;
    }
    if id == "bedrock" {
        return !is_bedrock_claude(model);
    }
    !schema_is_one_of(entry, &SCHEMAS_WITH_FIXED_PATH)
}

/// Whether a Bedrock `model` is a Claude model, such as
/// `anthropic.claude-3-haiku` or `us.anthropic.claude-3-haiku`, which Bedrock
/// serves at a whole URL of its own.
fn is_bedrock_claude(model: &str) -> bool {
    let model = model
        .trim()
        .to_ascii_lowercase();
    let unprefixed = match model.split_once('.') {
        Some(("us" | "eu" | "apac" | "global", rest)) => rest,
        _ => model.as_str(),
    };
    unprefixed.starts_with("anthropic.claude-")
}

/// Whether the `api_schema` of `entry` is one of `schemas`, in any case.
fn schema_is_one_of(
    entry: &Value,
    schemas: &[&str],
) -> bool {
    entry
        .get("api_schema")
        .and_then(Value::as_str)
        .is_some_and(|schema| {
            schemas
                .iter()
                .any(|one| schema.eq_ignore_ascii_case(one))
        })
}

/// Refuses a --secret Agent Stream can't look up, and one that looks like an
/// API key rather than the id of the secret that holds it. The value is never
/// echoed, in case it is a key.
fn check_secret_id(secret: &str) -> Result<()> {
    let shaped = !secret.is_empty()
        && secret.len() <= MAX_SECRET_ID_LEN
        && !secret.contains("..")
        && secret
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if !shaped {
        bail!(
            "--secret must be the id of a stored secret: 1 to {MAX_SECRET_ID_LEN} letters, digits, `-`, `_`, or `.`, \
             without `..`; see `fabric agent-stream secrets list`"
        );
    }
    if looks_like_a_provider_key(secret) {
        bail!(
            "--secret looks like an API key; give the id of the stored secret that holds the key instead (see `fabric \
             agent-stream secrets list`), so the key is never saved on the surface or printed. If a secret's id really \
             starts this way, give its internal `id` from `secrets list`, which Agent Stream accepts too"
        );
    }
    Ok(())
}

/// Refuses a --base-url that isn't an http or https URL with a host, or that
/// carries a user name, password, or query string, any of which could hold a
/// credential the surface would keep and print, and warns about plain http.
/// The URL itself is never echoed.
fn check_base_url(url: &str) -> Result<()> {
    let Ok(parsed) = Url::parse(url) else {
        bail!("--base-url must be an http or https URL, such as https://llm.example.com");
    };
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        bail!("--base-url must be an http or https URL, such as https://llm.example.com");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!(
            "--base-url can't carry a user name or password, which the surface would keep in plain text; store the \
             key as a secret and give its id with --secret"
        );
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        bail!(
            "--base-url can't carry a query string or fragment, which could hold a key the surface would keep in \
             plain text; store the key as a secret and give its id with --secret"
        );
    }
    if parsed.scheme() == "http" {
        eprintln!(
            "warning: --base-url is plain http, so Agent Stream will send the provider's API key to it unencrypted"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use serde_json::json;

    use super::super::super::test_support::{
        Route, TEST_ACCESS_TOKEN, request_body, run_stream, saved_login, scripted_agent_stream, start_lines,
    };

    const BUILT_IN: &str = r#"{"providers":[
        {"enum_value":"openai","name":"OpenAI","api_schema":"openai","api_version_prefix":"/v1",
         "endpoints":[{"name":"Embeddings","path":"/embeddings","capabilities":["embeddings"],"is_default":false},
                      {"name":"Chat","path":"/chat/completions","capabilities":["chat_completions"],"is_default":true}],
         "models":[{"name":"GPT-4o mini","value":"gpt-4o-mini"},{"name":"GPT-4o","value":"gpt-4o","enabled":false}]},
        {"enum_value":"anthropic","name":"Anthropic","api_schema":"anthropic","api_version_prefix":"/v1",
         "endpoints":[{"name":"Messages","path":"/messages","capabilities":["chat_completions"],"is_default":true}],
         "models":[{"name":"Claude","value":"claude-x"}]},
        {"enum_value":"azure","name":"Azure OpenAI","models":[{"name":"GPT-4o","value":"gpt-4o"}]}]}"#;
    const CUSTOM: &str = r#"{"raw":"{\"providers\":[{\"enum_value\":\"acme\",\"name\":\"Acme\",\"api_schema\":\"openai\",\"models\":[{\"name\":\"A\",\"value\":\"a\"}]},{\"enum_value\":\"claude-proxy\",\"name\":\"Proxy\",\"api_schema\":\"anthropic\",\"models\":[{\"name\":\"C\",\"value\":\"c\"}]}]}","providers":[]}"#;

    /// An LLM surface on Anthropic, with a setting every provider takes and
    /// one only Anthropic takes.
    const ON_ANTHROPIC: &str = r#"{"id":"s-1","name":"Chat","status":"enabled","updated_at":"2026-11-01T00:00:00Z",
        "pipe_type":{"type":"llm","endpoint_path":"/v1/messages","provider":{"provider_type":"anthropic","model":"claude-x",
        "api_key_secret":"anthropic-key","version":"2023-06-01","temperature":0.2}}}"#;
    /// An LLM surface on OpenAI with an organization id, a base URL, and an
    /// upstream path of its own.
    const ON_OPENAI: &str = r#"{"id":"s-1","name":"Chat","status":"enabled","updated_at":"2026-11-01T00:00:00Z",
        "pipe_type":{"type":"llm","endpoint_path":"/v1/responses","provider":{"provider_type":"openai","model":"gpt-4o-mini",
        "api_key_secret":"openai-key","organization_id":"org-1","base_url":"https://proxy.example.com"}}}"#;
    /// [`ON_OPENAI`] with its provider id in another case, which Agent Stream
    /// accepts and stores as written.
    const ON_OPENAI_MIXED_CASE: &str = r#"{"id":"s-1","name":"Chat","status":"enabled","updated_at":"2026-11-01T00:00:00Z",
        "pipe_type":{"type":"llm","endpoint_path":"/v1/responses","provider":{"provider_type":"OpenAI","model":"gpt-4o-mini",
        "api_key_secret":"openai-key","organization_id":"org-1","base_url":"https://proxy.example.com"}}}"#;
    const ON_OPENAI_LATER: &str = r#"{"id":"s-1","name":"Chat 2","status":"enabled","updated_at":"2026-11-02T00:00:00Z",
        "pipe_type":{"type":"llm","provider":{"provider_type":"openai","model":"gpt-4o-mini",
        "api_key_secret":"openai-key"}}}"#;
    const WEBHOOK: &str = r#"{"id":"s-1","name":"Hook","updated_at":"2026-11-01T00:00:00Z",
        "pipe_type":{"type":"webhook","endpoint":"https://hooks.example.com"}}"#;
    const NO_MODEL: &str =
        r#"{"id":"s-1","name":"New","updated_at":"2026-11-01T00:00:00Z","pipe_type":{"type":"llm"}}"#;

    const GET_BUILT_IN: Route = ("GET /api/v1/llm-providers", "HTTP/1.1 200 OK", BUILT_IN);
    const GET_CUSTOM: Route = ("GET /api/v1/llm-providers/custom", "HTTP/1.1 200 OK", CUSTOM);
    const PUT_SURFACE: Route = ("PUT /api/v1/pipes/s-1", "HTTP/1.1 200 OK", "{}");

    fn get_surface(body: &'static str) -> Route {
        ("GET /api/v1/pipes/s-1", "HTTP/1.1 200 OK", body)
    }

    /// The catalog, then the surface read twice, then the save.
    fn connecting(surface: &'static str) -> Vec<Route> {
        vec![GET_BUILT_IN, GET_CUSTOM, get_surface(surface), get_surface(surface), PUT_SURFACE]
    }

    async fn connect(
        words: &[&str],
        routes: Vec<Route>,
    ) -> (anyhow::Result<()>, Arc<Mutex<Vec<String>>>) {
        let (host, requests) = scripted_agent_stream(routes).await;
        let (saved, credentials) = saved_login(&host, TEST_ACCESS_TOKEN);
        let mut all = vec!["providers", "connect"];
        all.extend_from_slice(words);
        let result = run_stream(&all, saved, &credentials).await;
        (result, requests)
    }

    fn error_text(result: anyhow::Result<()>) -> String {
        match result {
            Err(error) => format!("{error:#}"),
            Ok(()) => panic!("expected the command to fail"),
        }
    }

    fn saved_surface(requests: &Arc<Mutex<Vec<String>>>) -> serde_json::Value {
        let recorded = requests.lock().unwrap();
        let put = recorded
            .iter()
            .find(|request| request.starts_with("PUT "))
            .expect("a save");
        serde_json::from_str(request_body(put)).unwrap_or_else(|error| panic!("{error}"))
    }

    fn saved_provider(requests: &Arc<Mutex<Vec<String>>>) -> serde_json::Value {
        let recorded = requests.lock().unwrap();
        let put = recorded
            .iter()
            .find(|request| request.starts_with("PUT "))
            .expect("a save");
        let surface: serde_json::Value =
            serde_json::from_str(request_body(put)).unwrap_or_else(|error| panic!("{error}"));
        surface["pipe_type"]["provider"].clone()
    }

    fn writes(requests: &Arc<Mutex<Vec<String>>>) -> usize {
        start_lines(requests)
            .iter()
            .filter(|line| line.starts_with("PUT"))
            .count()
    }

    #[tokio::test]
    async fn moving_a_surface_to_another_provider_keeps_only_the_shared_settings() {
        let (result, requests) = connect(
            &["openai", "--surface", "s-1", "--secret", "openai-key", "--model", "gpt-4o-mini"],
            connecting(ON_ANTHROPIC),
        )
        .await;
        result.unwrap();
        assert_eq!(
            start_lines(&requests),
            [
                "GET /api/v1/llm-providers HTTP/1.1",
                "GET /api/v1/llm-providers/custom HTTP/1.1",
                "GET /api/v1/pipes/s-1 HTTP/1.1",
                "GET /api/v1/pipes/s-1 HTTP/1.1",
                "PUT /api/v1/pipes/s-1 HTTP/1.1"
            ]
        );
        assert_eq!(
            saved_provider(&requests),
            json!({"provider_type":"openai","model":"gpt-4o-mini","api_key_secret":"openai-key","temperature":0.2})
        );
    }

    #[tokio::test]
    async fn the_rest_of_the_surface_is_sent_as_read_with_the_new_provider_s_upstream_path() {
        let (result, requests) = connect(
            &["openai", "--surface", "s-1", "--secret", "openai-key", "--model", "gpt-4o-mini"],
            connecting(ON_ANTHROPIC),
        )
        .await;
        result.unwrap();
        let sent = saved_surface(&requests);
        assert_eq!(sent["name"], "Chat");
        assert_eq!(sent["updated_at"], "2026-11-01T00:00:00Z");
        assert_eq!(sent["pipe_type"]["type"], "llm");
        assert_eq!(sent["pipe_type"]["endpoint_path"], "/v1/chat/completions", "{sent}");
    }

    #[tokio::test]
    async fn a_surface_moved_to_a_provider_with_a_fixed_url_loses_the_old_upstream_path() {
        let (result, requests) = connect(
            &["anthropic", "--surface", "s-1", "--secret", "anthropic-key", "--model", "claude-x"],
            connecting(ON_OPENAI),
        )
        .await;
        result.unwrap();
        let sent = saved_surface(&requests);
        assert!(
            sent["pipe_type"]
                .get("endpoint_path")
                .is_none(),
            "Anthropic ignores the path, and failover targets would get OpenAI's: {sent}"
        );
    }

    #[test]
    fn only_providers_that_add_a_path_to_the_base_url_get_one() {
        let entry = |id: &str, schema: &str| json!({"enum_value": id, "api_schema": schema});
        assert!(super::appends_path(&entry("openai", "openai"), "gpt-4o"));
        assert!(super::appends_path(&entry("ollama", "openai"), "llama3"));
        assert!(!super::appends_path(&entry("anthropic", "anthropic"), "claude-x"));
        assert!(!super::appends_path(&entry("gemini", "gemini"), "gemini-2"));
        assert!(super::appends_path(&entry("bedrock", "openai"), "meta.llama3-70b"));
        assert!(!super::appends_path(&entry("bedrock", "openai"), "anthropic.claude-3-haiku"));
        assert!(!super::appends_path(&entry("bedrock", "openai"), "us.anthropic.claude-3-haiku"));
        assert!(super::appends_path(&entry("acme", "openai"), "a"));
        assert!(!super::appends_path(&entry("claude-proxy", "Anthropic"), "c"));
        assert!(!super::appends_path(&entry("copilot-proxy", "copilot"), "m"));
    }

    #[tokio::test]
    async fn an_id_only_a_built_in_has_in_another_case_is_reported_as_unknown() {
        let (result, requests) = connect(
            &["OpenAI", "--surface", "s-1", "--secret", "openai-key", "--model", "gpt-4o-mini"],
            connecting(ON_OPENAI),
        )
        .await;
        let text = error_text(result);
        assert!(text.contains("the Model catalog has no provider 'OpenAI'"), "{text}");
        assert!(!text.contains("ignores custom provider"), "there is no custom provider: {text}");
        assert!(
            !start_lines(&requests)
                .iter()
                .any(|line| line.contains("/pipes/")),
            "{:?}",
            start_lines(&requests)
        );
    }

    #[tokio::test]
    async fn a_custom_provider_a_built_in_shadows_is_refused_before_the_surface_is_read() {
        let custom = r#"{"raw":"{\"providers\":[{\"enum_value\":\"OpenAI\",\"name\":\"Shadow\",\"models\":[{\"name\":\"S\",\"value\":\"shadow\"}]}]}","providers":[]}"#;
        let (result, requests) = connect(
            &["OpenAI", "--surface", "s-1", "--secret", "openai-key", "--model", "shadow"],
            vec![GET_BUILT_IN, ("GET /api/v1/llm-providers/custom", "HTTP/1.1 200 OK", custom), get_surface(ON_OPENAI)],
        )
        .await;
        let text = error_text(result);
        assert!(
            text.contains("Agent Stream ignores custom provider 'OpenAI' while built-in provider 'openai' exists"),
            "{text}"
        );
        assert!(text.contains("connect 'openai' instead"), "{text}");
        assert!(
            !start_lines(&requests)
                .iter()
                .any(|line| line.contains("/pipes/")),
            "{:?}",
            start_lines(&requests)
        );
    }

    #[tokio::test]
    async fn a_provider_with_no_catalog_endpoint_leaves_the_upstream_path_unset() {
        let (result, requests) =
            connect(&["acme", "--surface", "s-1", "--secret", "acme-key", "--model", "a"], connecting(ON_OPENAI)).await;
        result.unwrap();
        let sent = saved_surface(&requests);
        assert!(
            sent["pipe_type"]
                .get("endpoint_path")
                .is_none(),
            "OpenAI's upstream path stays on a surface moved to acme: {sent}"
        );
    }

    #[tokio::test]
    async fn on_the_same_provider_the_upstream_path_is_kept() {
        let (result, requests) =
            connect(&["openai", "--surface", "s-1", "--secret", "openai-key-2"], connecting(ON_OPENAI)).await;
        result.unwrap();
        assert_eq!(saved_surface(&requests)["pipe_type"]["endpoint_path"], "/v1/responses");
    }

    #[test]
    fn the_default_endpoint_is_chosen_as_the_dashboard_chooses_it() {
        let entry = |prefix: &str, endpoints: serde_json::Value| json!({"enum_value": "p", "api_version_prefix": prefix, "endpoints": endpoints});
        let chat = |path: &str, default: bool| json!({"path": path, "capabilities": ["chat_completions"], "is_default": default});
        let other =
            |path: &str, default: bool| json!({"path": path, "capabilities": ["embeddings"], "is_default": default});
        assert_eq!(
            super::default_endpoint_path(&entry(
                "/v1",
                json!([other("/embeddings", true), chat("/a", false), chat("/b", true)])
            )),
            Some("/v1/b".to_owned())
        );
        assert_eq!(
            super::default_endpoint_path(&entry("/v1", json!([other("/embeddings", true), chat("/a", false)]))),
            Some("/v1/a".to_owned())
        );
        assert_eq!(
            super::default_endpoint_path(&entry("/v1", json!([other("/x", false), other("/y", true)]))),
            Some("/v1/y".to_owned())
        );
        assert_eq!(
            super::default_endpoint_path(&entry(
                "/v1beta",
                json!([chat("/v1beta/models/{model}:generateContent", true)])
            )),
            Some("/v1beta/models/{model}:generateContent".to_owned()),
            "a prefix already on the path is not doubled"
        );
        assert_eq!(super::default_endpoint_path(&entry("", json!([chat("/chat", true)]))), Some("/chat".to_owned()));
        assert_eq!(super::default_endpoint_path(&entry("/v1", json!([]))), None);
        assert_eq!(super::default_endpoint_path(&json!({"enum_value": "p"})), None);
    }

    #[tokio::test]
    async fn a_provider_stored_in_another_case_is_the_same_provider() {
        let (result, requests) =
            connect(&["openai", "--surface", "s-1", "--secret", "openai-key-2"], connecting(ON_OPENAI_MIXED_CASE))
                .await;
        result.unwrap();
        let sent = saved_surface(&requests);
        assert_eq!(
            sent["pipe_type"]["provider"],
            json!({"provider_type":"openai","model":"gpt-4o-mini","api_key_secret":"openai-key-2",
                   "organization_id":"org-1","base_url":"https://proxy.example.com"}),
            "only the secret and the id's case change"
        );
        assert_eq!(sent["pipe_type"]["endpoint_path"], "/v1/responses");
    }

    #[tokio::test]
    async fn on_the_same_provider_only_the_secret_changes_and_the_model_is_kept() {
        let (result, requests) =
            connect(&["openai", "--surface", "s-1", "--secret", "openai-key-2"], connecting(ON_OPENAI)).await;
        result.unwrap();
        assert_eq!(
            saved_provider(&requests),
            json!({"provider_type":"openai","model":"gpt-4o-mini","api_key_secret":"openai-key-2",
                   "organization_id":"org-1","base_url":"https://proxy.example.com"})
        );
    }

    #[tokio::test]
    async fn a_base_url_is_set_for_a_provider_that_keeps_one() {
        let (result, requests) = connect(
            &[
                "acme",
                "--surface",
                "s-1",
                "--secret",
                "acme-key",
                "--model",
                "a",
                "--base-url",
                "https://llm.acme.example",
            ],
            connecting(ON_OPENAI),
        )
        .await;
        result.unwrap();
        assert_eq!(
            saved_provider(&requests),
            json!({"provider_type":"acme","model":"a","api_key_secret":"acme-key","base_url":"https://llm.acme.example"})
        );
    }

    #[tokio::test]
    async fn a_model_not_in_the_catalog_or_disabled_there_is_refused_and_nothing_is_saved() {
        for (model, expected) in [
            ("gpt-5", "model 'gpt-5' is not in provider 'openai'"),
            ("gpt-4o", "model 'gpt-4o' is disabled in provider 'openai'"),
        ] {
            let (result, requests) = connect(
                &["openai", "--surface", "s-1", "--secret", "openai-key", "--model", model],
                connecting(ON_ANTHROPIC),
            )
            .await;
            let text = error_text(result);
            assert!(text.contains(expected), "{text}");
            assert!(text.contains("providers "), "{text}");
            assert_eq!(writes(&requests), 0);
        }
    }

    #[tokio::test]
    async fn on_the_same_provider_a_model_the_catalog_does_not_list_is_kept() {
        let fine_tuned = r#"{"id":"s-1","name":"Chat","updated_at":"2026-11-01T00:00:00Z",
            "pipe_type":{"type":"llm","provider":{"provider_type":"openai","model":"ft:gpt-4o-mini:acme::abc",
            "api_key_secret":"openai-key"}}}"#;
        let (result, requests) =
            connect(&["openai", "--surface", "s-1", "--secret", "openai-key-2"], connecting(fine_tuned)).await;
        result.unwrap();
        let provider = saved_provider(&requests);
        assert_eq!(provider["model"], "ft:gpt-4o-mini:acme::abc");
        assert_eq!(provider["api_key_secret"], "openai-key-2");

        let (result, requests) = connect(
            &["openai", "--surface", "s-1", "--secret", "openai-key", "--model", "ft:gpt-4o-mini:acme::abc"],
            connecting(fine_tuned),
        )
        .await;
        let text = error_text(result);
        assert!(text.contains("model 'ft:gpt-4o-mini:acme::abc' is not in provider 'openai'"), "{text}");
        assert_eq!(writes(&requests), 0);
    }

    #[tokio::test]
    async fn without_model_the_surface_s_model_must_be_in_the_new_provider() {
        let (result, requests) =
            connect(&["openai", "--surface", "s-1", "--secret", "openai-key"], connecting(ON_ANTHROPIC)).await;
        let text = error_text(result);
        assert!(text.contains("the surface's model 'claude-x' is not in provider 'openai'"), "{text}");
        assert_eq!(writes(&requests), 0);

        let (result, requests) =
            connect(&["openai", "--surface", "s-1", "--secret", "openai-key"], connecting(NO_MODEL)).await;
        let text = error_text(result);
        assert!(text.contains("has no model yet; give one with --model"), "{text}");
        assert_eq!(writes(&requests), 0);
    }

    #[tokio::test]
    async fn a_base_url_for_a_provider_without_one_is_refused_before_the_surface_is_read() {
        for provider in ["anthropic", "claude-proxy"] {
            let (result, requests) = connect(
                &[provider, "--surface", "s-1", "--secret", "key-id", "--base-url", "https://llm.example.com"],
                connecting(ON_ANTHROPIC),
            )
            .await;
            let text = error_text(result);
            assert!(text.contains("has no base URL"), "{text}");
            assert!(
                !start_lines(&requests)
                    .iter()
                    .any(|line| line.contains("/pipes/")),
                "{:?}",
                start_lines(&requests)
            );
        }
    }

    #[tokio::test]
    async fn a_secret_that_looks_like_a_key_or_can_t_name_a_secret_is_refused_before_anything_is_sent() {
        let key = "sk-this-is-not-a-real-key-only-a-test";
        for (secret, expected) in [
            (key, "--secret looks like an API key"),
            ("../keys", "--secret must be the id of a stored secret"),
            ("my key", "--secret must be the id of a stored secret"),
        ] {
            let (result, requests) =
                connect(&["openai", "--surface", "s-1", "--secret", secret], connecting(ON_OPENAI)).await;
            let text = error_text(result);
            assert!(text.contains(expected), "{text}");
            assert!(!text.contains(secret), "the error echoes --secret: {text}");
            assert!(start_lines(&requests).is_empty(), "{:?}", start_lines(&requests));
        }
    }

    #[tokio::test]
    async fn a_base_url_with_a_password_or_not_http_is_refused_before_anything_is_sent() {
        for (url, expected) in [
            ("https://user:pass@llm.example.com", "can't carry a user name or password"),
            ("https://llm.example.com?api_key=pass@", "can't carry a query string or fragment"),
            ("https://llm.example.com#pass@", "can't carry a query string or fragment"),
            ("ftp://llm.example.com", "must be an http or https URL"),
            ("llm.example.com", "must be an http or https URL"),
        ] {
            let (result, requests) = connect(
                &["openai", "--surface", "s-1", "--secret", "openai-key", "--base-url", url],
                connecting(ON_OPENAI),
            )
            .await;
            let text = error_text(result);
            assert!(text.contains(expected), "{text}");
            assert!(!text.contains("pass@"), "{text}");
            assert!(start_lines(&requests).is_empty(), "{:?}", start_lines(&requests));
        }
    }

    #[tokio::test]
    async fn azure_and_custom_are_refused_with_the_fields_they_need() {
        for (provider, needs) in [
            ("azure", "`deployment_name`, `endpoint`, and `api_version`"),
            ("custom", "`name`, `endpoint`, and `auth_secret`"),
        ] {
            let (result, requests) =
                connect(&[provider, "--surface", "s-1", "--secret", "key-id"], connecting(ON_OPENAI)).await;
            let text = error_text(result);
            assert!(text.contains(needs), "{text}");
            assert!(text.contains("surfaces update s-1"), "{text}");
            assert!(start_lines(&requests).is_empty(), "{:?}", start_lines(&requests));
        }
    }

    #[tokio::test]
    async fn a_short_secret_id_that_starts_like_a_key_is_accepted() {
        let (result, requests) =
            connect(&["openai", "--surface", "s-1", "--secret", "sk-prod-openai"], connecting(ON_OPENAI)).await;
        result.unwrap();
        assert_eq!(saved_provider(&requests)["api_key_secret"], "sk-prod-openai");
    }

    #[tokio::test]
    async fn a_surface_that_is_not_an_llm_surface_is_refused() {
        let (result, requests) = connect(
            &["openai", "--surface", "s-1", "--secret", "openai-key", "--model", "gpt-4o-mini"],
            connecting(WEBHOOK),
        )
        .await;
        let text = error_text(result);
        assert!(text.contains("surface 's-1' is not an LLM surface (its `pipe_type.type` is `webhook`)"), "{text}");
        assert_eq!(writes(&requests), 0);
    }

    #[tokio::test]
    async fn an_unknown_provider_is_refused() {
        let (result, requests) =
            connect(&["nope", "--surface", "s-1", "--secret", "key-id"], connecting(ON_OPENAI)).await;
        let text = error_text(result);
        assert!(text.contains("the Model catalog has no provider 'nope'"), "{text}");
        assert_eq!(writes(&requests), 0);
    }

    #[tokio::test]
    async fn a_dry_run_or_a_change_to_nothing_sends_no_save() {
        let (result, requests) = connect(
            &["openai", "--surface", "s-1", "--secret", "openai-key", "--model", "gpt-4o-mini", "--dry-run"],
            connecting(ON_ANTHROPIC),
        )
        .await;
        result.unwrap();
        assert_eq!(writes(&requests), 0);

        let (result, requests) =
            connect(&["openai", "--surface", "s-1", "--secret", "openai-key"], connecting(ON_OPENAI)).await;
        result.unwrap();
        assert_eq!(writes(&requests), 0);
    }

    #[tokio::test]
    async fn a_surface_saved_after_it_was_read_stops_the_save() {
        let (result, requests) = connect(
            &["openai", "--surface", "s-1", "--secret", "openai-key-2"],
            vec![GET_BUILT_IN, GET_CUSTOM, get_surface(ON_OPENAI), get_surface(ON_OPENAI_LATER), PUT_SURFACE],
        )
        .await;
        let text = error_text(result);
        assert!(text.contains("was saved by someone else after it was read"), "{text}");
        assert_eq!(writes(&requests), 0);
    }

    #[test]
    fn a_provider_keeps_a_base_url_by_its_name_or_else_its_api_schema() {
        let entry = |id: &str, schema: &str| json!({"enum_value": id, "api_schema": schema});
        assert!(super::keeps_base_url(&entry("groq", "openai")));
        assert!(!super::keeps_base_url(&entry("anthropic", "anthropic")));
        assert!(!super::keeps_base_url(&entry("mistral", "openai")));
        assert!(super::keeps_base_url(&entry("acme", "openai")));
        assert!(super::keeps_base_url(&entry("copilot-proxy", "copilot")));
        assert!(!super::keeps_base_url(&entry("gemini-proxy", "gemini")));
        assert!(!super::keeps_base_url(&entry("claude-proxy", "Anthropic")), "Agent Stream ignores the case");
    }
}
