//! Finds a field of a provider that may hold a credential, which `providers
//! create`, `update`, and the model and price commands refuse to save,
//! because the Model catalog keeps every field in plain text.
//!
//! Only a string is ever taken for a credential: by a key name that ends in
//! a credential word, such as `azure_key` or `github_token`, unless the whole
//! name is one the catalog uses for something else ([`NOT_CREDENTIAL_KEYS`]);
//! by sitting in a list or object under such a name; by the shape of the
//! text; or as the value of a credential header or parameter written as a
//! name and a value.

use serde_json::{Map, Value};

use super::connect::looks_like_a_provider_key;
use crate::integration_masking::{
    is_count_key, is_integration_credential_header, is_secret_text, is_secret_text_ignoring_header_lines,
    meaningful_key_parts,
};

/// Last key parts, after [`meaningful_key_parts`], that name a credential,
/// such as the `key` of `azure_key`, `apiKey`, or `X-Api-Key`, the `token` of
/// `github_token`, or the `secret` of `webhook_secret`. The last part must be
/// the whole word, so `password` matches `smtp_password` but not
/// `nopassword`.
const CREDENTIAL_KEY_WORDS: &[&str] = &[
    "key",
    "keys",
    "apikey",
    "apikeys",
    "token",
    "tokens",
    "secret",
    "secrets",
    "password",
    "passwords",
    "passwd",
    "passphrase",
    "passphrases",
    "credential",
    "credentials",
    "authorization",
    "bearer",
];

/// Whole keys, after [`meaningful_key_parts`] joined by `_`, that end in one
/// of [`CREDENTIAL_KEY_WORDS`] but never hold a credential:
///
/// - `key`: the name of a model parameter, such as `{"key": "temperature"}`,
///   or of a header or parameter written as an object, such as `{"key":
///   "x-api-key", "value": "..."}`, whose `value` is judged instead;
/// - `api_key_secret` and `auth_secret`: the id of the Agent Stream secret
///   that holds the key, on a surface's provider (`src/pipes/types/llm.rs` in
///   Agent Stream), which `providers connect` sets;
/// - `prompt_cache_key`: an OpenAI request parameter that Agent Stream's
///   request shaping knows (`src/pipes/request_shaping.rs`), which a model's
///   `request_profile` may set;
/// - `requires_forward_caller_token`: a provider flag of the catalog, which
///   its schema (`config/schemas/llm_catalog.schema.json`) describes with
///   text;
/// - `eos_token`, `bos_token`, `pad_token`, `unk_token`, `sep_token`,
///   `cls_token`, and `mask_token`: the special tokens of a model's
///   tokenizer, such as `"eos_token": "</s>"`.
///
/// A key that counts things, such as `max_tokens` ([`is_count_key`]), is not
/// a credential either, so `param_aliases: {"max_tokens":
/// "max_completion_tokens"}` passes.
const NOT_CREDENTIAL_KEYS: &[&str] = &[
    "key",
    "api_key_secret",
    "auth_secret",
    "prompt_cache_key",
    "requires_forward_caller_token",
    "eos_token",
    "bos_token",
    "pad_token",
    "unk_token",
    "sep_token",
    "cls_token",
    "mask_token",
];

/// Last key parts of text written for people, such as a `description`, where
/// a `Name: value` line is more often a heading than a header.
const PROSE_KEY_PARTS: &[&str] = &["description", "label", "title", "name"];

/// The last key part of a list or map of headers, such as `headers` or
/// `extra_headers`.
const HEADERS_KEY_PART: &str = "headers";

/// The last key part of one header written as an object, such as
/// `{"header": {"name": "x-api-key", "value": "..."}}`.
const HEADER_KEY_PART: &str = "header";

/// The keys that name a header or parameter written as an object, such as
/// `{"name": "x-api-key", "value": "..."}`, and the key of its value.
const ENTRY_NAME_KEYS: [&str; 3] = ["name", "header", "key"];
const ENTRY_VALUE_KEY: &str = "value";

/// The path of the first field of `after` that may hold a credential
/// ([`credential_fields`]) and that the change from `before` adds or changes,
/// such as `api_key` or `headers[0].value`. A field `before` holds at the same
/// path, apart from list positions, with the same value is left alone, so a
/// provider that already holds one, such as a built-in provider from the
/// catalog, can still be changed elsewhere. With no `before`, as on `create`,
/// every such field counts.
pub(super) fn new_credential_field(
    before: Option<&Value>,
    after: &Value,
) -> Option<String> {
    let kept: Vec<(String, &Value)> = before
        .map(credential_fields)
        .unwrap_or_default()
        .into_iter()
        .map(|(path, value)| (without_positions(&path), value))
        .collect();
    credential_fields(after)
        .into_iter()
        .find(|(path, value)| {
            let path = without_positions(path);
            !kept
                .iter()
                .any(|(kept_path, kept_value)| *kept_path == path && kept_value == value)
        })
        .map(|(path, _)| path)
}

/// Every field of `provider`, at any depth, that may hold a credential, by
/// its path, such as `api_key`, `models[0].settings.token`, `extra`, or
/// `headers[0].value`, with its value. Only a string that is not blank
/// counts, when:
///
/// - its key names a credential ([`names_a_credential`]), such as
///   `azure_key`, `github_token`, `webhook_secret`, or `credential`;
/// - it sits in a list or object, at any depth, under a key that names a
///   credential, such as each item of `api_keys: ["..."]`, or the strings of
///   `"api_key": {"value": "..."}` and `"secrets": {"primary": "..."}`;
/// - it is shaped like a provider's API key ([`looks_like_a_provider_key`]);
/// - [`is_secret_text`] counts it, such as a URL with a password or a
///   `Bearer` value; under a key for people to read ([`PROSE_KEY_PARTS`]),
///   a `Name: value` line does not count;
/// - it is the `value` of an object that names a credential header or
///   parameter ([`credential_entry_value`]), such as `{"name": "x-api-key",
///   "value": "..."}` in a `headers` list or `{"key": "api-key", "value":
///   "..."}` in a `query_params` list;
/// - it is an entry of a `headers` map named like a credential header, such
///   as `{"headers": {"x-api-key": "..."}}`.
///
/// A null, true or false, or a number is never one, so `budget_tokens: 2048`
/// and `max_tokens: {"min": 1, "max": 4096}` pass.
pub(super) fn credential_fields(provider: &Value) -> Vec<(String, &Value)> {
    let mut found = Vec::new();
    find(provider, "", "", Place::default(), &mut found);
    found
}

/// Where a value sits, as [`find`] needs it.
#[derive(Clone, Copy, Default)]
struct Place {
    /// The value is one header written as an object: an item of a `headers`
    /// list, or the object under a `header` key.
    header_entry: bool,
    /// The value sits, at any depth, in a list or object under a key that
    /// names a credential.
    under_credential: bool,
}

/// Adds to `found` the fields [`credential_fields`] describes in `value`, at
/// `path`, under the key `key`, a list item taking its list's key.
fn find<'a>(
    value: &'a Value,
    path: &str,
    key: &str,
    place: Place,
    found: &mut Vec<(String, &'a Value)>,
) {
    let key_part = last_part(key);
    let under_credential = place.under_credential || names_a_credential(key);
    match value {
        Value::String(text) => {
            if is_filled(text) && (place.under_credential || is_credential_text(key, text)) {
                found.push((path.to_owned(), value));
            }
        }
        Value::Array(items) => {
            let item_place = Place {
                header_entry: key_part.as_deref() == Some(HEADERS_KEY_PART),
                under_credential,
            };
            for (index, item) in items.iter().enumerate() {
                find(item, &format!("{path}[{index}]"), key, item_place, found);
            }
        }
        Value::Object(fields) => {
            if let Some(entry_value) = credential_entry_value(fields, place.header_entry) {
                found.push((join(path, ENTRY_VALUE_KEY), entry_value));
            }
            let header_map = !place.header_entry && key_part.as_deref() == Some(HEADERS_KEY_PART);
            for (name, child) in fields {
                let child_path = join(path, name);
                let map_entry = header_map
                    && is_integration_credential_header(name)
                    && child
                        .as_str()
                        .is_some_and(is_filled);
                if map_entry {
                    found.push((child_path, child));
                } else {
                    let child_place = Place {
                        header_entry: child.is_object() && last_part(name).as_deref() == Some(HEADER_KEY_PART),
                        under_credential,
                    };
                    find(child, &child_path, name, child_place, found);
                }
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// The `value` of `fields`, an object written as a name and a value, when
/// that value is a string that is not blank and the object names a
/// credential:
///
/// - in one header written as an object (`header_entry`), its `name`,
///   `header`, or `key` is a credential header
///   ([`is_integration_credential_header`]);
/// - anywhere, its `header` is a credential header, or its `name` or `key`
///   is a field name, with no white space, that [`names_a_credential`]
///   counts, such as `api-key` in `{"key": "api-key", "value": "..."}`. The
///   looser header-name match is not used here, so a model named
///   `Tokenizer-1` with a `value` passes. A name with white space is text
///   for people, such as the model `{"name": "Key Turbo", "value":
///   "key-turbo"}`, so it does not count.
fn credential_entry_value(
    fields: &Map<String, Value>,
    header_entry: bool,
) -> Option<&Value> {
    let named = ENTRY_NAME_KEYS
        .iter()
        .filter_map(|name_key| {
            fields
                .get(*name_key)?
                .as_str()
                .map(|name| (*name_key, name))
        })
        .any(|(name_key, name)| {
            if header_entry || name_key == HEADER_KEY_PART {
                is_integration_credential_header(name)
            } else {
                is_filled(name) && !name.contains(char::is_whitespace) && names_a_credential(name)
            }
        });
    fields
        .get(ENTRY_VALUE_KEY)
        .filter(|value| {
            named
                && value
                    .as_str()
                    .is_some_and(is_filled)
        })
}

/// `path` without its list positions, so `models[1].token` gives
/// `models[].token`, and a field moved by a model added or removed before it
/// keeps its path.
fn without_positions(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut in_brackets = false;
    for character in path.chars() {
        match character {
            '[' => {
                in_brackets = true;
                out.push('[');
            }
            ']' => {
                in_brackets = false;
                out.push(']');
            }
            _ if in_brackets => {}
            _ => out.push(character),
        }
    }
    out
}

/// Whether the string `text` under the key `key` may hold a credential by
/// its key or its own shape, as [`credential_fields`] describes.
fn is_credential_text(
    key: &str,
    text: &str,
) -> bool {
    let prose = last_part(key).is_some_and(|part| PROSE_KEY_PARTS.contains(&part.as_str()));
    names_a_credential(key)
        || looks_like_a_provider_key(text.trim())
        || if prose {
            is_secret_text_ignoring_header_lines(text)
        } else {
            is_secret_text(text)
        }
}

/// Whether `key` names a credential: its last [`meaningful_key_parts`] part
/// is one of [`CREDENTIAL_KEY_WORDS`], in any letter case and with `_`, `-`,
/// or camel case between its parts, unless its parts joined by `_` are one of
/// [`NOT_CREDENTIAL_KEYS`] or it counts things ([`is_count_key`]).
fn names_a_credential(key: &str) -> bool {
    let parts = meaningful_key_parts(key);
    let Some(last) = parts.last() else {
        return false;
    };
    CREDENTIAL_KEY_WORDS.contains(&last.as_str())
        && !NOT_CREDENTIAL_KEYS.contains(&parts.join("_").as_str())
        && !is_count_key(key)
}

/// The last of the [`meaningful_key_parts`] of `key`.
fn last_part(key: &str) -> Option<String> {
    meaningful_key_parts(key).pop()
}

/// Whether `text` is not blank.
fn is_filled(text: &str) -> bool {
    !text.trim().is_empty()
}

/// `name` below `path`, as `path.name`, or `name` alone at the top.
fn join(
    path: &str,
    name: &str,
) -> String {
    if path.is_empty() {
        name.to_owned()
    } else {
        format!("{path}.{name}")
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::new_credential_field;

    const PROVIDER_KEY: &str = "sk-proj-0123456789abcdef0123456789abcdef";
    const AZURE_KEY: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn token_counts_parameter_keys_and_other_ordinary_fields_are_not_a_credential() {
        for (name, provider) in [
            (
                "thinking budget",
                json!({"request_profile": {"required_params": {"thinking": {"type": "enabled", "budget_tokens": 2048}}}}),
            ),
            ("context window", json!({"models": [{"context_window_tokens": 200000}]})),
            ("price per million tokens", json!({"models": [{"cost_per_1m_tokens": 3.0}]})),
            ("max tokens range", json!({"model_parameters": [{"max_tokens": {"min": 1, "max": 4096}}]})),
            ("parameter key", json!({"model_parameters": [{"key": "temperature", "type": "number"}]})),
            ("param aliases", json!({"request_profile": {"param_aliases": {"max_tokens": "max_completion_tokens"}}})),
            ("api keys count", json!({"rate_limiting": {"api_keys": 3, "num_keys": 2}})),
            ("auth scheme", json!({"auth": {"type": "bearer", "scheme": "header", "key": "Authorization"}})),
            ("tokenizer tokens", json!({"models": [{"eos_token": "</s>", "pad_token": "<pad>"}]})),
            ("blank key", json!({"api_key": "", "token": "  "})),
            ("null and flags", json!({"api_key": null, "token": true, "secret": 1})),
            ("heading in a description", json!({"description": "Tokens: up to 128k per request"})),
            ("model named like a header", json!({"models": [{"name": "Key Turbo", "value": "key-turbo"}]})),
            (
                "one-word model name with a header word",
                json!({"models": [{"name": "Tokenizer-1", "value": "tok-1"}, {"name": "Keyword-Extractor", "value": "kw"}]}),
            ),
            ("non-credential header", json!({"headers": [{"name": "anthropic-version", "value": "2023-06-01"}]})),
            ("short sk- id", json!({"models": [{"value": "sk-small"}]})),
            ("secret id fields", json!({"api_key_secret": "openai-prod", "auth_secret": "custom-auth"})),
            ("api keys count only", json!({"api_keys": 3})),
            ("non-credential header by key", json!({"headers": [{"key": "anthropic-version", "value": "2023-06-01"}]})),
            ("prompt cache key", json!({"request_profile": {"required_params": {"prompt_cache_key": "chat-1"}}})),
            ("forward caller token flag", json!({"requires_forward_caller_token": {"type": "boolean"}})),
            (
                "non-credential query parameter",
                json!({"query_params": [{"key": "api-version", "value": "2024-06-01"}]}),
            ),
            (
                "catalog label and validation",
                json!({"api_key_label": "OpenAI API key", "api_key_validation": "mandatory"}),
            ),
        ] {
            assert_eq!(new_credential_field(None, &provider), None, "{name}");
        }
    }

    #[test]
    fn a_string_that_may_hold_a_credential_is_found_by_its_path() {
        for (path, provider) in [
            ("api_key", json!({"api_key": PROVIDER_KEY})),
            ("apiKey", json!({"apiKey": "plain-value"})),
            ("settings.token", json!({"settings": {"token": "plain-value"}})),
            ("auth.client_secret", json!({"auth": {"client_secret": "plain-value"}})),
            ("extra", json!({"extra": PROVIDER_KEY})),
            ("models[0].api_keys[0]", json!({"models": [{"api_keys": [PROVIDER_KEY]}]})),
            ("headers[0].value", json!({"headers": [{"name": "x-api-key", "value": "plain-value"}]})),
            ("extra_headers.X-Api-Key", json!({"extra_headers": {"X-Api-Key": "plain-value"}})),
            ("auth.value", json!({"auth": {"header": "Authorization", "value": "plain-value"}})),
            ("default_base_url", json!({"default_base_url": "https://user:pass1234@llm.example"})),
            ("hero.headers[0]", json!({"hero": {"headers": [format!("Authorization: Bearer {PROVIDER_KEY}")]}})),
            ("description", json!({"description": format!("Bearer {PROVIDER_KEY}")})),
            ("api_keys[0]", json!({"api_keys": [AZURE_KEY]})),
            ("Ocp-Apim-Subscription-Key", json!({"Ocp-Apim-Subscription-Key": "plain-value"})),
            ("headers[0].value", json!({"headers": [{"key": "x-api-key", "value": "abc"}]})),
            ("header.value", json!({"header": {"name": "x-api-key", "value": "abc"}})),
        ] {
            assert_eq!(new_credential_field(None, &provider).as_deref(), Some(path), "{path}");
        }
    }

    #[test]
    fn a_key_ending_in_a_credential_word_is_found() {
        for (path, provider) in [
            ("azure_key", json!({"azure_key": AZURE_KEY})),
            ("github_token", json!({"github_token": "ghp_0123456789abcdef"})),
            ("webhook_secret", json!({"webhook_secret": "plain-value"})),
            ("credential", json!({"credential": "plain-value"})),
            ("smtpPassword", json!({"smtpPassword": "plain-value"})),
        ] {
            assert_eq!(new_credential_field(None, &provider).as_deref(), Some(path), "{path}");
        }
    }

    #[test]
    fn a_string_inside_an_object_under_a_credential_key_is_found() {
        for (path, provider) in [
            ("api_key.value", json!({"api_key": {"value": "plain-value"}})),
            ("secrets.primary", json!({"secrets": {"primary": "plain-value"}})),
            ("credentials.openai", json!({"credentials": {"openai": "plain-value"}})),
            ("api_keys[0].value", json!({"api_keys": [{"value": "plain-value"}]})),
        ] {
            assert_eq!(new_credential_field(None, &provider).as_deref(), Some(path), "{path}");
        }
    }

    #[test]
    fn a_name_and_value_entry_naming_a_credential_is_found_outside_headers() {
        for (path, provider) in [
            ("query_params[0].value", json!({"query_params": [{"key": "api-key", "value": "plain-value"}]})),
            ("query_params[0].value", json!({"query_params": [{"name": "access_token", "value": "plain-value"}]})),
        ] {
            assert_eq!(new_credential_field(None, &provider).as_deref(), Some(path), "{path}");
        }
    }

    #[test]
    fn a_credential_field_already_held_is_left_alone_and_a_new_or_changed_one_counts() {
        let before = json!({"name": "Acme", "api_key": PROVIDER_KEY, "models": [{"value": "a", "token": "t-1"}]});
        let renamed = json!({"name": "Acme 2", "api_key": PROVIDER_KEY, "models": [{"value": "a", "token": "t-1"}]});
        let model_added_first = json!({
            "name": "Acme", "api_key": PROVIDER_KEY, "models": [{"value": "z"}, {"value": "a", "token": "t-1"}]
        });
        let key_changed = json!({"name": "Acme", "api_key": "sk-proj-ffffffffffffffffffffffffffffffff", "models": [{"value": "a", "token": "t-1"}]});
        let key_moved = json!({"name": "Acme", "extra_key": PROVIDER_KEY, "secret": "s-1", "models": [{"value": "a", "token": "t-1"}]});

        assert_eq!(new_credential_field(Some(&before), &renamed), None);
        assert_eq!(new_credential_field(Some(&before), &model_added_first), None);
        assert_eq!(new_credential_field(Some(&before), &key_changed).as_deref(), Some("api_key"));
        assert_eq!(new_credential_field(Some(&before), &key_moved).as_deref(), Some("extra_key"));
    }
}
