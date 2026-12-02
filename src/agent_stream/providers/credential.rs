//! Finds a field of a provider that may hold a credential, which `providers
//! create`, `update`, and the model and price commands refuse to save,
//! because the Model catalog keeps every field in plain text.
//!
//! A catalog entry holds many fields whose names look like a credential but
//! are not one, such as `max_tokens`, `budget_tokens`, `api_key_label`, or a
//! model parameter's `key`. So only a string is ever taken for a credential,
//! and only by a key name that clearly holds one, by the shape of the text,
//! or as the value of a credential header.

use serde_json::{Map, Value};

use super::connect::looks_like_a_provider_key;
use crate::integration_masking::{
    is_integration_credential_header, is_secret_text, is_secret_text_ignoring_header_lines, meaningful_key_parts,
};

/// Key endings, after [`meaningful_key_parts`] joined by `_`, that name a
/// credential, such as `api_key`, `apiKey`, `X-Api-Key`, `client_secret`,
/// `Ocp-Apim-Subscription-Key`, or `auth_token`. An ending matches the whole
/// key or its last parts, so `password` matches `smtp_password` but not
/// `nopassword`. A bare `secret` ending is left out, so Agent Stream's own
/// secret-id fields `api_key_secret` and `auth_secret` are not one.
const CREDENTIAL_KEY_ENDINGS: &[&str] = &[
    "api_key",
    "api_keys",
    "apikey",
    "apikeys",
    "api_token",
    "access_key",
    "subscription_key",
    "client_secret",
    "secret_key",
    "secret_access_key",
    "secrets",
    "password",
    "passwords",
    "passwd",
    "passphrase",
    "credentials",
    "authorization",
    "access_token",
    "refresh_token",
    "auth_token",
    "bearer_token",
    "session_token",
    "bearer",
    "private_key",
];

/// Keys that name a credential only as the whole key: a `token` alone, since
/// other keys ending in `token`, such as a tokenizer's `eos_token`, are not
/// one, and a `secret` alone, since `api_key_secret` names a secret by its id.
const WHOLE_CREDENTIAL_KEYS: &[&str] = &["token", "secret"];

/// Last key parts of text written for people, such as a `description`, where
/// a `Name: value` line is more often a heading than a header.
const PROSE_KEY_PARTS: &[&str] = &["description", "label", "title", "name"];

/// The last key part of a list or map of headers, such as `headers` or
/// `extra_headers`.
const HEADERS_KEY_PART: &str = "headers";

/// The last key part of one header written as an object, such as
/// `{"header": {"name": "x-api-key", "value": "..."}}`.
const HEADER_KEY_PART: &str = "header";

/// The keys that name a header written as an object, such as
/// `{"name": "x-api-key", "value": "..."}`, and the key of its value.
const HEADER_NAME_KEYS: [&str; 3] = ["name", "header", "key"];
const HEADER_VALUE_KEY: &str = "value";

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
/// - its key ends in one of [`CREDENTIAL_KEY_ENDINGS`] or is one of
///   [`WHOLE_CREDENTIAL_KEYS`]; a string in a list counts by the key of that
///   list;
/// - it is shaped like a provider's API key ([`looks_like_a_provider_key`]);
/// - [`is_secret_text`] counts it, such as a URL with a password or a
///   `Bearer` value; under a key for people to read ([`PROSE_KEY_PARTS`]),
///   a `Name: value` line does not count;
/// - it is the `value` of one header written as an object whose `name`,
///   `header`, or `key` is a credential header
///   ([`is_integration_credential_header`]): each item of a `headers` list,
///   or the object under a `header` key; or, anywhere, the `value` next to a
///   `header` naming one;
/// - it is an entry of a `headers` map named like a credential header, such
///   as `{"headers": {"x-api-key": "..."}}`.
///
/// A null, true or false, a number, an object, or a list is never one by its
/// own key, so `budget_tokens`, `max_tokens: {"min": 1, "max": 4096}`, and a
/// model parameter's `key` pass, and the catalog schema's own fields pass.
pub(super) fn credential_fields(provider: &Value) -> Vec<(String, &Value)> {
    let mut found = Vec::new();
    find(provider, "", "", false, &mut found);
    found
}

/// Adds to `found` the fields [`credential_fields`] describes in `value`, at
/// `path`, under the key `key`. `entry` says `value` is one header written as
/// an object: an item of a `headers` list, or the object under a `header` key.
fn find<'a>(
    value: &'a Value,
    path: &str,
    key: &str,
    entry: bool,
    found: &mut Vec<(String, &'a Value)>,
) {
    let key_part = last_part(key);
    match value {
        Value::String(text) => {
            if is_credential_text(key, text) {
                found.push((path.to_owned(), value));
            }
        }
        Value::Array(items) => {
            let entries = key_part.as_deref() == Some(HEADERS_KEY_PART);
            for (index, item) in items.iter().enumerate() {
                find(item, &format!("{path}[{index}]"), key, entries, found);
            }
        }
        Value::Object(fields) => {
            let name_keys: &[&str] = if entry {
                &HEADER_NAME_KEYS
            } else {
                &[HEADER_KEY_PART]
            };
            if let Some(header_value) = credential_header_value(fields, name_keys) {
                found.push((join(path, HEADER_VALUE_KEY), header_value));
            }
            let header_map = !entry && key_part.as_deref() == Some(HEADERS_KEY_PART);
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
                    let child_entry = child.is_object() && last_part(name).as_deref() == Some(HEADER_KEY_PART);
                    find(child, &child_path, name, child_entry, found);
                }
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// The `value` of `fields` when one of `name_keys` in it names a credential
/// header and that value is a string that is not blank.
fn credential_header_value<'a>(
    fields: &'a Map<String, Value>,
    name_keys: &[&str],
) -> Option<&'a Value> {
    let named = name_keys
        .iter()
        .filter_map(|name_key| {
            fields
                .get(*name_key)?
                .as_str()
        })
        .any(is_integration_credential_header);
    fields
        .get(HEADER_VALUE_KEY)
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

/// Whether the string `text` under the key `key` may hold a credential, as
/// [`credential_fields`] describes.
fn is_credential_text(
    key: &str,
    text: &str,
) -> bool {
    if !is_filled(text) {
        return false;
    }
    let prose = last_part(key).is_some_and(|part| PROSE_KEY_PARTS.contains(&part.as_str()));
    names_a_credential(key)
        || looks_like_a_provider_key(text.trim())
        || if prose {
            is_secret_text_ignoring_header_lines(text)
        } else {
            is_secret_text(text)
        }
}

/// Whether `key` names a credential: it is one of [`WHOLE_CREDENTIAL_KEYS`],
/// or ends in one of [`CREDENTIAL_KEY_ENDINGS`], in any letter case and with
/// `_`, `-`, or camel case between its parts.
fn names_a_credential(key: &str) -> bool {
    let joined = meaningful_key_parts(key).join("_");
    WHOLE_CREDENTIAL_KEYS.contains(&joined.as_str())
        || CREDENTIAL_KEY_ENDINGS
            .iter()
            .any(|ending| {
                joined
                    .strip_suffix(ending)
                    .is_some_and(|before| before.is_empty() || before.ends_with('_'))
            })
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
            ("non-credential header", json!({"headers": [{"name": "anthropic-version", "value": "2023-06-01"}]})),
            ("short sk- id", json!({"models": [{"value": "sk-small"}]})),
            ("secret id fields", json!({"api_key_secret": "openai-prod", "auth_secret": "custom-auth"})),
            ("api keys count only", json!({"api_keys": 3})),
            ("non-credential header by key", json!({"headers": [{"key": "anthropic-version", "value": "2023-06-01"}]})),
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
            ("api_keys[0]", json!({"api_keys": ["0123456789abcdef0123456789abcdef"]})),
            ("Ocp-Apim-Subscription-Key", json!({"Ocp-Apim-Subscription-Key": "plain-value"})),
            ("headers[0].value", json!({"headers": [{"key": "x-api-key", "value": "abc"}]})),
            ("header.value", json!({"header": {"name": "x-api-key", "value": "abc"}})),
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
