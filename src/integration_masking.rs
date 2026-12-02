//! Hides the credentials in Agent Stream's integration answers before the
//! CLI prints them. A credential Agent Stream keeps when an update leaves it
//! out is removed; any other one, found by its key, its header name, or the
//! shape of its value, is replaced with a placeholder that `create` and
//! `update` refuse, and the put-back note says how to get the real value
//! again.

use serde_json::{Value, json};

use crate::{
    client::sanitize_for_terminal,
    commands::{INTEGRATION_CREDENTIAL_PLACEHOLDER, ReadBack},
};

/// Configuration keys that hold a credential without naming one: a webhook
/// URL is a bearer secret and a Redis URL can carry a password.
///
/// These keys, [`INTEGRATION_CREDENTIAL_KEY_ENDINGS`], and
/// [`INTEGRATION_CREDENTIAL_HEADER_PARTS`] copy the lists Agent Stream leaves
/// out of its integration answers and puts back when an update leaves them
/// out, so the CLI may remove these values instead of masking them. Checked
/// against `affinidi-ai/agent-stream` at commit `2169405`, in
/// `src/storage/integration_credentials.rs`: `CREDENTIAL_KEYS` (without its
/// `headers`, which [`HEADERS`] covers), `CREDENTIAL_KEY_SUFFIXES`, and
/// `CREDENTIAL_HEADER_PARTS`, matched by `is_credential_key` and
/// `is_credential_header` and put back by `keep_stored_credentials`. If
/// Agent Stream narrows one of its lists, narrow the CLI's list too, or an
/// edited `get` answer sent back with `update` deletes that credential.
const INTEGRATION_CREDENTIAL_KEYS: &[&str] = &["redis_url", "url", "webhook_url"];

/// Key endings that name a credential, such as `smtp_password`,
/// `signing_secret`, `secret_key`, or `provider_api_key`.
const INTEGRATION_CREDENTIAL_KEY_ENDINGS: &[&str] =
    &["password", "secret", "secret_key", "api_key", "apikey", "token", "private_key", "access_key", "credentials"];

/// Key endings that look like a credential although Agent Stream neither
/// leaves them out of its answers nor keeps them, such as `private_key_pem`,
/// `ssh_passphrase`, `client_credential`, `authorization`, `smtp_passwd`, or
/// `connection_string`.
const SECRET_LOOKING_KEY_ENDINGS: &[&str] = &[
    "key_pem",
    "passphrase",
    "credential",
    "authorization",
    "passwd",
    "pwd",
    "apikeys",
    "connection_string",
    "connectionstring",
];

/// Words that look like a credential only as the whole key or its last
/// part ([`key_parts`]), such as `key` in `signing_key`, `signingKey`, or
/// `HMACKey`, `pass` in `smtp_pass`, or `tokens` in `access_tokens`, so that
/// a key like `bypass`, `keyword`, or `monkey` is not one.
const SECRET_LOOKING_KEY_WORDS: &[&str] = &[
    "pass",
    "key",
    "keys",
    "tokens",
    "secrets",
    "passwords",
    "passphrases",
    "bearer",
    "jwt",
    "auth",
    "cookie",
    "cookies",
];

/// Parts before a last `key` or `keys` that name something other than a
/// credential, such as a Kafka `partition_key`, a DynamoDB `sort_key`, or a
/// `prompt_cache_key`. A `routing_key` is not one of them, because in
/// PagerDuty Events v2 it is the integration's secret key.
const NON_SECRET_KEY_QUALIFIERS: &[&str] =
    &["partition", "ordering", "sort", "range", "foreign", "cache", "idempotency", "dedup", "deduplication"];

/// Last key parts that say how a value is written rather than what it is,
/// which [`looks_like_a_credential_key`] looks past, such as the `base64` of
/// `jwt_secret_base64` or the `hex` of `hmac_key_hex`. A `v` followed by
/// digits, such as the `v2` of `signing_key_v2`, and digits alone count too.
const KEY_ENCODING_PARTS: &[&str] = &["base64", "b64", "hex", "pem", "der", "raw", "enc", "encoded"];

/// A key part that, before a last `key` or `keys`, marks a public key, such as
/// `public_key_pem` or `publicKey`, which [`looks_like_a_credential_key`] does
/// not count.
const PUBLIC_KEY_PART: &str = "public";

/// Last key parts that count things when one of [`COUNT_WORDS`] comes
/// before them, so a number under `max_tokens` or `num_keys` is kept
/// although the key looks like a credential, while one under `api_keys` or
/// `keys` is not.
const COUNT_KEY_PARTS: &[&str] = &["tokens", "keys"];

/// Key parts that, before a last part of [`COUNT_KEY_PARTS`], make the key a
/// count, such as the `max` of `max_tokens` or `maxOutputTokens`.
const COUNT_WORDS: &[&str] = &["max", "min", "num", "count", "limit", "total"];

/// Keys that describe a credential rather than hold it, such as the `type`
/// and `header` of an `api_key` object, the `client_id` and `token_url` of an
/// OAuth client, or the `kid` of a JWK. A bare `id` is not one, because
/// under a `token` or `auth` key it can hold the token itself, as the `id` of
/// an OpenStack Keystone `token` does. A key matches when its [`key_parts`]
/// joined by `_` equal one, so `clientId` and `CLIENT_ID` match `client_id`.
/// Below a credential-looking key, a number under one is kept, and so is a
/// string unless [`is_secret_text`] counts it.
const CREDENTIAL_DESCRIPTION_KEYS: &[&str] = &[
    "type",
    "kind",
    "scheme",
    "header",
    "header_name",
    "name",
    "in",
    "algorithm",
    "alg",
    "format",
    "encoding",
    "kid",
    "key_id",
    "client_id",
    "region",
    "port",
    "audience",
    "scope",
    "scopes",
    "token_url",
];

/// Setting names, in a URL query or a connection string, that carry a
/// credential although they do not look like one, such as the `sig` of a
/// shared access signature, or the `SharedAccessSignature` setting of an
/// Azure connection string.
const SECRET_SETTING_NAMES: &[&str] = &["sig", "signature", "sharedaccesssignature"];

/// URL schemes whose user info, when it has no password, is a login name
/// rather than a token, such as the `git` in `ssh://git@host`.
const LOGIN_NAME_SCHEMES: &[&str] = &["ssh", "sftp", "scp", "git", "git+ssh", "ssh+git", "svn+ssh"];

/// URI schemes written without `//`, which a scheme-less `user:pass@host`
/// check must not read as a user name, such as `mailto:ops@example.com`.
const OPAQUE_SCHEMES: &[&str] = &["mailto", "sip", "sips", "tel", "xmpp", "im", "pres"];

/// Parts of a header name that mark a credential, such as `Authorization` or
/// `X-Api-Key`.
const INTEGRATION_CREDENTIAL_HEADER_PARTS: &[&str] =
    &["auth", "cookie", "cred", "key", "pass", "secret", "session", "token"];

/// Header names, lowercased, that only ever carry a credential, so a
/// `Name:value` line with one of them counts even with no white space after
/// the colon and no `-` in the name.
const WELL_KNOWN_CREDENTIAL_HEADERS: &[&str] =
    &["authorization", "proxy-authorization", "cookie", "x-api-key", "api-key", "apikey"];

/// The `configuration` key holding the headers a webhook sends. Agent Stream
/// leaves the credential entries of a top-level `headers` object out of its
/// answers in any letter case of the key, but keeps them on update only
/// under this exact key.
pub(crate) const HEADERS: &str = "headers";

/// The `configuration` key Agent Stream records the pinned destination of an
/// integration's secret references under. It sets and strips only this exact
/// key, at the top level.
const PINNED_DESTINATION: &str = "pinned_destination";

/// The top-level `configuration` key mapping header names to secret ids.
/// Agent Stream reads only this exact key.
const HEADER_REFERENCES: &str = "headers_secret_id";

/// The ending of a `configuration` key naming a secret by its id. Agent
/// Stream reads only this exact ending, and refuses a key that ends in it
/// with other letter case.
const SECRET_REFERENCE_ENDING: &str = "_secret_id";

/// The credentials [`hide_integration_credentials`] hid, each named by its
/// path, such as `configuration.smtp_password`, once however many
/// integrations held it.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct HiddenIntegrationCredentials {
    /// Credentials Agent Stream keeps when an update leaves them out, which
    /// were removed.
    removed: Vec<String>,
    /// Every other credential, which was replaced with
    /// [`INTEGRATION_CREDENTIAL_PLACEHOLDER`]: Agent Stream deletes it when an
    /// update leaves it out.
    masked: Vec<String>,
    /// Where each masked credential sits, as the put-back note names it.
    put_back: Vec<PutBack>,
}

/// Where a masked credential sits: its path, the ID of its integration in a
/// list, and how its value can be had again on Agent Stream.
#[derive(Debug, Clone, PartialEq)]
struct PutBack {
    path: String,
    integration: Option<String>,
    read_back: ReadBack,
}

impl PutBack {
    /// The quoted path, followed in a list by `of` and the integration's ID.
    fn place(&self) -> String {
        match &self.integration {
            Some(id) => format!("'{}' of {id}", self.path),
            None => format!("'{}'", self.path),
        }
    }
}

/// Adds `item` to `items` unless it is there already.
fn push_once<T: PartialEq>(
    items: &mut Vec<T>,
    item: T,
) {
    if !items.contains(&item) {
        items.push(item);
    }
}

/// What [`hide_integration_credentials`] does with a credential.
#[derive(Clone, Copy)]
enum Hiding {
    /// Removes it, because Agent Stream keeps the stored one when an update
    /// leaves it out.
    Remove,
    /// Replaces it with [`INTEGRATION_CREDENTIAL_PLACEHOLDER`], because Agent
    /// Stream would delete it if an update left it out, and the placeholder
    /// is refused before the token or the request is sent. The [`ReadBack`] says how the
    /// put-back note tells the caller to get the value again.
    Mask(ReadBack),
}

impl HiddenIntegrationCredentials {
    /// Hides the credential `value` at `field` the way `hiding` says, and
    /// returns whether its entry stays in place.
    fn hide(
        &mut self,
        value: &mut Value,
        field: &str,
        hiding: Hiding,
    ) -> bool {
        let field = sanitize_for_terminal(field);
        let read_back = match hiding {
            Hiding::Remove => {
                push_once(&mut self.removed, field);
                return false;
            }
            Hiding::Mask(read_back) => read_back,
        };
        push_once(
            &mut self.put_back,
            PutBack {
                path: field.clone(),
                integration: None,
                read_back,
            },
        );
        push_once(&mut self.masked, field);
        *value = json!(INTEGRATION_CREDENTIAL_PLACEHOLDER);
        true
    }

    /// Adds what was `found` in one integration's `configuration`, naming
    /// where each masked one sits after `integration`, the ID of an
    /// integration in a list, when there is one.
    fn absorb(
        &mut self,
        found: Self,
        integration: Option<&str>,
    ) {
        for field in found.removed {
            push_once(&mut self.removed, field);
        }
        for field in found.masked {
            push_once(&mut self.masked, field);
        }
        for put_back in found.put_back {
            push_once(
                &mut self.put_back,
                PutBack {
                    integration: integration.map(str::to_owned),
                    ..put_back
                },
            );
        }
    }

    /// Every hidden path, the removed ones first.
    pub(crate) fn names(&self) -> Vec<&str> {
        self.removed
            .iter()
            .chain(&self.masked)
            .map(String::as_str)
            .collect()
    }

    /// The note asking for each masked value back before the answer is sent
    /// to `create` or `update`, then the hint of each [`ReadBack`] among them,
    /// led by the places it covers when they differ, or nothing when none
    /// was masked.
    pub(crate) fn put_back_note(&self) -> Option<String> {
        if self.put_back.is_empty() {
            return None;
        }
        let all: Vec<String> = self
            .put_back
            .iter()
            .map(PutBack::place)
            .collect();
        let groups: Vec<(ReadBack, Vec<String>)> = [ReadBack::Returned, ReadBack::EnterAgain, ReadBack::InSecrets]
            .into_iter()
            .map(|read_back| {
                let places = self
                    .put_back
                    .iter()
                    .filter(|put_back| put_back.read_back == read_back)
                    .map(PutBack::place)
                    .collect::<Vec<_>>();
                (read_back, places)
            })
            .filter(|(_, places)| !places.is_empty())
            .collect();
        let how_to_read = match groups.as_slice() {
            [(read_back, _)] => format!("{}.", read_back.hint()),
            _ => groups
                .iter()
                .map(|(read_back, places)| format!("For {}: {}.", places.join(", "), read_back.hint()))
                .collect::<Vec<_>>()
                .join(" "),
        };
        Some(format!(
            "note: put the real value back in {} before sending this to create or update, which refuse the \
             placeholder; removing such a field deletes it from the integration. {how_to_read}",
            all.join(", ")
        ))
    }
}

/// Hides, in the `configuration` of one integration or of each in a list,
/// every value that looks like a credential, and leaves the rest as it is.
///
/// Only what Agent Stream itself leaves out of its answers and keeps when an
/// update leaves it out is removed: a top-level key that names a credential
/// in Agent Stream's terms ([`INTEGRATION_CREDENTIAL_KEYS`] and
/// [`INTEGRATION_CREDENTIAL_KEY_ENDINGS`]), whatever its value, and a
/// credential-named entry of the top-level `headers` object, spelled exactly
/// so. Every other credential is replaced with
/// [`INTEGRATION_CREDENTIAL_PLACEHOLDER`], at any depth and inside arrays:
///
/// - by key name, every string and number under a key that names or looks
///   like a credential ([`is_integration_credential_key`] or
///   [`looks_like_a_credential_key`]), however deep in the objects and arrays
///   below it, such as the `value` of `api_key: {"header": "X-Key", "value":
///   "..."}` or each item of `passwords: [1234]`. Kept there are null, a
///   boolean, a `<key>_secret_id` reference, a number whose own key counts
///   things ([`is_count_key`]), such as `max_tokens: 1000`, and a number or
///   string whose own key describes the credential
///   ([`CREDENTIAL_DESCRIPTION_KEYS`]), such as `type`, `client_id`, or
///   `region`, though a string there, or in a reference, is still masked
///   when [`is_secret_text`] counts it;
/// - by header name, a credential-named entry of any other `headers` object,
///   the same way;
/// - a top-level `headers`, in any letter case, that is not an object, and
///   the credential-named entries of a top-level `headers` object spelled
///   other than `headers`, whatever their value, which Agent Stream leaves
///   out of its answers without keeping them;
/// - by value, whatever its key, any string [`is_secret_text`] counts.
///
/// Key and header names match in any letter case, as Agent Stream matches
/// them, except the three it reads only as written: a string under a key
/// ending in `_secret_id` and the top-level `headers_secret_id` map name
/// secrets rather than holding them, so they are kept unless
/// [`is_secret_text`] counts them, and the top-level `pinned_destination`
/// holds only the host and port Agent Stream pinned, so it is kept.
/// Any other spelling of them, and a nested `pinned_destination`, are
/// searched like any other value. An empty value, and one made only of
/// `${VARIABLE}` placeholders, holds no secret and is kept. In a list, the
/// put-back note names each masked one with the ID of its integration.
pub(crate) fn hide_integration_credentials(value: &mut Value) -> HiddenIntegrationCredentials {
    let mut hidden = HiddenIntegrationCredentials::default();
    let listed = value.is_array();
    let integrations: Vec<&mut Value> = match value {
        Value::Array(items) => items.iter_mut().collect(),
        integration => vec![integration],
    };
    for integration in integrations {
        let id = integration
            .get("id")
            .and_then(Value::as_str)
            .filter(|_| listed)
            .map(sanitize_for_terminal);
        let Some(configuration) = integration
            .get_mut("configuration")
            .and_then(Value::as_object_mut)
        else {
            continue;
        };
        let mut found = HiddenIntegrationCredentials::default();
        hide_credentials_in(configuration, "configuration", true, &mut found);
        hidden.absorb(found, id.as_deref());
    }
    hidden
}

/// Whether `value` holds entries or items rather than being a leaf.
fn is_container(value: &Value) -> bool {
    value.is_object() || value.is_array()
}

fn hide_credentials_in(
    entries: &mut serde_json::Map<String, Value>,
    path: &str,
    top_level: bool,
    hidden: &mut HiddenIntegrationCredentials,
) {
    let mut nested = Vec::new();
    entries.retain(|key, child| {
        if top_level && key == PINNED_DESTINATION {
            return true;
        }
        let field = format!("{path}.{key}");
        if is_secret_reference(key, child, top_level) {
            hide_secret_shaped_references(child, &field, hidden);
            return true;
        }
        if top_level && key.eq_ignore_ascii_case(HEADERS) {
            let Some(headers) = child.as_object_mut() else {
                return !holds_integration_secret(child)
                    || hidden.hide(child, &field, Hiding::Mask(ReadBack::EnterAgain));
            };
            let entry_hiding = if key == HEADERS {
                Hiding::Remove
            } else {
                Hiding::Mask(ReadBack::InSecrets)
            };
            hide_headers(headers, &field, entry_hiding, hidden);
            return true;
        }
        if key.eq_ignore_ascii_case(HEADERS)
            && let Some(headers) = child.as_object_mut()
        {
            hide_headers(headers, &field, Hiding::Mask(ReadBack::Returned), hidden);
            return true;
        }
        let credential_named = is_integration_credential_key(&key.to_ascii_lowercase());
        if top_level && credential_named && holds_integration_secret(child) {
            return hidden.hide(child, &field, Hiding::Remove);
        }
        let under_credential =
            credential_named || looks_like_a_credential_key(key) || key.eq_ignore_ascii_case(HEADERS);
        if under_credential && !is_container(child) {
            hide_credential_leaves(child, &field, key, hidden);
            return true;
        }
        if is_secret_value(child) {
            return hidden.hide(child, &field, Hiding::Mask(ReadBack::Returned));
        }
        if is_container(child) {
            nested.push((key.clone(), under_credential));
        }
        true
    });
    hide_nested(entries, path, nested, hidden);
}

/// Searches the objects and arrays of `entries`, at `path`, that `nested`
/// names, each with whether it sits under a credential-looking key or header
/// name: [`hide_credential_leaves`] when it does, and
/// [`hide_credentials_below`] when it does not. It runs once the entries
/// themselves are judged, so every path at one depth is named before those
/// below it.
fn hide_nested(
    entries: &mut serde_json::Map<String, Value>,
    path: &str,
    nested: Vec<(String, bool)>,
    hidden: &mut HiddenIntegrationCredentials,
) {
    for (key, under_credential) in nested {
        if let Some(child) = entries.get_mut(&key) {
            let field = format!("{path}.{key}");
            if under_credential {
                hide_credential_leaves(child, &field, &key, hidden);
            } else {
                hide_credentials_below(child, &field, hidden);
            }
        }
    }
}

/// Hides the entries of the `headers` object at `field`. A credential-named
/// one is hidden the way `credential_hiding` says: whole, whatever its
/// value, when Agent Stream treats this `headers` as one of its own, and
/// otherwise every string and number in it, however deep, that
/// [`hide_credential_leaves`] hides. Any other entry is masked when
/// [`is_secret_value`] counts it, and searched when it is an object or array.
fn hide_headers(
    headers: &mut serde_json::Map<String, Value>,
    field: &str,
    credential_hiding: Hiding,
    hidden: &mut HiddenIntegrationCredentials,
) {
    let mut nested = Vec::new();
    headers.retain(|name, header| {
        let entry = format!("{field}.{name}");
        let credential_named = is_integration_credential_header(name);
        if credential_named {
            match credential_hiding {
                Hiding::Mask(ReadBack::Returned) if !is_container(header) => {
                    hide_credential_leaves(header, &entry, name, hidden);
                    return true;
                }
                Hiding::Mask(ReadBack::Returned) => {}
                _ => return !holds_integration_secret(header) || hidden.hide(header, &entry, credential_hiding),
            }
        } else if is_secret_value(header) {
            return hidden.hide(header, &entry, Hiding::Mask(ReadBack::Returned));
        }
        if is_container(header) {
            nested.push((name.clone(), credential_named));
        }
        true
    });
    hide_nested(headers, field, nested, hidden);
}

/// Whether `value` at `key`, matched in its exact letter case, names secrets
/// rather than holding them: a `<key>_secret_id` string, or the top-level
/// `headers_secret_id` map of header names to secret ids.
fn is_secret_reference(
    key: &str,
    value: &Value,
    top_level: bool,
) -> bool {
    if top_level && key == HEADER_REFERENCES {
        return value
            .as_object()
            .is_some_and(|references| {
                references
                    .values()
                    .all(Value::is_string)
            });
    }
    key.ends_with(SECRET_REFERENCE_ENDING) && value.is_string()
}

/// Masks each string of the secret reference `value` at `path`, a
/// `<key>_secret_id` string or the `headers_secret_id` map
/// ([`is_secret_reference`]), that [`is_secret_value`] counts, such as a
/// `postgres://u:hunter2@h/db` sent where a secret ID belongs. A secret ID
/// is kept.
fn hide_secret_shaped_references(
    value: &mut Value,
    path: &str,
    hidden: &mut HiddenIntegrationCredentials,
) {
    match value {
        Value::Object(references) => {
            for (name, reference) in references.iter_mut() {
                if is_secret_value(reference) {
                    hidden.hide(reference, &format!("{path}.{name}"), Hiding::Mask(ReadBack::Returned));
                }
            }
        }
        reference => {
            if is_secret_value(reference) {
                hidden.hide(reference, path, Hiding::Mask(ReadBack::Returned));
            }
        }
    }
}

/// Hides the credentials in `value`, below the top level of
/// `configuration` and under a key that does not look like a credential, at
/// any depth: by key name in the objects it holds, and each item of an array
/// that [`is_secret_value`] counts.
fn hide_credentials_below(
    value: &mut Value,
    path: &str,
    hidden: &mut HiddenIntegrationCredentials,
) {
    match value {
        Value::Object(object) => hide_credentials_in(object, path, false, hidden),
        Value::Array(items) => {
            for item in items {
                if is_secret_value(item) {
                    hidden.hide(item, path, Hiding::Mask(ReadBack::Returned));
                } else {
                    hide_credentials_below(item, path, hidden);
                }
            }
        }
        _ => {}
    }
}

/// Hides every string and number in `value`, which sits at `path` under the
/// credential-looking key or header name `key`, however deep in the objects
/// and arrays it holds, that [`hides_under_a_credential`] counts. An object's
/// entries are each judged by their own key, apart from a `<key>_secret_id`
/// reference, which is kept unless it is shaped like a credential
/// ([`hide_secret_shaped_references`]), and an array's items by the key that
/// holds it.
fn hide_credential_leaves(
    value: &mut Value,
    path: &str,
    key: &str,
    hidden: &mut HiddenIntegrationCredentials,
) {
    match value {
        Value::Object(entries) => {
            for (name, child) in entries.iter_mut() {
                let entry = format!("{path}.{name}");
                if is_secret_reference(name, child, false) {
                    hide_secret_shaped_references(child, &entry, hidden);
                } else {
                    hide_credential_leaves(child, &entry, name, hidden);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                hide_credential_leaves(item, path, key, hidden);
            }
        }
        leaf => {
            if hides_under_a_credential(key, leaf) {
                hidden.hide(leaf, path, Hiding::Mask(ReadBack::Returned));
            }
        }
    }
}

/// Whether the leaf `value`, whose own key is `key`, is hidden below a
/// credential-looking key: a string that [`is_secret_text`] counts, or that
/// holds something ([`holds_integration_secret`]) under a key that does not
/// describe the credential ([`is_description_key`]), and a number, unless
/// `key` describes the credential or counts things ([`is_count_key`]). A
/// boolean and null are kept.
fn hides_under_a_credential(
    key: &str,
    value: &Value,
) -> bool {
    match value {
        Value::String(text) => is_secret_text(text) || (holds_integration_secret(value) && !is_description_key(key)),
        Value::Number(_) => !is_description_key(key) && !is_count_key(key),
        _ => false,
    }
}

/// Whether `key`, its [`key_parts`] joined by `_`, is one of
/// [`CREDENTIAL_DESCRIPTION_KEYS`].
fn is_description_key(key: &str) -> bool {
    let joined = key_parts(key).join("_");
    CREDENTIAL_DESCRIPTION_KEYS.contains(&joined.as_str())
}

/// Whether `key` counts things: its last [`meaningful_key_parts`] part is one
/// of [`COUNT_KEY_PARTS`], with one of [`COUNT_WORDS`] among the parts before
/// it, such as `max_tokens`, `maxOutputTokens`, or `num_keys`.
fn is_count_key(key: &str) -> bool {
    let parts = meaningful_key_parts(key);
    parts
        .split_last()
        .is_some_and(|(last, before)| {
            COUNT_KEY_PARTS.contains(&last.as_str())
                && before
                    .iter()
                    .any(|part| COUNT_WORDS.contains(&part.as_str()))
        })
}

/// Whether `key`, lower-cased already, names a credential the way Agent
/// Stream does.
fn is_integration_credential_key(key: &str) -> bool {
    INTEGRATION_CREDENTIAL_KEYS.contains(&key)
        || INTEGRATION_CREDENTIAL_KEY_ENDINGS
            .iter()
            .any(|ending| key.ends_with(ending))
}

/// The lower-cased parts of `key`, split at `_`, `-`, `.`, an upper-case
/// letter after a lower-case letter or digit, and the last upper-case letter
/// of a run that a lower-case letter follows, so `signingKey`, `signing-key`,
/// and `SIGNING_KEY` all give `signing` and `key`, and `HMACKey` gives `hmac`
/// and `key`.
fn key_parts(key: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut part = String::new();
    let mut previous: Option<char> = None;
    let mut characters = key.chars().peekable();
    while let Some(character) = characters.next() {
        if matches!(character, '_' | '-' | '.') {
            parts.push(std::mem::take(&mut part));
        } else {
            let next_is_lower = characters
                .peek()
                .is_some_and(char::is_ascii_lowercase);
            if character.is_ascii_uppercase()
                && previous.is_some_and(|previous| {
                    previous.is_ascii_lowercase()
                        || previous.is_ascii_digit()
                        || (previous.is_ascii_uppercase() && next_is_lower)
                })
            {
                parts.push(std::mem::take(&mut part));
            }
            part.push(character.to_ascii_lowercase());
        }
        previous = Some(character);
    }
    parts.push(part);
    parts.retain(|part| !part.is_empty());
    parts
}

/// The [`key_parts`] of `key` without what says how its value is written:
/// last parts that are one of [`KEY_ENCODING_PARTS`], a `v` followed by
/// digits, or digits alone, keeping at least one part, and digits ending a
/// last part that is not one of those, keeping its letters. So
/// `signing_key_v2`, `hmac_key_hex`, and `key2` end in `key`, while
/// `base64` and `v2` stay whole.
fn meaningful_key_parts(key: &str) -> Vec<String> {
    let mut parts = key_parts(key);
    while let Some(last) = parts.last_mut() {
        if is_encoding_part(last) {
            if parts.len() == 1 {
                break;
            }
            parts.pop();
        } else {
            let letters = last
                .trim_end_matches(|character: char| character.is_ascii_digit())
                .len();
            if letters == last.len() {
                break;
            }
            last.truncate(letters);
        }
    }
    parts
}

/// Whether the key part `part` says how a value is written rather than what
/// it is ([`meaningful_key_parts`]).
fn is_encoding_part(part: &str) -> bool {
    let version = part
        .strip_prefix('v')
        .unwrap_or(part);
    KEY_ENCODING_PARTS.contains(&part)
        || (!version.is_empty()
            && version
                .chars()
                .all(|character| character.is_ascii_digit()))
}

/// Whether `key` looks like a credential although Agent Stream does not
/// treat it as one. Its [`meaningful_key_parts`] decide: a key ending in
/// `key` or `keys` with a `public` part before, such as `public_key_pem`,
/// does not count; otherwise it counts when the key, or its meaningful parts
/// joined by `_`, ends in one of [`SECRET_LOOKING_KEY_ENDINGS`], when those
/// joined parts end in one of [`INTEGRATION_CREDENTIAL_KEY_ENDINGS`], such as
/// `jwt_secret_base64`, or when its last meaningful part is one of
/// [`SECRET_LOOKING_KEY_WORDS`], apart from a `key` or `keys` that one of
/// [`NON_SECRET_KEY_QUALIFIERS`] comes before. Letter case does not matter.
fn looks_like_a_credential_key(key: &str) -> bool {
    let parts = meaningful_key_parts(key);
    let Some((last, before)) = parts.split_last() else {
        return false;
    };
    let names_a_key = matches!(last.as_str(), "key" | "keys");
    if names_a_key
        && before
            .iter()
            .any(|part| part == PUBLIC_KEY_PART)
    {
        return false;
    }
    let lower = key.to_ascii_lowercase();
    let joined = parts.join("_");
    if SECRET_LOOKING_KEY_ENDINGS
        .iter()
        .any(|ending| lower.ends_with(ending) || joined.ends_with(ending))
        || INTEGRATION_CREDENTIAL_KEY_ENDINGS
            .iter()
            .any(|ending| joined.ends_with(ending))
    {
        return true;
    }
    SECRET_LOOKING_KEY_WORDS.contains(&last.as_str())
        && !(names_a_key
            && before
                .last()
                .is_some_and(|qualifier| NON_SECRET_KEY_QUALIFIERS.contains(&qualifier.as_str())))
}

/// Whether `value` under `key` may hold a credential, by the key and value
/// rules the masking above uses: a string, number, object, or list under a
/// key that ends in one of [`INTEGRATION_CREDENTIAL_KEY_ENDINGS`], such as
/// `api_key` or `token`, or that [`looks_like_a_credential_key`] counts,
/// such as `key2` or `HMACKey`, apart from a number or a string under a
/// count such as `max_tokens` ([`is_count_key`]), which a catalog's
/// `param_aliases` and `required_params` use; or, under any key, a string that
/// [`is_secret_text`] counts. Null and a boolean hold none. Unlike the
/// integration masking, a bare `url` key does not count.
#[cfg(feature = "agent-stream")]
pub(crate) fn may_hold_a_credential(
    key: &str,
    value: &Value,
) -> bool {
    let lower = key.to_ascii_lowercase();
    let names_one = INTEGRATION_CREDENTIAL_KEY_ENDINGS
        .iter()
        .any(|ending| lower.ends_with(ending))
        || looks_like_a_credential_key(key);
    match value {
        Value::Null | Value::Bool(_) => false,
        Value::Number(_) => names_one && !is_count_key(key),
        Value::String(text) => (names_one && !is_count_key(key)) || is_secret_text(text),
        Value::Array(_) | Value::Object(_) => names_one,
    }
}

/// Whether `text` holds a credential whatever key it sits under, as
/// [`is_secret_text`] decides.
#[cfg(feature = "agent-stream")]
pub(crate) fn is_credential_text(text: &str) -> bool {
    is_secret_text(text)
}

pub(crate) fn is_integration_credential_header(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    INTEGRATION_CREDENTIAL_HEADER_PARTS
        .iter()
        .any(|part| name.contains(part))
}

/// Whether a credential value holds something secret: anything but null, an
/// empty string, or a string made only of `${VARIABLE}` placeholders, which
/// Agent Stream fills in at delivery. The rule Agent Stream applies to the
/// credentials it leaves out of its answers.
fn holds_integration_secret(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::String(text) => !text.is_empty() && !is_template_only(text),
        _ => true,
    }
}

/// Whether `value` is a string [`is_secret_text`] counts.
fn is_secret_value(value: &Value) -> bool {
    value
        .as_str()
        .is_some_and(is_secret_text)
}

/// Whether `text` holds a credential whatever key it sits under: a URL or
/// `user:password@host` login carrying one ([`is_secret_url`]), a PEM private
/// key, an `Authorization` value with the `Bearer` or `Basic` scheme, a
/// header line naming a credential header, such as `X-Api-Key: abc`, a
/// connection string with a credential setting, such as `Password=` or
/// `AccountKey=`, or a URL whose query carries a credential, such as
/// `?token=`, `&sig=`, or `&password=`.
fn is_secret_text(text: &str) -> bool {
    let text = text.trim();
    is_secret_url(text)
        || is_private_key_pem(text)
        || is_authorization_credential(text)
        || has_credential_header_line(text)
        || has_connection_string_secret(text)
        || has_secret_query_parameter(text)
}

/// Whether a line of `text` is a `Name: value` header line whose name
/// [`is_integration_credential_header`] counts and whose value holds a
/// secret, such as `Authorization: Bearer abc` or `X-Api-Key: abc`. The name
/// is made of letters, digits, `-`, and `_`, so a URL or an address is not
/// one. A line with no white space after the colon counts when its value
/// starts with a `Bearer` or `Basic` scheme, or when its name holds a `-` or
/// is a well-known credential header ([`is_well_known_credential_header`])
/// and its value does not start with a port ([`starts_with_port`]). So
/// `X-Auth-Token:abc`, `Authorization:Bearer abc`, `Authorization:abc`, and
/// `Cookie:sid=abc` are one, while a `host:port` such as `keycloak:8080`,
/// `authorization:8080`, `kafka-auth:9092,kafka-auth-2:9092`, or
/// `session-store:6379/0`, and a `topic:subject` such as `session:events`,
/// are not. A value that is empty or only `${VARIABLE}` placeholders, after
/// an optional `Bearer` or `Basic` scheme, holds no secret, so a header name
/// alone, `X-Api-Key:`, and `Authorization: Bearer ${TOKEN}` are not one.
fn has_credential_header_line(text: &str) -> bool {
    text.lines()
        .filter_map(|line| line.split_once(':'))
        .any(|(name, value)| {
            let name = name.trim();
            let spaced = value.starts_with(char::is_whitespace);
            let value = value.trim();
            let port = starts_with_port(value);
            let scheme_credential = value
                .split_once(char::is_whitespace)
                .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer") || scheme.eq_ignore_ascii_case("basic"))
                .map(|(_, credential)| credential);
            let compact_header =
                scheme_credential.is_some() || ((name.contains('-') || is_well_known_credential_header(name)) && !port);
            let credential = scheme_credential.unwrap_or(value);
            !name.is_empty()
                && name
                    .chars()
                    .all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'))
                && (spaced || compact_header)
                && is_integration_credential_header(name)
                && holds_setting_secret(credential)
        })
}

/// Whether `name` is, in any letter case, a header that only ever carries a
/// credential: `Authorization`, `Proxy-Authorization`, `Cookie`, `X-Api-Key`,
/// `Api-Key`, or `ApiKey`.
fn is_well_known_credential_header(name: &str) -> bool {
    WELL_KNOWN_CREDENTIAL_HEADERS
        .iter()
        .any(|header| name.eq_ignore_ascii_case(header))
}

/// Whether `value` starts with a port of 1 to 5 digits that ends the text or
/// is followed by `,`, `/`, `;`, or white space, as in `9092`,
/// `9092,kafka-2:9092`, `6379/0`, or `8443/realms/x`, so `12345abc` is not one.
fn starts_with_port(value: &str) -> bool {
    let digits = value
        .chars()
        .take_while(char::is_ascii_digit)
        .count();
    (1..=5).contains(&digits)
        && value[digits..]
            .chars()
            .next()
            .is_none_or(|next| matches!(next, ',' | '/' | ';') || next.is_whitespace())
}

/// Whether `text` holds a PEM private key, such as `-----BEGIN PRIVATE
/// KEY-----`, `-----BEGIN RSA PRIVATE KEY-----`, or `-----BEGIN OPENSSH
/// PRIVATE KEY-----`.
fn is_private_key_pem(text: &str) -> bool {
    text.split("-----BEGIN ")
        .skip(1)
        .any(|label| {
            label
                .split_once("-----")
                .is_some_and(|(label, _)| label.contains("PRIVATE KEY"))
        })
}

/// Whether `text` is an `Authorization` value with the `Bearer` or `Basic`
/// scheme, in any letter case, followed by one word that is not only
/// `${VARIABLE}` placeholders, such as `Bearer eyJhbGciOi...`.
fn is_authorization_credential(text: &str) -> bool {
    let Some((scheme, credential)) = text.split_once(' ') else {
        return false;
    };
    let credential = credential.trim();
    (scheme.eq_ignore_ascii_case("bearer") || scheme.eq_ignore_ascii_case("basic"))
        && !credential.is_empty()
        && !credential.contains(char::is_whitespace)
        && !is_template_only(credential)
}

/// Whether `value`, a `name=value` setting, carries a secret: a value that
/// is not empty and not only `${VARIABLE}` placeholders.
fn holds_setting_secret(value: &str) -> bool {
    let value = value.trim();
    !value.is_empty() && !is_template_only(value)
}

/// Whether `text` is a connection string, its `name=value` settings split at
/// `;`, `,`, or white space, with a setting whose name [`is_secret_setting_name`]
/// counts, such as `Server=db;User Id=app;Password=hunter2`, the Azure
/// `AccountName=app;AccountKey=abc` or `SharedAccessKeyName=app;SharedAccessKey=abc`,
/// `jdbc:sqlserver://db:1433;user=app;password=hunter2`, or the libpq
/// `host=db user=app sslpassword=hunter2`, or the StackExchange.Redis
/// `redis0:6380,password=hunter2,ssl=True`. A setting name is made of
/// letters, digits, `_`, `-`, and `.`, so a URL such as `https://h/in?token=`
/// is left to [`has_secret_query_parameter`]. White space around an `=`
/// belongs to its setting, so `PWD = hunter2` counts too.
fn has_connection_string_secret(text: &str) -> bool {
    let mut settings = String::with_capacity(text.len());
    let mut after_equals = false;
    for character in text.chars() {
        if character == '=' {
            settings.truncate(settings.trim_end().len());
            after_equals = true;
        } else if after_equals && character.is_whitespace() {
            continue;
        } else {
            after_equals = false;
        }
        settings.push(character);
    }
    settings
        .split(|character: char| matches!(character, ';' | ',') || character.is_whitespace())
        .filter_map(|setting| setting.split_once('='))
        .any(|(name, value)| {
            let name = name.trim();
            name.chars()
                .all(|character| character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '.'))
                && is_secret_setting_name(name)
                && holds_setting_secret(value)
        })
}

/// Whether the query of `text`, after its first `?`, carries a credential:
/// a parameter whose name [`is_secret_setting_name`] counts, such as
/// `?token=`, `&key=`, `&sig=`, or `&password=`.
fn has_secret_query_parameter(text: &str) -> bool {
    let Some((_, query)) = text.split_once('?') else {
        return false;
    };
    let query = query
        .split('#')
        .next()
        .unwrap_or_default();
    query
        .split(['&', ';'])
        .filter_map(|parameter| parameter.split_once('='))
        .any(|(name, value)| is_secret_setting_name(name) && holds_setting_secret(value))
}

/// Whether `name`, the name of a `name=value` setting in a URL query or a
/// connection string, names a credential: one that
/// [`is_integration_credential_key`] or [`looks_like_a_credential_key`]
/// counts, or one of [`SECRET_SETTING_NAMES`], in any letter case.
fn is_secret_setting_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    SECRET_SETTING_NAMES.contains(&lower.as_str())
        || is_integration_credential_key(&lower)
        || looks_like_a_credential_key(name)
}

/// Whether `text` is a URL whose user info holds a secret, such as
/// `amqp://user:pass@broker:5672`, `https://token@host`,
/// `postgres://app:ab/cd@db` (a password holding `/` or `#`), or
/// `jdbc:postgresql://user:pass@db/app`, or a scheme-less
/// `user:pass@host` login. A password counts unless it is empty or made
/// only of `${VARIABLE}` placeholders; a user name with no password counts
/// too, as a token, except under one of [`LOGIN_NAME_SCHEMES`], such as
/// `ssh://git@host`. A plain address such as `ops@example.com` does not.
fn is_secret_url(text: &str) -> bool {
    let text = text
        .get(..5)
        .filter(|prefix| prefix.eq_ignore_ascii_case("jdbc:"))
        .map_or(text, |_| &text[5..]);
    let Some((scheme, rest)) = text.split_once("://") else {
        return is_schemeless_login(text);
    };
    let is_scheme = scheme.starts_with(|character: char| character.is_ascii_alphabetic())
        && scheme
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '+' | '-' | '.'));
    if !is_scheme {
        return false;
    }
    let Some(user_info) = url_user_info(rest) else {
        return false;
    };
    let (user, password) = user_info
        .split_once(':')
        .unwrap_or((user_info, ""));
    let holds = |part: &str| !part.is_empty() && !is_template_only(part);
    holds(password)
        || (holds(user)
            && !LOGIN_NAME_SCHEMES
                .iter()
                .any(|login| scheme.eq_ignore_ascii_case(login)))
}

/// The user info of the URL whose text after `://` is `rest`: what comes
/// before the last `@` of the authority, which ends at the first `/`, `?`,
/// or `#`. A password holding `/` or `#` ends that authority too early, so
/// when it has no `@`, the user info is what comes before the last `@`
/// ahead of any `?`, as long as it is `user:password` with no `/` or `#` in
/// the user and the password does not start as a `port/` would.
fn url_user_info(rest: &str) -> Option<&str> {
    let authority_end = rest
        .find(['/', '?', '#'])
        .unwrap_or(rest.len());
    if let Some(at) = rest[..authority_end].rfind('@') {
        return Some(&rest[..at]);
    }
    let before_query = rest
        .split('?')
        .next()
        .unwrap_or_default();
    let user_info = &before_query[..before_query.rfind('@')?];
    let (user, password) = user_info.split_once(':')?;
    let port = password
        .split('/')
        .next()
        .unwrap_or_default();
    let reads_as_a_port = password.contains('/')
        && !port.is_empty()
        && port
            .chars()
            .all(|digit| digit.is_ascii_digit());
    (!user.contains(['/', '#']) && !reads_as_a_port).then_some(user_info)
}

/// Whether `text` is a scheme-less `user:password@host` login, such as
/// `app:hunter2@db.example.com:5432/app`, whose password holds a secret. The
/// host is what follows the last `@`, up to any `/`, and holds only letters,
/// digits, `.`, `-`, `:`, `[`, and `]`. A `mailto:` or other
/// [`OPAQUE_SCHEMES`] address is not one, nor an address with no `:`.
fn is_schemeless_login(text: &str) -> bool {
    if text.contains(char::is_whitespace) {
        return false;
    }
    let Some((user_info, host)) = text.rsplit_once('@') else {
        return false;
    };
    let Some((user, password)) = user_info.split_once(':') else {
        return false;
    };
    let host = host
        .split('/')
        .next()
        .unwrap_or_default();
    !user.contains(['/', '?', '#'])
        && !OPAQUE_SCHEMES
            .iter()
            .any(|scheme| user.eq_ignore_ascii_case(scheme))
        && !host.is_empty()
        && host
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | ':' | '[' | ']'))
        && !password.is_empty()
        && !is_template_only(password)
}

/// Whether `text` holds at least one `${NAME}` placeholder, with `NAME` made
/// of ASCII letters, digits, and `_`, and nothing else but whitespace. A
/// `${NAME:default}` placeholder does not count, since its default is a
/// literal that can hold a secret.
fn is_template_only(text: &str) -> bool {
    let mut rest = text.trim_start();
    let mut placeholders = 0;
    while !rest.is_empty() {
        let Some(after) = rest.strip_prefix("${") else {
            return false;
        };
        let Some((name, tail)) = after.split_once('}') else {
            return false;
        };
        if name.is_empty()
            || !name
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || character == '_')
        {
            return false;
        }
        placeholders += 1;
        rest = tail.trim_start();
    }
    placeholders > 0
}

#[cfg(test)]
pub(crate) mod tests;
