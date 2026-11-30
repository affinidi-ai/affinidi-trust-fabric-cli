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
/// URL is a bearer secret and a Redis URL can carry a password. These, the
/// endings below, and the header parts follow the keys Agent Stream leaves
/// out of its own integration answers and keeps when an update leaves them
/// out.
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
/// credential, such as a Kafka `partition_key`, a RabbitMQ `routing_key`, or a
/// `prompt_cache_key`.
const NON_SECRET_KEY_QUALIFIERS: &[&str] =
    &["partition", "routing", "ordering", "sort", "range", "foreign", "cache", "idempotency", "dedup", "deduplication"];

/// Last key parts that say how a value is written rather than what it is,
/// which [`looks_like_a_credential_key`] looks past, such as the `base64` of
/// `jwt_secret_base64` or the `hex` of `hmac_key_hex`. A `v` followed by
/// digits, such as the `v2` of `signing_key_v2`, and digits alone count too.
const KEY_ENCODING_PARTS: &[&str] = &["base64", "b64", "hex", "pem", "der", "raw", "enc", "encoded"];

/// A key part that, before a last `key` or `keys`, marks a public key, such as
/// `public_key_pem` or `publicKey`, which [`looks_like_a_credential_key`] does
/// not count.
const PUBLIC_KEY_PART: &str = "public";

/// Last key parts that count things, so a number under them, such as
/// `max_tokens: 1000` or `keys: 3`, is kept although the key looks like a
/// credential.
const COUNT_KEY_PARTS: &[&str] = &["tokens", "keys"];

/// Keys, matched whole in any letter case, that describe a credential
/// rather than hold it, such as the `type` and `header` of an `api_key`
/// object. A string under one is kept below a credential-looking key unless
/// [`is_secret_text`] counts it.
const CREDENTIAL_DESCRIPTION_KEYS: &[&str] =
    &["type", "kind", "scheme", "header", "header_name", "name", "in", "algorithm", "alg", "format", "encoding"];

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
    /// is refused before anything is sent. The [`ReadBack`] says how the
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
///   "..."}` or each item of `passwords: [1234]`. Kept there are a boolean, a
///   `<key>_secret_id` reference, a number whose own key counts things
///   ([`COUNT_KEY_PARTS`]), such as `max_tokens: 1000`, and a string whose
///   own key describes the credential ([`CREDENTIAL_DESCRIPTION_KEYS`]), such
///   as `type`, unless [`is_secret_text`] counts it;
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
/// secrets rather than holding them, and the top-level `pinned_destination`
/// holds only the host and port Agent Stream pinned, so all three are kept.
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
        if (top_level && key == PINNED_DESTINATION) || is_secret_reference(key, child, top_level) {
            return true;
        }
        let field = format!("{path}.{key}");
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
    for (name, credential_named) in nested {
        if let Some(header) = headers.get_mut(&name) {
            let entry = format!("{field}.{name}");
            if credential_named {
                hide_credential_leaves(header, &entry, &name, hidden);
            } else {
                hide_credentials_below(header, &entry, hidden);
            }
        }
    }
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
/// reference, which is kept, and an array's items by the key that holds it.
fn hide_credential_leaves(
    value: &mut Value,
    path: &str,
    key: &str,
    hidden: &mut HiddenIntegrationCredentials,
) {
    match value {
        Value::Object(entries) => {
            for (name, child) in entries.iter_mut() {
                if !is_secret_reference(name, child, false) {
                    hide_credential_leaves(child, &format!("{path}.{name}"), name, hidden);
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
/// credential-looking key: a string that holds something
/// ([`holds_integration_secret`]), unless `key` is one of
/// [`CREDENTIAL_DESCRIPTION_KEYS`] and [`is_secret_text`] does not count it,
/// and a number, unless `key` counts things ([`COUNT_KEY_PARTS`]). A boolean
/// and null are kept.
fn hides_under_a_credential(
    key: &str,
    value: &Value,
) -> bool {
    match value {
        Value::String(text) => {
            is_secret_text(text)
                || (holds_integration_secret(value)
                    && !CREDENTIAL_DESCRIPTION_KEYS
                        .iter()
                        .any(|description| key.eq_ignore_ascii_case(description)))
        }
        Value::Number(_) => !meaningful_key_parts(key)
            .last()
            .is_some_and(|last| COUNT_KEY_PARTS.contains(&last.as_str())),
        _ => false,
    }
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
/// connection string with a credential setting, such as `Password=` or
/// `AccountKey=`, or a URL whose query carries a credential, such as
/// `?token=`, `&sig=`, or `&password=`.
fn is_secret_text(text: &str) -> bool {
    let text = text.trim();
    is_secret_url(text)
        || is_private_key_pem(text)
        || is_authorization_credential(text)
        || has_connection_string_secret(text)
        || has_secret_query_parameter(text)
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
/// `;` or white space, with a setting whose name [`is_secret_setting_name`]
/// counts, such as `Server=db;User Id=app;Password=hunter2`, the Azure
/// `AccountName=app;AccountKey=abc` or `SharedAccessKeyName=app;SharedAccessKey=abc`,
/// `jdbc:sqlserver://db:1433;user=app;password=hunter2`, or the libpq
/// `host=db user=app sslpassword=hunter2`. A setting name is made of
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
        .split(|character: char| character == ';' || character.is_whitespace())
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
pub(crate) mod tests {
    use super::*;
    use crate::commands::{agent_stream_read_back, hidden_fields_note};

    /// The placeholder as it reads in a JSON document.
    pub(crate) const PUT_BACK: &str = INTEGRATION_CREDENTIAL_PLACEHOLDER;

    /// The places the put-back note names whose value is `read_back`.
    fn places(
        hidden: &HiddenIntegrationCredentials,
        read_back: ReadBack,
    ) -> Vec<String> {
        hidden
            .put_back
            .iter()
            .filter(|put_back| put_back.read_back == read_back)
            .map(PutBack::place)
            .collect()
    }

    /// Whether Agent Stream answers every masked value as it is stored.
    fn all_returned(hidden: &HiddenIntegrationCredentials) -> bool {
        hidden
            .put_back
            .iter()
            .all(|put_back| put_back.read_back == ReadBack::Returned)
    }

    /// Hides the credentials of one integration with `configuration` and
    /// returns what is left of it, with what was hidden.
    fn hide_configuration(configuration: Value) -> (Value, HiddenIntegrationCredentials) {
        let mut value = json!({"configuration": configuration});
        let hidden = hide_integration_credentials(&mut value);
        (value["configuration"].take(), hidden)
    }

    #[test]
    fn top_level_credentials_are_removed_and_nested_ones_masked_each_named_once() {
        let mut value = json!([
            {"id": "in-1", "configuration": {
                "smtp_host": "smtp.example.com",
                "smtp_password": "hunter2",
                "signing_secret": "0123456789abcdef0123456789abcdef",
                "url": "https://hooks.slack.com/services/T0/B0/x",
                "headers": {"Authorization": "Bearer abc", "Content-Type": "application/json"},
                "vendor": {"provider": {"API_KEY": "k-1", "region": "eu"}},
                "brokers": [{"host": "kafka-1", "sasl_password": "p-1"}],
                "routes": [[{"headers": {"X-Token": "t-1", "Accept": "*/*"}}]]
            }},
            {"id": "in-2", "configuration": {"smtp_password": "other", "vendor": {"provider": {"API_KEY": "k-2"}}}},
            {"id": "in-3", "configuration": {
                "headers": {"X-Custom": {"token": "t-3", "region": "eu"}, "X-List": [{"api_key": "k-3"}], "X-Session": "s-3"},
                "pinned_destination": {"url": "kafka-1:9092"},
                "smtp_password_secret_id": "smtp-secret",
                "options": {
                    "pinned_destination": {"password": "p-3"},
                    "foo_secret_id": {"token": "t-4"},
                    "bar_secret_id": "bar-secret",
                    "headers": {"X-Api-Key": "k-4", "Accept": "*/*", "X-Meta": {"secret": "s-4"}}
                }
            }}
        ]);

        let hidden = hide_integration_credentials(&mut value);

        assert_eq!(
            value,
            json!([
                {"id": "in-1", "configuration": {
                    "smtp_host": "smtp.example.com",
                    "headers": {"Content-Type": "application/json"},
                    "vendor": {"provider": {"API_KEY": PUT_BACK, "region": "eu"}},
                    "brokers": [{"host": "kafka-1", "sasl_password": PUT_BACK}],
                    "routes": [[{"headers": {"X-Token": PUT_BACK, "Accept": "*/*"}}]]
                }},
                {"id": "in-2", "configuration": {"vendor": {"provider": {"API_KEY": PUT_BACK}}}},
                {"id": "in-3", "configuration": {
                    "headers": {"X-Custom": {"token": PUT_BACK, "region": "eu"}, "X-List": [{"api_key": PUT_BACK}]},
                    "pinned_destination": {"url": "kafka-1:9092"},
                    "smtp_password_secret_id": "smtp-secret",
                    "options": {
                        "pinned_destination": {"password": PUT_BACK},
                        "foo_secret_id": {"token": PUT_BACK},
                        "bar_secret_id": "bar-secret",
                        "headers": {"X-Api-Key": PUT_BACK, "Accept": "*/*", "X-Meta": {"secret": PUT_BACK}}
                    }
                }}
            ])
        );
        assert_eq!(
            (hidden.removed.clone(), hidden.masked.clone(), places(&hidden, ReadBack::Returned)),
            (
                vec![
                    "configuration.headers.Authorization".to_owned(),
                    "configuration.signing_secret".to_owned(),
                    "configuration.smtp_password".to_owned(),
                    "configuration.url".to_owned(),
                    "configuration.headers.X-Session".to_owned(),
                ],
                vec![
                    "configuration.brokers.sasl_password".to_owned(),
                    "configuration.routes.headers.X-Token".to_owned(),
                    "configuration.vendor.provider.API_KEY".to_owned(),
                    "configuration.headers.X-Custom.token".to_owned(),
                    "configuration.headers.X-List.api_key".to_owned(),
                    "configuration.options.headers.X-Api-Key".to_owned(),
                    "configuration.options.headers.X-Meta.secret".to_owned(),
                    "configuration.options.foo_secret_id.token".to_owned(),
                    "configuration.options.pinned_destination.password".to_owned(),
                ],
                vec![
                    "'configuration.brokers.sasl_password' of in-1".to_owned(),
                    "'configuration.routes.headers.X-Token' of in-1".to_owned(),
                    "'configuration.vendor.provider.API_KEY' of in-1".to_owned(),
                    "'configuration.vendor.provider.API_KEY' of in-2".to_owned(),
                    "'configuration.headers.X-Custom.token' of in-3".to_owned(),
                    "'configuration.headers.X-List.api_key' of in-3".to_owned(),
                    "'configuration.options.headers.X-Api-Key' of in-3".to_owned(),
                    "'configuration.options.headers.X-Meta.secret' of in-3".to_owned(),
                    "'configuration.options.foo_secret_id.token' of in-3".to_owned(),
                    "'configuration.options.pinned_destination.password' of in-3".to_owned(),
                ],
            )
        );
        assert!(all_returned(&hidden), "{hidden:?}");
    }

    #[test]
    fn only_the_exact_reference_pin_and_headers_keys_are_treated_as_agent_stream_reads_them() {
        let mut value = json!({"id": "in-1", "configuration": {
            "PINNED_DESTINATION": {"password": "p-1", "url": "kafka-1:9092"},
            "Pinned_Destination": {"token": "t-1"},
            "Headers_Secret_Id": {"X-Auth-Token": "token-key"},
            "HEADERS": {"Authorization": "Bearer abc", "Accept": "*/*"}
        }});

        let hidden = hide_integration_credentials(&mut value);

        assert_eq!(
            value,
            json!({"id": "in-1", "configuration": {
                "PINNED_DESTINATION": {"password": PUT_BACK, "url": PUT_BACK},
                "Pinned_Destination": {"token": PUT_BACK},
                "Headers_Secret_Id": {"X-Auth-Token": PUT_BACK},
                "HEADERS": {"Authorization": PUT_BACK, "Accept": "*/*"}
            }})
        );
        assert!(hidden.removed.is_empty(), "{hidden:?}");
        assert_eq!(places(&hidden, ReadBack::InSecrets), ["'configuration.HEADERS.Authorization'"]);
        assert_eq!(
            places(&hidden, ReadBack::Returned),
            [
                "'configuration.Headers_Secret_Id.X-Auth-Token'",
                "'configuration.PINNED_DESTINATION.password'",
                "'configuration.PINNED_DESTINATION.url'",
                "'configuration.Pinned_Destination.token'",
            ]
        );
    }

    #[test]
    fn a_secret_looking_value_agent_stream_would_not_keep_gets_the_placeholder_at_any_depth() {
        let mut value = json!({"id": "in-1", "configuration": {
            "private_key_pem": "-----BEGIN PRIVATE KEY-----",
            "passphrase": "open-sesame",
            "smtp_pass": "hunter2",
            "dsn": "postgres://app:hunter2@db.example.com:5432/app",
            "brokers": ["amqp://mq:s3cret@mq-1:5672", "amqp://mq-2:5672"],
            "redis_url": 6379,
            "smtp_password": "hunter3",
            "tls": {
                "private_key_pem": "-----BEGIN PRIVATE KEY-----",
                "passphrase": "open-sesame",
                "authorization": "Basic YWxhZGRpbjpvcGVu",
                "client_credential": "c-1",
                "db_passwd": "p-1",
                "PWD": "p-2",
                "callback": "https://token@hooks.example.com/in"
            },
            "headers": {"X-Upstream": "https://u:p@upstream.example.com", "Accept": "*/*"}
        }});

        let hidden = hide_integration_credentials(&mut value);

        assert_eq!(
            value,
            json!({"id": "in-1", "configuration": {
                "private_key_pem": PUT_BACK,
                "passphrase": PUT_BACK,
                "smtp_pass": PUT_BACK,
                "dsn": PUT_BACK,
                "brokers": [PUT_BACK, "amqp://mq-2:5672"],
                "tls": {
                    "private_key_pem": PUT_BACK,
                    "passphrase": PUT_BACK,
                    "authorization": PUT_BACK,
                    "client_credential": PUT_BACK,
                    "db_passwd": PUT_BACK,
                    "PWD": PUT_BACK,
                    "callback": PUT_BACK
                },
                "headers": {"X-Upstream": PUT_BACK, "Accept": "*/*"}
            }})
        );
        assert_eq!(hidden.removed, ["configuration.redis_url", "configuration.smtp_password"]);
        assert_eq!(hidden.masked.len(), 13, "{hidden:?}");
        assert!(
            hidden
                .masked
                .contains(&"configuration.brokers".to_owned()),
            "{hidden:?}"
        );
    }

    #[test]
    fn a_value_that_only_resembles_a_secret_url_or_key_is_kept() {
        let configuration = json!({
            "bypass": true,
            "compass_heading": "north",
            "broker_url": "amqp://${MQ_USER}:${MQ_PASSWORD}@mq-1:5672",
            "endpoint": "https://hooks.example.com/in?to=ops@example.com",
            "mailto": "mailto:ops@example.com",
            "contact": "ops@example.com",
            "proxy": "http://:@proxy.example.com:3128",
            "tls": {"passphrase": "${TLS_PASSPHRASE}", "private_key_pem": "", "certificate_pem": "-----BEGIN CERTIFICATE-----", "ca_pem": "-----BEGIN CERTIFICATE-----"},
            "public_key": "ssh-ed25519 AAAA",
            "public_key_pem": "-----BEGIN PUBLIC KEY-----",
            "publicKey": "pk-0",
            "publicKeys": ["pk-1"],
            "partition_key": "user_id",
            "partition_key_v2": "tenant_id",
            "partition_key2": "region",
            "public_key2": "ssh-ed25519 AAAB",
            "routing_key": "alerts.high",
            "prompt_cache_key": "agent-1",
            "keyword": "deploy",
            "monkey": "george",
            "key_id": "kid-1",
            "auth_type": "sasl",
            "certificate_pem": "-----BEGIN CERTIFICATE-----",
            "http2": "enabled",
            "s3": "bucket-1",
            "ipv4": "10.0.0.1",
            "sha256": "9f86d081"
        });
        let mut value = json!({"id": "in-1", "configuration": configuration});

        let hidden = hide_integration_credentials(&mut value);

        assert_eq!(hidden, HiddenIntegrationCredentials::default());
        assert_eq!(value["configuration"], configuration);
    }

    #[test]
    fn a_top_level_headers_that_is_not_an_object_gets_the_placeholder() {
        for headers in [json!("Authorization: Bearer abc"), json!(["Authorization: Bearer abc"]), json!(42)] {
            let mut value = json!({"configuration": {"headers": headers}});

            let hidden = hide_integration_credentials(&mut value);

            assert_eq!(value, json!({"configuration": {"headers": PUT_BACK}}), "{headers}");
            assert_eq!(hidden.masked, ["configuration.headers"], "{headers}");
            assert_eq!(places(&hidden, ReadBack::EnterAgain), ["'configuration.headers'"], "{headers}");
            assert!(hidden.removed.is_empty(), "{headers}");
        }
        for headers in [json!(""), json!(null), json!("${HEADERS}")] {
            let mut value = json!({"configuration": {"headers": headers}});

            assert_eq!(hide_integration_credentials(&mut value), HiddenIntegrationCredentials::default());
            assert_eq!(value, json!({"configuration": {"headers": headers}}));
        }
    }

    #[test]
    fn secret_looking_key_names_and_their_plurals_get_the_placeholder() {
        let (configuration, hidden) = hide_configuration(json!({
            "key": "k-0",
            "signing_key": "k-1",
            "hmac_key": "k-2",
            "encryption-key": "k-3",
            "tls_key": "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----",
            "client_key": "k-4",
            "signingKey": "k-5",
            "tokens": ["t"],
            "secrets": ["s-1", "${SECRET}"],
            "passwords": ["p-1"],
            "api_keys": ["a-1", "a-2"],
            "apikeys": "a-3",
            "bearer": "b-1",
            "jwt": "eyJhbGciOiJIUzI1NiJ9",
            "auth": "user:pass",
            "cookie": "session=1",
            "connection_string": "Server=db;User Id=app",
            "nested": {"Cookies": ["c-1"], "SIGNING_KEYS": [["k-6"], {"kid": "k-7"}]},
            "passphrases": ["p-2"],
            "keys": ["k-8"],
            "pass": "p-3",
            "primaryKey": "k-9",
            "hash_key": "k-10",
            "message_key": "k-11",
            "object_key": "k-12",
            "lookup_key": "k-13",
            "HMACKey": "k-14",
            "TLSKey": "k-15",
            "SSHKey": "k-16",
            "AESKey": "k-17",
            "jwt_secret_base64": "c2VjcmV0",
            "signing_key_v2": "k-18",
            "hmac_key_hex": "0a1b",
            "token_2": "t-3",
            "public_key_passphrase": "p-4",
            "public_jwt": "eyJ0",
            "key1": "k-19",
            "key2": "k-20",
            "password2": "p-5",
            "apiKey2": "a-4",
            "secret1": "s-2"
        }));

        assert_eq!(
            configuration,
            json!({
                "key": PUT_BACK,
                "signing_key": PUT_BACK,
                "hmac_key": PUT_BACK,
                "encryption-key": PUT_BACK,
                "tls_key": PUT_BACK,
                "client_key": PUT_BACK,
                "signingKey": PUT_BACK,
                "tokens": [PUT_BACK],
                "secrets": [PUT_BACK, "${SECRET}"],
                "passwords": [PUT_BACK],
                "api_keys": [PUT_BACK, PUT_BACK],
                "apikeys": PUT_BACK,
                "bearer": PUT_BACK,
                "jwt": PUT_BACK,
                "auth": PUT_BACK,
                "cookie": PUT_BACK,
                "connection_string": PUT_BACK,
                "nested": {"Cookies": [PUT_BACK], "SIGNING_KEYS": [[PUT_BACK], {"kid": PUT_BACK}]},
                "passphrases": [PUT_BACK],
                "keys": [PUT_BACK],
                "pass": PUT_BACK,
                "primaryKey": PUT_BACK,
                "hash_key": PUT_BACK,
                "message_key": PUT_BACK,
                "object_key": PUT_BACK,
                "lookup_key": PUT_BACK,
                "HMACKey": PUT_BACK,
                "TLSKey": PUT_BACK,
                "SSHKey": PUT_BACK,
                "AESKey": PUT_BACK,
                "jwt_secret_base64": PUT_BACK,
                "signing_key_v2": PUT_BACK,
                "hmac_key_hex": PUT_BACK,
                "token_2": PUT_BACK,
                "public_key_passphrase": PUT_BACK,
                "public_jwt": PUT_BACK,
                "key1": PUT_BACK,
                "key2": PUT_BACK,
                "password2": PUT_BACK,
                "apiKey2": PUT_BACK,
                "secret1": PUT_BACK
            })
        );
        assert!(hidden.removed.is_empty(), "{hidden:?}");
        assert!(all_returned(&hidden), "{hidden:?}");
    }

    #[test]
    fn key_parts_split_an_acronym_before_a_word_and_meaningful_parts_drop_how_the_value_is_written() {
        assert_eq!(key_parts("HMACKey"), ["hmac", "key"]);
        assert_eq!(key_parts("signingKeyV2"), ["signing", "key", "v2"]);
        assert_eq!(key_parts("SIGNING_KEYS"), ["signing", "keys"]);
        assert_eq!(key_parts("X-Api-Key"), ["x", "api", "key"]);
        assert_eq!(meaningful_key_parts("signing_key_v2"), ["signing", "key"]);
        assert_eq!(meaningful_key_parts("jwt_secret_base64_2"), ["jwt", "secret"]);
        assert_eq!(meaningful_key_parts("private_key_pem"), ["private", "key"]);
        assert_eq!(meaningful_key_parts("v2"), ["v2"]);
        assert_eq!(meaningful_key_parts("version"), ["version"]);
        assert_eq!(meaningful_key_parts("apiKey2"), ["api", "key"]);
        assert_eq!(meaningful_key_parts("signing_key2_hex"), ["signing", "key"]);
        assert_eq!(meaningful_key_parts("base64"), ["base64"]);
        assert_eq!(meaningful_key_parts("sha256"), ["sha"]);
    }

    #[test]
    fn a_secret_shaped_value_gets_the_placeholder_under_any_key() {
        let values = [
            "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "-----BEGIN PGP PRIVATE KEY BLOCK-----",
            "Bearer eyJhbGciOiJIUzI1NiJ9",
            "basic YWxhZGRpbjpvcGVu",
            "Server=db;User Id=app;Password=hunter2",
            "Data Source=db; PWD = hunter2",
            "host=db user=app password=hunter2",
            "host=db\tuser=app\npassword = hunter2",
            "jdbc:sqlserver://db:1433;user=app;password=hunter2",
            "DefaultEndpointsProtocol=https;AccountName=app;AccountKey=abc==;EndpointSuffix=core.windows.net",
            "Endpoint=sb://ns.servicebus.windows.net/;SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey=abc=",
            "host=db user=app sslmode=verify-full sslpassword=hunter2",
            "BlobEndpoint=https://a.blob.core.windows.net/;SharedAccessSignature=sv=2020-08-04&ss=b&sig=abc%3D",
            "Endpoint=sb://ns.servicebus.windows.net/;SharedAccessSignature=SharedAccessSignature sr=x&sig=abc&se=1&skn=n",
            "https://hooks.example.com/in?token=abc",
            "https://store.example.com/blob?sv=2024&sig=abc%3D",
            "https://hooks.example.com/in?user=app&password=hunter2#top",
            "https://hooks.example.com/in?client_secret=abc",
            "https://maps.example.com/v1?key=abc",
        ];
        for text in values {
            let (configuration, hidden) = hide_configuration(
                json!({"material": text, "options": {"list": [text], "headers": {"X-Upstream": text}}}),
            );

            assert_eq!(
                configuration,
                json!({"material": PUT_BACK, "options": {"list": [PUT_BACK], "headers": {"X-Upstream": PUT_BACK}}}),
                "{text}"
            );
            assert_eq!(hidden.masked.len(), 3, "{text}: {hidden:?}");
        }
    }

    #[test]
    fn a_url_whose_user_info_holds_a_slash_or_hash_or_sits_after_jdbc_or_no_scheme_gets_the_placeholder() {
        let values = [
            "postgres://app:ab/cd@db",
            "postgres://app:ab/cd@db:5432/app?sslmode=require",
            "redis://:p#w@h",
            "jdbc:postgresql://u:p@h/db",
            "JDBC:mysql://u:p@h:3306/db",
            "app:hunter2@db.example.com:5432/app",
            "u:p@h",
        ];
        for text in values {
            let (configuration, hidden) = hide_configuration(json!({"dsn": text}));

            assert_eq!(configuration, json!({"dsn": PUT_BACK}), "{text}");
            assert_eq!(hidden.masked, ["configuration.dsn"], "{text}");
        }
    }

    #[test]
    fn a_login_name_address_or_path_that_only_resembles_user_info_is_kept() {
        let configuration = json!({
            "repository": "ssh://git@git.example.com/org/repo.git",
            "mirror": "git+ssh://git@git.example.com:2222/org/repo.git",
            "scp_style": "git@github.com:org/repo.git",
            "contact": "ops@example.com",
            "mailto": "mailto:ops@example.com",
            "registry": "https://registry.example.com:4873/@scope/pkg",
            "endpoint": "https://hooks.example.com/in?to=ops@example.com&page=2",
            "broker_url": "jdbc:postgresql://${DB_USER}:${DB_PASSWORD}@db/app",
            "dsn": "Server=db;Password=${DB_PASSWORD}",
            "libpq": "host=db user=app password=${DB_PASSWORD} sslmode=require",
            "storage": "DefaultEndpointsProtocol=https;AccountName=app;EndpointSuffix=core.windows.net",
            "bus": "Endpoint=sb://ns.servicebus.windows.net/;SharedAccessKeyName=RootManageSharedAccessKey",
            "sql": "Server=db;User Id=app;Database=orders",
            "note": "Bearer ${TOKEN}",
            "plan": "basic",
            "query": "https://hooks.example.com/in?token=${TOKEN}&sig="
        });

        let (kept, hidden) = hide_configuration(configuration.clone());

        assert_eq!(hidden, HiddenIntegrationCredentials::default());
        assert_eq!(kept, configuration);
    }

    #[test]
    fn a_number_under_a_credential_looking_key_is_masked_unless_its_key_counts_things() {
        let (configuration, hidden) = hide_configuration(json!({
            "require_authorization": true,
            "smtp_pass": 123456,
            "db_pwd": 1234,
            "passphrase": 987654,
            "passwords": [1234, true],
            "max_tokens": 1000,
            "keys": 3,
            "options": {"password": 1234, "api_key": [5678, true], "token": false, "maxTokens": 5},
            "authorization": {"password": 1234}
        }));

        assert_eq!(
            configuration,
            json!({
                "require_authorization": true,
                "smtp_pass": PUT_BACK,
                "db_pwd": PUT_BACK,
                "passphrase": PUT_BACK,
                "passwords": [PUT_BACK, true],
                "max_tokens": 1000,
                "keys": 3,
                "options": {"password": PUT_BACK, "api_key": [PUT_BACK, true], "token": false, "maxTokens": 5},
                "authorization": {"password": PUT_BACK}
            })
        );
        assert_eq!(
            hidden.masked,
            [
                "configuration.db_pwd",
                "configuration.passphrase",
                "configuration.smtp_pass",
                "configuration.authorization.password",
                "configuration.options.password",
                "configuration.options.api_key",
                "configuration.passwords",
            ],
            "{hidden:?}"
        );
        let note = hidden
            .put_back_note()
            .unwrap_or_default();
        assert!(
            note.contains(
                "'configuration.authorization.password', 'configuration.options.password', \
                 'configuration.options.api_key'"
            ),
            "{note}"
        );
    }

    #[test]
    fn every_string_and_number_under_a_credential_looking_key_is_masked_apart_from_descriptions_and_references() {
        let (configuration, hidden) = hide_configuration(json!({
            "require_authorization": true,
            "authorization": {"token_secret_id": "token-ref", "type": "bearer", "token": "t-1"},
            "tokens": ["t-2", 3, false, null],
            "api_key": 42,
            "signing_secret": {"rotated": true},
            "x": {
                "api_key": {"header": "X-Key", "value": "sk_live_1"},
                "authorization": {"type": "basic", "value": "dXNlcjpwYXNz", "scheme": "Bearer abc"},
                "client_credential": {"value": "c-1", "enabled": true, "expires_at": null},
                "api_keys": [{"value": "a-1", "name": "primary"}],
                "auth": {"region": "eu", "port": 443, "nested": [{"Type": "hmac"}], "token": "${TOKEN}", "label": ""},
                "headers": {"Authorization": {"value": "abc", "type": "basic"}, "X-Api-Key": 5, "Accept": "*/*"}
            }
        }));

        assert_eq!(
            configuration,
            json!({
                "require_authorization": true,
                "authorization": {"token_secret_id": "token-ref", "type": "bearer", "token": PUT_BACK},
                "tokens": [PUT_BACK, 3, false, null],
                "x": {
                    "api_key": {"header": "X-Key", "value": PUT_BACK},
                    "authorization": {"type": "basic", "value": PUT_BACK, "scheme": PUT_BACK},
                    "client_credential": {"value": PUT_BACK, "enabled": true, "expires_at": null},
                    "api_keys": [{"value": PUT_BACK, "name": "primary"}],
                    "auth": {"region": PUT_BACK, "port": PUT_BACK, "nested": [{"Type": "hmac"}], "token": "${TOKEN}", "label": ""},
                    "headers": {"Authorization": {"value": PUT_BACK, "type": "basic"}, "X-Api-Key": PUT_BACK, "Accept": "*/*"}
                }
            })
        );
        assert_eq!(hidden.removed, ["configuration.api_key", "configuration.signing_secret"], "{hidden:?}");
        assert_eq!(
            hidden.masked,
            [
                "configuration.authorization.token",
                "configuration.tokens",
                "configuration.x.headers.X-Api-Key",
                "configuration.x.headers.Authorization.value",
                "configuration.x.api_key.value",
                "configuration.x.api_keys.value",
                "configuration.x.auth.port",
                "configuration.x.auth.region",
                "configuration.x.authorization.scheme",
                "configuration.x.authorization.value",
                "configuration.x.client_credential.value",
            ],
            "{hidden:?}"
        );
        assert!(all_returned(&hidden), "{hidden:?}");
        assert_eq!(
            agent_stream_read_back(&["configuration", "x", "headers", "Authorization", "value"]),
            ReadBack::Returned
        );
    }

    #[test]
    fn a_credential_object_at_the_top_level_is_still_removed_whole() {
        let (configuration, hidden) = hide_configuration(json!({
            "client_secret": {"type": "basic", "value": "s-1"},
            "auth_token": [{"value": "t-1"}],
            "headers": {"Authorization": {"type": "bearer", "value": "t-2"}}
        }));

        assert_eq!(configuration, json!({"headers": {}}));
        assert_eq!(
            hidden.removed,
            ["configuration.auth_token", "configuration.client_secret", "configuration.headers.Authorization"],
            "{hidden:?}"
        );
        assert!(hidden.masked.is_empty(), "{hidden:?}");
    }

    #[test]
    fn a_value_agent_stream_does_not_return_gets_its_own_hint_instead_of_api_get() {
        let (_, enter_again) = hide_configuration(json!({"headers": "Authorization: Bearer abc"}));
        let (_, in_secrets) = hide_configuration(json!({"Headers": {"Authorization": "Bearer abc", "Accept": "*/*"}}));
        let (_, mixed) = hide_configuration(json!({
            "HEADERS": {"X-Api-Key": "k-1", "Accept": "*/*"},
            "auth": {"api_key": "k-2"},
            "headers": ["Authorization: Bearer abc"]
        }));

        assert_eq!(
            enter_again
                .put_back_note()
                .as_deref(),
            Some(
                "note: put the real value back in 'configuration.headers' before sending this to create or update, \
                 which refuse the placeholder; removing such a field deletes it from the integration. Agent Stream \
                 does not return the stored value there, so enter it again."
            )
        );
        assert_eq!(
            in_secrets
                .put_back_note()
                .as_deref(),
            Some(
                "note: put the real value back in 'configuration.Headers.Authorization' before sending this to \
                 create or update, which refuse the placeholder; removing such a field deletes it from the \
                 integration. Agent Stream does not return a credential header there and will not take one inline, \
                 so store the value in Secrets and reference it in `headers_secret_id`, as {\"<header>\": \
                 \"<secret ID>\"}, instead; the webhook sends only a lowercase `headers`."
            )
        );
        assert_eq!(
            mixed
                .put_back_note()
                .as_deref(),
            Some(
                "note: put the real value back in 'configuration.HEADERS.X-Api-Key', 'configuration.headers', \
                 'configuration.auth.api_key' before sending this to create or update, which refuse the placeholder; \
                 removing such a field deletes it from the integration. For 'configuration.auth.api_key': `fabric \
                 agent-stream api get /v1/integrations/<ID>` prints the stored configuration as Agent Stream \
                 returns it. For 'configuration.headers': Agent Stream does not return the stored value there, so \
                 enter it again. For 'configuration.HEADERS.X-Api-Key': Agent Stream does not return a credential \
                 header there and will not take one inline, so store the value in Secrets and reference it in \
                 `headers_secret_id`, as {\"<header>\": \"<secret ID>\"}, instead; the webhook sends only a \
                 lowercase `headers`."
            )
        );
        assert_eq!(agent_stream_read_back(&["configuration", "Headers"]), ReadBack::EnterAgain);
        assert_eq!(agent_stream_read_back(&["configuration", "Headers", "Authorization"]), ReadBack::InSecrets);
        assert_eq!(agent_stream_read_back(&["configuration", "headers", "Authorization"]), ReadBack::InSecrets);
        assert_eq!(agent_stream_read_back(&["configuration", "headers", "Accept"]), ReadBack::Returned);
        assert_eq!(agent_stream_read_back(&["configuration", "headers", "X-Custom", "token"]), ReadBack::Returned);
        assert_eq!(agent_stream_read_back(&["configuration", "options", "headers"]), ReadBack::Returned);
    }

    #[test]
    fn the_notes_name_every_hidden_value_and_ask_for_each_nested_one_back() {
        let (_, hidden) = hide_configuration(json!({
            "smtp_password": "hunter2",
            "auth": {"API_KEY": "k-1"},
            "brokers": [{"sasl_password": "p-1"}]
        }));

        assert_eq!(
            hidden_fields_note(&hidden.names()).as_deref(),
            Some(
                "note: hid 'configuration.smtp_password', 'configuration.auth.API_KEY', \
                 'configuration.brokers.sasl_password'."
            )
        );
        assert_eq!(
            hidden
                .put_back_note()
                .as_deref(),
            Some(
                "note: put the real value back in 'configuration.auth.API_KEY', 'configuration.brokers.sasl_password' \
                 before sending this to create or update, which refuse the placeholder; removing such a field \
                 deletes it from the integration. `fabric agent-stream api get /v1/integrations/<ID>` prints the \
                 stored configuration as Agent Stream returns it."
            )
        );
        let mut top_level_only = HiddenIntegrationCredentials::default();
        top_level_only.absorb(
            HiddenIntegrationCredentials {
                removed: vec!["configuration.smtp_password".to_owned()],
                ..HiddenIntegrationCredentials::default()
            },
            None,
        );
        assert_eq!(top_level_only.put_back_note(), None);
    }

    #[test]
    fn a_listed_integration_names_each_masked_value_with_its_id() {
        let mut value = json!([
            {"id": "in-1", "configuration": {"auth": {"API_KEY": "k-1"}}},
            {"id": "in-2", "configuration": {"auth": {"API_KEY": "k-2"}}}
        ]);

        let hidden = hide_integration_credentials(&mut value);

        assert_eq!(hidden.names(), ["configuration.auth.API_KEY"]);
        assert!(
            hidden
                .put_back_note()
                .is_some_and(|note| note.starts_with(
                    "note: put the real value back in 'configuration.auth.API_KEY' of in-1, \
                     'configuration.auth.API_KEY' of in-2 before sending"
                )),
            "{hidden:?}"
        );
    }

    #[test]
    fn integration_references_pins_placeholders_and_empty_values_are_kept() {
        let configuration = json!({
            "smtp_password_secret_id": "smtp-key",
            "headers_secret_id": {"X-Auth-Token": "token-key"},
            "pinned_destination": {"url": "hooks.example.com:443"},
            "webhook_url": "${WEBHOOK_URL}",
            "auth_token": " ${_TOKEN} ${REGION} ",
            "smtp_username": "mailer",
            "api_key": "",
            "secret_key": null,
            "headers": {"X-Session": ""},
            "auth": {"api_key_secret_id": "nested-key", "token": "${TOKEN}"}
        });
        let mut value = json!({"id": "in-1", "content": {"api_key": "in content"}, "configuration": configuration});

        let hidden = hide_integration_credentials(&mut value);

        assert_eq!(hidden, HiddenIntegrationCredentials::default());
        assert_eq!(value["configuration"], configuration);
        assert_eq!(value["content"], json!({"api_key": "in content"}));
    }

    #[test]
    fn a_placeholder_with_a_default_or_beside_text_is_treated_as_a_secret() {
        let mut value = json!({"configuration": {
            "password": "${SMTP_PASSWORD:hunter2}",
            "token": "Bearer ${TOKEN}",
            "secret": "${}",
            "redis_url": 6379
        }});

        let hidden = hide_integration_credentials(&mut value);

        assert_eq!(value, json!({"configuration": {}}));
        assert_eq!(hidden.removed.len(), 4, "{hidden:?}");
    }

    #[test]
    fn an_integration_without_an_object_configuration_is_left_alone() {
        for mut value in [json!({"id": "in-1", "configuration": "smtp_password"}), json!({"id": "in-1"}), json!([])] {
            let before = value.clone();

            assert_eq!(hide_integration_credentials(&mut value), HiddenIntegrationCredentials::default());
            assert_eq!(value, before);
        }
    }

    #[test]
    fn a_hidden_header_name_is_cleaned_for_the_terminal() {
        let mut value = json!({"configuration": {
            "headers": {"X-Token\u{1b}[31m": "abc"},
            "proxy": {"headers": {"X-Token\u{1b}[32m": "def"}}
        }});

        let hidden = hide_integration_credentials(&mut value);

        assert_eq!(hidden.names().len(), 2, "{hidden:?}");
        for name in hidden.names() {
            assert!(!name.contains('\u{1b}'), "{name:?}");
        }
    }
}
