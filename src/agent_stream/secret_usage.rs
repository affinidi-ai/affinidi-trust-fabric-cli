//! Which surfaces use an Agent Stream secret, shown before `secrets delete`
//! asks, so the user sees what stops working before saying yes.

use reqwest::Method;
use serde_json::Value;

use super::surfaces::SURFACES_PATH;
use crate::client::{GatewayClient, sanitize_whole};

/// Where Agent Stream lists its secrets.
const SECRETS_PATH: &str = "/v1/secrets";

/// The line always shown, because only surfaces are searched.
pub(crate) const NOT_CHECKED_NOTE: &str =
    "note: only surfaces were checked; providers, integrations, and metrics settings that use this secret are not";

/// The most surfaces named before the rest are counted.
const MOST_NAMED: usize = 20;

/// The standard error lines shown before `secrets delete` asks about the
/// secret with the id `id`: a warning naming each surface whose settings
/// hold the secret's `secret_id`, as the whole text or as a `$SECRET:`
/// reference, then [`NOT_CHECKED_NOTE`]. When the secret list or the surface
/// list can't be read, only the note is shown, so the question is still
/// asked.
pub(crate) async fn lines_before_delete(
    client: &GatewayClient,
    id: &str,
) -> Vec<String> {
    let mut lines = match users(client, id).await {
        Some((secret_id, surfaces)) if !surfaces.is_empty() => warning(&secret_id, &surfaces),
        _ => Vec::new(),
    };
    lines.push(NOT_CHECKED_NOTE.to_owned());
    lines
}

/// The `secret_id` of the secret `id` and the `(name, id)` of every surface
/// that uses it, or `None` when either list can't be read or the secret is
/// not in its list.
async fn users(
    client: &GatewayClient,
    id: &str,
) -> Option<(String, Vec<(String, String)>)> {
    let secrets = client
        .request(Method::GET, SECRETS_PATH, None)
        .await
        .ok()?;
    let secret_id = secrets
        .as_array()?
        .iter()
        .find(|secret| text(secret, "id") == Some(id))
        .and_then(|secret| text(secret, "secret_id"))
        .filter(|secret_id| !secret_id.is_empty())?
        .to_owned();
    let surfaces = client
        .request(Method::GET, SURFACES_PATH, None)
        .await
        .ok()?;
    let users = surfaces
        .as_array()?
        .iter()
        .filter(|surface| refers_to(surface, &secret_id))
        .map(|surface| {
            let id = text(surface, "id").unwrap_or_default();
            (
                text(surface, "name")
                    .unwrap_or(id)
                    .to_owned(),
                id.to_owned(),
            )
        })
        .collect();
    Some((secret_id, users))
}

/// The warning naming the surfaces in `users` that use `secret_id`.
fn warning(
    secret_id: &str,
    users: &[(String, String)],
) -> Vec<String> {
    let count = users.len();
    let surfaces = if count == 1 {
        "surface uses"
    } else {
        "surfaces use"
    };
    let mut lines = vec![format!(
        "warning: {count} {surfaces} secret '{}', and stop working once it is deleted:",
        sanitize_whole(secret_id)
    )];
    lines.extend(
        users
            .iter()
            .take(MOST_NAMED)
            .map(|(name, id)| format!("  {} ({})", sanitize_whole(name), sanitize_whole(id))),
    );
    if count > MOST_NAMED {
        lines.push(format!("  and {} more", count - MOST_NAMED));
    }
    lines
}

/// Whether any text in `value`, at any depth, is `secret_id` or holds the
/// reference `$SECRET:<secret_id>` with no other id character after it.
fn refers_to(
    value: &Value,
    secret_id: &str,
) -> bool {
    match value {
        Value::String(text) => text == secret_id || holds_reference(text, secret_id),
        Value::Array(items) => items
            .iter()
            .any(|item| refers_to(item, secret_id)),
        Value::Object(fields) => fields
            .values()
            .any(|field| refers_to(field, secret_id)),
        _ => false,
    }
}

/// Whether `text` holds `$SECRET:<secret_id>` ending where the id ends.
fn holds_reference(
    text: &str,
    secret_id: &str,
) -> bool {
    let reference = format!("$SECRET:{secret_id}");
    text.match_indices(&reference)
        .any(|(start, _)| {
            text[start + reference.len()..]
                .chars()
                .next()
                .is_none_or(|next| !(next.is_ascii_alphanumeric() || matches!(next, '-' | '_' | '.')))
        })
}

/// The text in `field` of `value`, if it is text.
fn text<'v>(
    value: &'v Value,
    field: &str,
) -> Option<&'v str> {
    value
        .get(field)
        .and_then(Value::as_str)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::agent_stream::test_support::{Route, scripted_agent_stream, start_lines};

    const SECRETS: Route = (
        "GET /api/v1/secrets",
        "HTTP/1.1 200 OK",
        r#"[{"id":"sec-1","secret_id":"openai-key","name":"OpenAI"},{"id":"sec-2","secret_id":"other","name":"Other"}]"#,
    );
    const SURFACES: Route = (
        "GET /api/v1/pipes",
        "HTTP/1.1 200 OK",
        r#"[
          {"id":"s-1","name":"Sales","pipe_type":{"type":"llm","provider":{"api_key_secret":"openai-key"}}},
          {"id":"s-2","name":"Support","judge":{"llm":{"auth":"Bearer $SECRET:openai-key"}}},
          {"id":"s-3","name":"Docs","pipe_type":{"type":"llm","provider":{"api_key_secret":"openai-key-2"}}},
          {"id":"s-4","name":"Ops","headers":["$SECRET:openai-keys"]}
        ]"#,
    );

    fn client(host: String) -> GatewayClient {
        GatewayClient::for_agent_stream(host, "aspat_test").expect("client")
    }

    #[tokio::test]
    async fn names_each_surface_whose_settings_hold_the_secret_id_then_the_note() {
        let (host, requests) = scripted_agent_stream(vec![SECRETS, SURFACES]).await;

        let lines = lines_before_delete(&client(host), "sec-1").await;

        assert_eq!(
            lines,
            [
                "warning: 2 surfaces use secret 'openai-key', and stop working once it is deleted:",
                "  Sales (s-1)",
                "  Support (s-2)",
                NOT_CHECKED_NOTE,
            ]
        );
        assert_eq!(start_lines(&requests), ["GET /api/v1/secrets HTTP/1.1", "GET /api/v1/pipes HTTP/1.1"]);
    }

    #[tokio::test]
    async fn a_secret_no_surface_uses_shows_only_the_note() {
        let (host, _) = scripted_agent_stream(vec![SECRETS, SURFACES]).await;

        assert_eq!(lines_before_delete(&client(host), "sec-2").await, [NOT_CHECKED_NOTE]);
    }

    #[tokio::test]
    async fn a_list_that_cannot_be_read_shows_only_the_note() {
        let refused_surfaces: Route = ("GET /api/v1/pipes", "HTTP/1.1 403 Forbidden", "");
        let refused_secrets: Route = ("GET /api/v1/secrets", "HTTP/1.1 500 Internal Server Error", "");
        let (surfaces_host, _) = scripted_agent_stream(vec![SECRETS, refused_surfaces]).await;
        let (secrets_host, requests) = scripted_agent_stream(vec![refused_secrets, SURFACES]).await;

        assert_eq!(lines_before_delete(&client(surfaces_host), "sec-1").await, [NOT_CHECKED_NOTE]);
        assert_eq!(lines_before_delete(&client(secrets_host), "sec-1").await, [NOT_CHECKED_NOTE]);
        assert_eq!(start_lines(&requests), ["GET /api/v1/secrets HTTP/1.1"]);
    }

    #[test]
    fn more_than_twenty_surfaces_are_counted_after_the_first_twenty() {
        let users: Vec<(String, String)> = (1..=22)
            .map(|n| (format!("Surface {n}"), format!("s-{n}")))
            .collect();

        let lines = warning("openai-key", &users);

        assert_eq!(lines.len(), 22);
        assert_eq!(lines[20], "  Surface 20 (s-20)");
        assert_eq!(lines[21], "  and 2 more");
    }

    #[test]
    fn a_reference_counts_only_when_the_id_ends_there() {
        assert!(refers_to(&json!({"a": ["x $SECRET:key y"]}), "key"));
        assert!(refers_to(&json!({"a": "$SECRET:key"}), "key"));
        assert!(!refers_to(&json!({"a": "$SECRET:key-2"}), "key"));
        assert!(!refers_to(&json!({"a": "keys"}), "key"));
    }
}
