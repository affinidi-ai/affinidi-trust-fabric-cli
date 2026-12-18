//! Which surfaces use an Agent Stream secret, shown before `secrets delete`
//! asks, so the user sees what stops working before saying yes.

use reqwest::Method;
use serde_json::Value;

use super::surfaces::SURFACES_PATH;
use crate::client::{GatewayClient, sanitize_whole};

/// The line shown after the surfaces that use the secret, because only the
/// surfaces the token can list are searched.
pub(crate) const NOT_CHECKED_NOTE: &str = "note: only surfaces this token can see were checked; providers, \
                                           integrations, and metrics settings that use this secret are not";

/// The most surfaces named before the rest are counted.
const MOST_NAMED: usize = 20;

/// The surface fields that hold a secret reference Agent Stream resolves when
/// a request comes in, matched at any depth so the base surface and every
/// variant count: the `api_key_secret` of a provider, an LLM target, a
/// guardrail, a detector, or an embedder, the `auth_secret` of a custom
/// provider, the `engine_secret` of web search, and the `secret_id` of an
/// upstream header, a target header, or API key source auth. Checked against
/// Agent Stream commit 7e289c4: outbound keys are resolved by
/// `SurfaceSecrets::resolve` in `src/secrets/mod.rs`, reached through
/// `get_api_key` in `src/pipes/types/llm_provider_ext.rs` for a provider, and
/// the source auth key by `get_cached_secret` in
/// `src/source_auth/middleware.rs`.
const REFERENCE_FIELDS: [&str; 4] = ["api_key_secret", "auth_secret", "engine_secret", "secret_id"];

/// The standard error lines shown before `secrets delete` asks about the
/// secret with the id `id`, whose record in the secret list is `secret`.
/// When some surface the token can list uses the secret, a warning names
/// each one, then [`NOT_CHECKED_NOTE`] follows. When none does, one note
/// says so and what was not checked. When the check can't run, because the
/// secret list or the surface list could not be read, a warning says so, so
/// the user never takes a failed check for a secret nothing uses. The
/// question is asked in every case.
pub(crate) async fn lines_before_delete(
    client: &GatewayClient,
    id: &str,
    secret: Option<&Value>,
) -> Vec<String> {
    let secret_id = secret
        .and_then(|secret| text(secret, "secret_id"))
        .filter(|secret_id| !secret_id.trim().is_empty());
    let shown = sanitize_whole(secret_id.unwrap_or(id));
    if secret.is_none() {
        return vec![cannot_check(&shown, "the secret list could not be read")];
    }
    let surfaces = match client
        .request(Method::GET, SURFACES_PATH, None)
        .await
    {
        Ok(Value::Array(surfaces)) => surfaces,
        Ok(_) => return vec![cannot_check(&shown, "Agent Stream's surface list is not a JSON array")],
        Err(error) => return vec![cannot_check(&shown, &format!("{error:#}"))],
    };
    let users: Vec<(String, String)> = surfaces
        .iter()
        .filter(|surface| uses(surface, id, secret_id))
        .map(|surface| {
            let surface_id = text(surface, "id").unwrap_or_default();
            (
                text(surface, "name")
                    .unwrap_or(surface_id)
                    .to_owned(),
                surface_id.to_owned(),
            )
        })
        .collect();
    if users.is_empty() {
        return vec![format!(
            "note: no surface this token can see uses secret '{shown}'; providers, integrations, and metrics \
             settings are not checked"
        )];
    }
    let mut lines = warning(&shown, &users);
    lines.push(NOT_CHECKED_NOTE.to_owned());
    lines
}

/// The warning that the check of secret `shown` could not run, and `reason`.
fn cannot_check(
    shown: &str,
    reason: &str,
) -> String {
    format!(
        "warning: could not check which surfaces use secret '{shown}' ({}); check them before you delete it",
        sanitize_whole(reason)
    )
}

/// The warning naming the surfaces in `users` that use secret `shown`.
fn warning(
    shown: &str,
    users: &[(String, String)],
) -> Vec<String> {
    let count = users.len();
    let (surfaces, stop) = if count == 1 {
        ("surface uses", "stops")
    } else {
        ("surfaces use", "stop")
    };
    let mut lines =
        vec![format!("warning: {count} {surfaces} secret '{shown}', and {stop} working once it is deleted:")];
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

/// Whether any of [`REFERENCE_FIELDS`] in `value`, at any depth, names the
/// secret with the id `id` or the `secret_id` given. Agent Stream's
/// `resolve_reference`, in `src/secrets/mod.rs`, trims a reference and
/// matches it to a secret's `id` first and then to its `secret_id`, so both
/// count, after a trim.
fn uses(
    value: &Value,
    id: &str,
    secret_id: Option<&str>,
) -> bool {
    match value {
        Value::Array(items) => items
            .iter()
            .any(|item| uses(item, id, secret_id)),
        Value::Object(fields) => fields
            .iter()
            .any(|(name, field)| match field {
                Value::String(reference) if REFERENCE_FIELDS.contains(&name.as_str()) => {
                    let reference = reference.trim();
                    reference == id || secret_id.is_some_and(|secret_id| reference == secret_id.trim())
                }
                field => uses(field, id, secret_id),
            }),
        _ => false,
    }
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

    /// A secret the dashboard named "OpenAI", so its `secret_id` is `openai`,
    /// the same text as the provider type of every OpenAI surface.
    const SECRET_ID: &str = "openai";
    const ID: &str = "8f0c2d4e-1a2b-4c3d-9e8f-0a1b2c3d4e5f";
    const SURFACES: Route = (
        "GET /api/v1/pipes",
        "HTTP/1.1 200 OK",
        r#"[
          {"id":"s-1","name":"Sales","pipe_type":{"type":"llm","provider":{"provider_type":"openai","api_key_secret":"openai"}}},
          {"id":"s-2","name":"Support","judge":{"llm":{"provider_type":"openai","api_key_secret":" 8f0c2d4e-1a2b-4c3d-9e8f-0a1b2c3d4e5f "}}},
          {"id":"s-3","name":"Docs","pipe_type":{"type":"llm","provider":{"provider_type":"openai","api_key_secret":"other"}},"variants":[{"name":"openai"}]},
          {"id":"s-4","name":"Ops","upstream_headers":[{"name":"x-api-key","secret_id":"openai"}]},
          {"id":"s-5","name":"Search","server_tools":{"web_search":{"engine":"openai","engine_secret":"8f0c2d4e-1a2b-4c3d-9e8f-0a1b2c3d4e5f"}}},
          {"id":"s-6","name":"Notes","description":"$SECRET:openai","variants":[{"name":"b","overrides":{"failover":{"targets":[{"llm":{"api_key_secret":"openai-2"}}]}}}]}
        ]"#,
    );

    fn client(host: String) -> GatewayClient {
        GatewayClient::for_agent_stream(host, "aspat_test").expect("client")
    }

    fn record() -> Value {
        json!({"id": ID, "secret_id": SECRET_ID, "name": "OpenAI"})
    }

    #[tokio::test]
    async fn names_each_surface_whose_reference_fields_hold_the_id_or_secret_id_then_the_note() {
        let (host, requests) = scripted_agent_stream(vec![SURFACES]).await;

        let lines = lines_before_delete(&client(host), ID, Some(&record())).await;

        assert_eq!(
            lines,
            [
                "warning: 4 surfaces use secret 'openai', and stop working once it is deleted:",
                "  Sales (s-1)",
                "  Support (s-2)",
                "  Ops (s-4)",
                "  Search (s-5)",
                NOT_CHECKED_NOTE,
            ]
        );
        assert_eq!(start_lines(&requests), ["GET /api/v1/pipes HTTP/1.1"]);
    }

    #[test]
    fn one_surface_using_the_secret_gets_the_singular_verbs() {
        let lines = warning("openai", &[("Chat".to_string(), "s-1".to_string())]);

        assert_eq!(
            lines,
            ["warning: 1 surface uses secret 'openai', and stops working once it is deleted:", "  Chat (s-1)"]
        );
    }

    #[test]
    fn a_custom_provider_auth_secret_naming_the_secret_is_a_use() {
        let surface = json!({
            "pipe_type": {"type": "llm", "provider": {
                "provider_type": "custom", "name": "m", "endpoint": "https://llm.example",
                "auth_header": "x-key", "auth_secret": SECRET_ID,
            }},
        });

        assert!(uses(&surface, ID, Some(SECRET_ID)));
    }

    #[test]
    fn a_provider_type_or_variant_named_like_the_secret_id_is_not_a_use() {
        let surface = json!({
            "pipe_type": {"type": "llm", "provider": {"provider_type": "openai", "api_key_secret": "other"}},
            "variants": [{"name": "openai"}],
        });

        assert!(!uses(&surface, ID, Some(SECRET_ID)));
    }

    #[test]
    fn a_secret_reference_outside_the_reference_fields_is_not_a_use() {
        let surface = json!({"description": "$SECRET:openai", "judge": {"llm": {"auth": "Bearer $SECRET:openai"}}});

        assert!(!uses(&surface, ID, Some(SECRET_ID)));
    }

    #[tokio::test]
    async fn a_secret_no_surface_uses_says_so_in_one_note() {
        let (host, _) = scripted_agent_stream(vec![SURFACES]).await;
        let unused = json!({"id": "sec-2", "secret_id": "unused"});

        assert_eq!(
            lines_before_delete(&client(host), "sec-2", Some(&unused)).await,
            ["note: no surface this token can see uses secret 'unused'; providers, integrations, and metrics \
                 settings are not checked"]
        );
    }

    #[tokio::test]
    async fn a_secret_with_no_secret_id_is_still_matched_by_its_id() {
        let (host, _) = scripted_agent_stream(vec![SURFACES]).await;
        let no_secret_id = json!({"id": ID, "secret_id": ""});

        let lines = lines_before_delete(&client(host), ID, Some(&no_secret_id)).await;

        assert_eq!(lines[0], format!("warning: 2 surfaces use secret '{ID}', and stop working once it is deleted:"));
    }

    #[tokio::test]
    async fn a_surface_list_that_cannot_be_read_gets_a_warning_and_no_note() {
        let (host, _) = scripted_agent_stream(vec![("GET /api/v1/pipes", "HTTP/1.1 403 Forbidden", "")]).await;

        let lines = lines_before_delete(&client(host), ID, Some(&record())).await;

        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].starts_with("warning: could not check which surfaces use secret 'openai' ("), "{lines:?}");
        assert!(lines[0].contains("403 Forbidden"), "{lines:?}");
        assert!(lines[0].ends_with("); check them before you delete it"), "{lines:?}");
    }

    #[tokio::test]
    async fn a_secret_list_that_could_not_be_read_gets_a_warning_and_reads_nothing() {
        let (host, requests) = scripted_agent_stream(vec![SURFACES]).await;

        assert_eq!(
            lines_before_delete(&client(host), ID, None).await,
            [format!(
                "warning: could not check which surfaces use secret '{ID}' (the secret list could not be read); \
                 check them before you delete it"
            )]
        );
        assert!(start_lines(&requests).is_empty());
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
}
