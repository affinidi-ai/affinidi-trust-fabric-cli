//! `fabric agent-stream surfaces list --type`: the surfaces of one kind, with
//! the columns the dashboard shows on that kind's own page. Checked against
//! Agent Stream commit 7e289c4: the `llm` columns copy
//! `www/default/src/pages/PipesPage.tsx` (the model from `model`, `name`, or
//! `deployment_name`, prompt guard on when it has a request or response rule,
//! judge and jury from `enabled`, and LAST USED from
//! `metrics.pipe_stats[].last_activity`), and the `ide` columns copy
//! `www/default/src/pages/IdeSurfacesPage.tsx` (MODELS counts the catalog
//! members with a `pipe_id`, and those whose `expose` is not false).

use std::collections::HashMap;

use anyhow::{Result, bail};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

use super::{SURFACES_PATH, SurfaceType};
use crate::{
    client::{GatewayClient, response_status, sanitize_for_terminal},
    commands::{Output, print_list},
    tables::{self, Scope},
};

/// Where Agent Stream serves the dashboard's numbers, which hold when each
/// surface was last used.
const STATS_PATH: &str = "/v1/dashboard/stats";

/// How the note on standard error starts when the LAST USED column is empty
/// because the dashboard's numbers could not be read; the reason follows.
const LAST_USED_UNKNOWN_NOTE: &str = "note: LAST USED shows - because the usage numbers could not be read";

/// Lists the surfaces of kind `kind`. --output json prints them whole. Table
/// output shows [`table`].
pub(super) async fn of_type(
    client: &GatewayClient,
    kind: SurfaceType,
    output: Output,
) -> Result<()> {
    let listed = client
        .request(Method::GET, SURFACES_PATH, None)
        .await?;
    let Value::Array(surfaces) = listed else {
        bail!("Agent Stream's surface list is not a JSON array");
    };
    let surfaces: Vec<Value> = surfaces
        .into_iter()
        .filter(|surface| {
            surface
                .pointer("/pipe_type/type")
                .and_then(Value::as_str)
                == Some(kind.pipe_type())
        })
        .collect();
    if let Output::Json = output {
        return print_list(&Value::Array(surfaces), output, &tables::AGENT_STREAM_SURFACES, Scope::All);
    }
    let table = table(client, kind, &surfaces).await;
    if let Some(note) = table.note {
        eprintln!("{note}");
    }
    for line in table.lines {
        println!("{line}");
    }
    Ok(())
}

/// What table output prints for a `surfaces list --type`.
struct Table {
    /// The lines for standard output.
    lines: Vec<String>,
    /// The note for standard error, if any.
    note: Option<String>,
}

/// The table of `surfaces`, all of kind `kind`, with the ID and the
/// dashboard's columns for that kind. For `llm` the time each surface was last
/// used comes from one read of [`STATS_PATH`], made only when there is a
/// surface to show, and shows `-` with a note naming why when that read
/// fails.
async fn table(
    client: &GatewayClient,
    kind: SurfaceType,
    surfaces: &[Value],
) -> Table {
    match kind {
        SurfaceType::Llm => {
            let last_used = if surfaces.is_empty() {
                Ok(HashMap::new())
            } else {
                last_used(client).await
            };
            let rows: Vec<Value> = surfaces
                .iter()
                .map(|surface| llm_row(surface, last_used.as_ref().ok()))
                .collect();
            Table {
                lines: tables::render_scoped(&tables::AGENT_STREAM_LLM_SURFACES, &rows, Scope::All),
                note: last_used.err(),
            }
        }
        SurfaceType::Ide => {
            let rows: Vec<Value> = surfaces
                .iter()
                .map(ide_row)
                .collect();
            Table {
                lines: tables::render_scoped(&tables::AGENT_STREAM_IDE_SURFACES, &rows, Scope::All),
                note: None,
            }
        }
    }
}

/// When each surface was last used, by surface id, from the dashboard's
/// numbers. When they can't be read or are not shaped as expected, the error
/// is the note for standard error: it names the `dashboard.view` permission
/// only for a 403, and otherwise gives the status, the request error, or the
/// missing field.
async fn last_used(client: &GatewayClient) -> Result<HashMap<String, String>, String> {
    let stats = match client
        .request(Method::GET, STATS_PATH, None)
        .await
    {
        Ok(stats) => stats,
        Err(error) => {
            return Err(match response_status(&error) {
                Some(StatusCode::FORBIDDEN) => {
                    format!("{LAST_USED_UNKNOWN_NOTE}; reading them needs the `dashboard.view` permission")
                }
                Some(status) => format!("{LAST_USED_UNKNOWN_NOTE}: Agent Stream answered {status}"),
                None => format!("{LAST_USED_UNKNOWN_NOTE}: {}", sanitize_for_terminal(&format!("{error:#}"))),
            });
        }
    };
    let Some(pipe_stats) = stats
        .pointer("/metrics/pipe_stats")
        .and_then(Value::as_array)
    else {
        return Err(format!("{LAST_USED_UNKNOWN_NOTE}: the answer has no `metrics.pipe_stats` list"));
    };
    Ok(pipe_stats
        .iter()
        .filter_map(|entry| {
            let id = entry
                .get("pipe_id")?
                .as_str()?;
            let at = entry
                .get("last_activity")?
                .as_str()?;
            Some((id.to_owned(), at.to_owned()))
        })
        .collect())
}

/// One row of the `llm` table: the model is the provider's `model`, else its
/// `name`, else its `deployment_name`, as each provider keeps it in another
/// field; prompt guard is on when it has a request or response rule.
fn llm_row(
    surface: &Value,
    last_used: Option<&HashMap<String, String>>,
) -> Value {
    let provider = surface.pointer("/pipe_type/provider");
    let model = provider.and_then(|provider| {
        ["model", "name", "deployment_name"]
            .iter()
            .find_map(|field| {
                provider
                    .get(field)?
                    .as_str()
                    .filter(|text| !text.is_empty())
            })
    });
    let guard_rules = ["request", "response"]
        .iter()
        .filter_map(|side| {
            surface
                .get("prompt_guard")?
                .get(side)?
                .as_array()
        })
        .map(Vec::len)
        .sum::<usize>();
    let id = surface
        .get("id")
        .and_then(Value::as_str);
    json!({
        "id": id,
        "name": surface.get("name"),
        "route": surface.get("route"),
        "provider": provider.and_then(|provider| provider.get("provider_type")),
        "model": model,
        "status": surface.get("status"),
        "prompt_guard": guard_rules > 0,
        "judge": is_enabled(surface, "judge"),
        "jury": is_enabled(surface, "jury"),
        "last_used": id.and_then(|id| last_used?.get(id)),
    })
}

/// One row of the `ide` table: MODELS counts the members of its catalog that
/// name a surface, and how many of them the IDE is shown.
fn ide_row(surface: &Value) -> Value {
    let members: Vec<&Value> = surface
        .pointer("/pipe_type/config/members")
        .and_then(Value::as_array)
        .map(|members| {
            members
                .iter()
                .filter(|member| {
                    member
                        .get("pipe_id")
                        .and_then(Value::as_str)
                        .is_some_and(|id| !id.is_empty())
                })
                .collect()
        })
        .unwrap_or_default();
    let exposed = members
        .iter()
        .filter(|member| member.get("expose") != Some(&Value::Bool(false)))
        .count();
    let models = if exposed == members.len() {
        format!("{exposed} exposed")
    } else {
        format!("{exposed} exposed / {} total", members.len())
    };
    json!({
        "id": surface.get("id"),
        "name": surface.get("name"),
        "route": surface.get("route"),
        "models": models,
        "status": surface.get("status"),
    })
}

/// Whether the feature `field` of `surface` is switched on.
fn is_enabled(
    surface: &Value,
    field: &str,
) -> bool {
    surface
        .get(field)
        .and_then(|feature| feature.get("enabled"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_stream::test_support::{scripted_agent_stream, start_lines, test_client};

    const PIPES_LINE: &str = "GET /api/v1/pipes HTTP/1.1";
    const STATS_LINE: &str = "GET /api/v1/dashboard/stats HTTP/1.1";
    /// Two `llm` surfaces, the second with its model in `deployment_name`,
    /// and one `ide` surface whose catalog hides one member and has one that
    /// names no surface.
    const LISTED: &str = r#"[
        {"id":"s-1","name":"Support","route":"/support","status":"enabled",
         "pipe_type":{"type":"llm","provider":{"provider_type":"openai","model":"gpt-4o"}},
         "prompt_guard":{"request":[{"regex":{"action":"reject"}}],"response":[]},
         "judge":{"enabled":true},"jury":{"enabled":false}},
        {"id":"s-2","name":"Billing","status":"disabled",
         "pipe_type":{"type":"llm","provider":{"provider_type":"azure_openai","model":"","deployment_name":"gpt4-eu"}}},
        {"id":"i-1","name":"Cursor","route":"/ide","status":"enabled",
         "pipe_type":{"type":"ide_catalog","config":{"members":[{"pipe_id":"s-1"},{"pipe_id":"s-2","expose":false},{"expose":true}]}}}
    ]"#;
    const LAST_USED: &str = "2026-12-08T01:02:03Z";
    const STATS: &str =
        r#"{"metrics":{"pipe_stats":[{"pipe_id":"s-1","last_activity":"2026-12-08T01:02:03Z"},{"pipe_id":"s-2"}]}}"#;

    fn surfaces() -> Vec<Value> {
        serde_json::from_str(LISTED).unwrap()
    }

    #[test]
    fn the_llm_table_shows_the_dashboard_columns_and_when_each_surface_was_last_used() {
        let used = HashMap::from([("s-1".to_owned(), LAST_USED.to_owned())]);
        let rows: Vec<Value> = surfaces()[..2]
            .iter()
            .map(|surface| llm_row(surface, Some(&used)))
            .collect();

        let lines = tables::render_list(&tables::AGENT_STREAM_LLM_SURFACES, &rows);

        let cells: Vec<Vec<&str>> = lines
            .iter()
            .map(|line| {
                line.split("  ")
                    .map(str::trim)
                    .filter(|cell| !cell.is_empty())
                    .collect()
            })
            .collect();
        assert_eq!(
            cells,
            [
                vec![
                    "ID",
                    "NAME",
                    "ACCESS POINT",
                    "PROVIDER",
                    "MODEL",
                    "STATUS",
                    "PROMPT GUARD",
                    "JUDGE",
                    "JURY",
                    "LAST USED"
                ],
                vec!["s-1", "Support", "/support", "openai", "gpt-4o", "enabled", "yes", "yes", "no", LAST_USED],
                vec!["s-2", "Billing", "-", "azure_openai", "gpt4-eu", "disabled", "no", "no", "no", "-"],
            ]
        );
    }

    #[test]
    fn the_ide_table_counts_the_catalog_members_that_name_a_surface() {
        let lines = tables::render_list(&tables::AGENT_STREAM_IDE_SURFACES, &[ide_row(&surfaces()[2])]);

        let cells: Vec<Vec<&str>> = lines
            .iter()
            .map(|line| {
                line.split("  ")
                    .map(str::trim)
                    .filter(|cell| !cell.is_empty())
                    .collect()
            })
            .collect();
        assert_eq!(
            cells,
            [
                vec!["ID", "NAME", "ROUTE", "MODELS", "STATUS"],
                vec!["i-1", "Cursor", "/ide", "1 exposed / 2 total", "enabled"]
            ]
        );
    }

    #[tokio::test]
    async fn an_llm_list_reads_the_surfaces_then_the_usage_numbers_once() {
        let (host, requests) = scripted_agent_stream(vec![
            ("GET /api/v1/pipes", "HTTP/1.1 200 OK", LISTED),
            ("GET /api/v1/dashboard/stats", "HTTP/1.1 200 OK", STATS),
        ])
        .await;
        let client = test_client(&host).unwrap();

        of_type(&client, SurfaceType::Llm, Output::Table)
            .await
            .expect("surfaces list --type llm");

        assert_eq!(start_lines(&requests), [PIPES_LINE, STATS_LINE]);
        assert_eq!(
            last_used(&client).await,
            Ok(HashMap::from([("s-1".to_owned(), LAST_USED.to_owned())])),
            "an entry with no last_activity is left out"
        );
    }

    #[tokio::test]
    async fn an_ide_list_an_empty_list_and_json_output_send_no_stats_read() {
        for (body, kind, output) in [
            (LISTED, SurfaceType::Ide, Output::Table),
            ("[]", SurfaceType::Llm, Output::Table),
            (LISTED, SurfaceType::Llm, Output::Json),
        ] {
            let (host, requests) = scripted_agent_stream(vec![("GET /api/v1/pipes", "HTTP/1.1 200 OK", body)]).await;

            of_type(&test_client(&host).unwrap(), kind, output)
                .await
                .unwrap_or_else(|error| panic!("{kind:?} {output:?}: {error:#}"));

            assert_eq!(start_lines(&requests), [PIPES_LINE], "{kind:?} {output:?}");
        }
    }

    #[tokio::test]
    async fn a_refused_stats_read_leaves_last_used_empty_and_still_lists() {
        let (host, requests) = scripted_agent_stream(vec![
            ("GET /api/v1/pipes", "HTTP/1.1 200 OK", LISTED),
            ("GET /api/v1/dashboard/stats", "HTTP/1.1 403 Forbidden", r#"{"error":"forbidden"}"#),
        ])
        .await;
        let client = test_client(&host).unwrap();

        of_type(&client, SurfaceType::Llm, Output::Table)
            .await
            .expect("the list still prints");

        assert_eq!(start_lines(&requests), [PIPES_LINE, STATS_LINE]);
        assert!(
            last_used(&client)
                .await
                .is_err()
        );
        let row = llm_row(&surfaces()[0], None);
        assert_eq!(row["last_used"], Value::Null, "shown as -");
    }

    #[tokio::test]
    async fn the_last_used_note_names_dashboard_view_only_for_a_403() {
        for (stats, note) in [
            (
                ("HTTP/1.1 403 Forbidden", r#"{"error":"forbidden"}"#),
                Some(
                    "note: LAST USED shows - because the usage numbers could not be read; reading them needs the \
                     `dashboard.view` permission",
                ),
            ),
            (
                ("HTTP/1.1 500 Internal Server Error", ""),
                Some(
                    "note: LAST USED shows - because the usage numbers could not be read: Agent Stream answered 500 \
                     Internal Server Error",
                ),
            ),
            (
                ("HTTP/1.1 200 OK", r#"{"metrics":{}}"#),
                Some(
                    "note: LAST USED shows - because the usage numbers could not be read: the answer has no \
                     `metrics.pipe_stats` list",
                ),
            ),
            (("HTTP/1.1 200 OK", STATS), None),
        ] {
            let (host, _) = scripted_agent_stream(vec![("GET /api/v1/dashboard/stats", stats.0, stats.1)]).await;

            let table = table(&test_client(&host).unwrap(), SurfaceType::Llm, &surfaces()[..2]).await;

            assert_eq!(table.note.as_deref(), note, "{}", stats.0);
        }
    }

    #[tokio::test]
    async fn a_stats_answer_that_is_not_json_gives_the_error_without_naming_a_permission() {
        let (host, _) =
            scripted_agent_stream(vec![("GET /api/v1/dashboard/stats", "HTTP/1.1 200 OK", "not json")]).await;

        let table = table(&test_client(&host).unwrap(), SurfaceType::Llm, &surfaces()[..2]).await;

        let note = table.note.expect("a note");
        assert!(note.starts_with(&format!("{LAST_USED_UNKNOWN_NOTE}: ")), "{note}");
        assert!(!note.contains("dashboard.view"), "{note}");
    }

    #[tokio::test]
    async fn an_empty_list_of_either_kind_says_there_are_none_yet() {
        let (host, requests) = scripted_agent_stream(vec![]).await;
        let client = test_client(&host).unwrap();

        for (kind, empty) in [(SurfaceType::Llm, "No LLM surfaces yet."), (SurfaceType::Ide, "No IDE surfaces yet.")] {
            let table = table(&client, kind, &[]).await;

            assert_eq!(table.lines, [empty], "{kind:?}");
            assert_eq!(table.note, None, "{kind:?}");
        }
        assert!(start_lines(&requests).is_empty());
    }
}
