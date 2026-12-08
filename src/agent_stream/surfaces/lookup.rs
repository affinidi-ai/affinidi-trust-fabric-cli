//! Finds the surface a command names by its ID or by its name, so `surfaces
//! get`, `update`, `delete`, `features`, and `budget` take either.

use anyhow::{Context, Result, bail};
use reqwest::{Method, StatusCode};
use serde_json::Value;

use super::{SURFACES_PATH, check_id, surface_path};
use crate::{
    client::{GatewayClient, response_status},
    tables,
};

/// The ID of the surface `reference` names. An exact ID in the surface list
/// wins, then a surface whose `name` is `reference`. A name that more than one
/// surface has is refused with their IDs, so the command never acts on the
/// wrong one.
///
/// Agent Stream leaves deleted surfaces out of the list, so a reference that
/// matches nothing listed is read as an ID and the surface is read once by
/// that ID: a deleted surface still opens, and an unknown one gets an error
/// that points to `surfaces list` instead of Agent Stream's "Pipe not found".
/// When the list fails or is not a JSON array, for example because the token
/// lacks `pipes.view`, a reference shaped like an ID is used as typed, and any
/// other reference is refused, since only the list can turn a name into an ID.
pub(super) async fn surface_id(
    client: &GatewayClient,
    reference: &str,
) -> Result<String> {
    if reference.is_empty() {
        bail!("a surface ID or name can't be empty");
    }
    let shown = tables::flatten_capped(reference);
    let listed = client
        .request(Method::GET, SURFACES_PATH, None)
        .await;
    let surfaces = match listed {
        Ok(Value::Array(surfaces)) => surfaces,
        _ if check_id(reference).is_ok() => return Ok(reference.to_owned()),
        Ok(_) => bail!("Agent Stream's surface list is not a JSON array, so the CLI can't look '{shown}' up"),
        Err(error) => {
            let forbidden = response_status(&error) == Some(StatusCode::FORBIDDEN);
            let error = error.context(format!("list surfaces to find '{shown}'"));
            if forbidden {
                bail!(
                    "{error:#}; if the token lacks `pipes.view`, the CLI can't look names up, so pass the surface's ID"
                );
            }
            return Err(error);
        }
    };
    if surfaces
        .iter()
        .any(|surface| text(surface, "id") == Some(reference))
    {
        return Ok(reference.to_owned());
    }
    let named: Vec<&Value> = surfaces
        .iter()
        .filter(|surface| text(surface, "name") == Some(reference))
        .collect();
    match named.as_slice() {
        [] => by_id_as_typed(client, reference, &shown).await,
        [surface] => text(surface, "id")
            .map(str::to_owned)
            .with_context(|| format!("Agent Stream listed the surface named '{shown}' without its ID; pass its ID")),
        _ => {
            let ids = named
                .iter()
                .map(|surface| format!("  {}", tables::flatten_capped(text(surface, "id").unwrap_or("-"))))
                .collect::<Vec<_>>()
                .join("\n");
            bail!("more than one surface is named '{shown}'; pass one of these IDs instead:\n{ids}")
        }
    }
}

/// `reference` as an ID, once Agent Stream has a surface with it: one the
/// list leaves out, such as a deleted surface.
async fn by_id_as_typed(
    client: &GatewayClient,
    reference: &str,
    shown: &str,
) -> Result<String> {
    let not_found =
        || format!("no surface has the ID or name '{shown}'; run `fabric agent-stream surfaces list` to see them");
    if check_id(reference).is_err() {
        bail!(not_found());
    }
    match client
        .request(Method::GET, &surface_path(reference)?, None)
        .await
    {
        Ok(_) => Ok(reference.to_owned()),
        Err(error) if response_status(&error) == Some(StatusCode::NOT_FOUND) => bail!(not_found()),
        Err(error) => Err(error),
    }
}

fn text<'a>(
    surface: &'a Value,
    key: &str,
) -> Option<&'a str> {
    surface
        .get(key)
        .and_then(Value::as_str)
}

#[cfg(test)]
mod tests {
    use super::{
        super::super::test_support::{Route, scripted_agent_stream, start_lines, test_client},
        *,
    };

    const LIST: &str = "GET /api/v1/pipes";
    const LISTED: &str = r#"[
        {"id":"s-1","name":"Support bot"},
        {"id":"s-2","name":"Sales"},
        {"id":"s-3","name":"Twin"},
        {"id":"s-4","name":"Twin"},
        {"id":"Sales-old","name":"s-1"}
    ]"#;
    const LIST_ROUTE: Route = (LIST, "HTTP/1.1 200 OK", LISTED);
    const LIST_LINE: &str = "GET /api/v1/pipes HTTP/1.1";

    async fn resolved(
        routes: Vec<Route>,
        reference: &str,
    ) -> (Result<String>, Vec<String>) {
        let (host, requests) = scripted_agent_stream(routes).await;
        let client = test_client(&host).expect("client");
        let resolved = surface_id(&client, reference).await;
        (resolved, start_lines(&requests))
    }

    #[tokio::test]
    async fn an_id_in_the_list_is_used_as_it_is() {
        let (id, sent) = resolved(vec![LIST_ROUTE], "s-2").await;

        assert_eq!(id.expect("listed"), "s-2");
        assert_eq!(sent, [LIST_LINE]);
    }

    #[tokio::test]
    async fn a_name_with_spaces_finds_its_surface_id() {
        let (id, _) = resolved(vec![LIST_ROUTE], "Support bot").await;

        assert_eq!(id.expect("named"), "s-1");
    }

    #[tokio::test]
    async fn an_id_wins_over_a_name_that_spells_it() {
        let (id, _) = resolved(vec![LIST_ROUTE], "s-1").await;

        assert_eq!(id.expect("listed"), "s-1");
    }

    #[tokio::test]
    async fn a_name_two_surfaces_have_is_refused_with_their_ids() {
        let (error, _) = resolved(vec![LIST_ROUTE], "Twin").await;

        assert_eq!(
            error
                .expect_err("ambiguous")
                .to_string(),
            "more than one surface is named 'Twin'; pass one of these IDs instead:\n  s-3\n  s-4"
        );
    }

    #[tokio::test]
    async fn an_unknown_name_points_to_surfaces_list_and_reads_nothing_more() {
        let (error, sent) = resolved(vec![LIST_ROUTE], "No such bot").await;

        assert_eq!(
            error
                .expect_err("unknown")
                .to_string(),
            "no surface has the ID or name 'No such bot'; run `fabric agent-stream surfaces list` to see them"
        );
        assert_eq!(sent, [LIST_LINE]);
    }

    #[tokio::test]
    async fn an_unknown_id_points_to_surfaces_list() {
        let (error, sent) = resolved(
            vec![LIST_ROUTE, ("GET /api/v1/pipes/nope-d2", "HTTP/1.1 404 Not Found", "Pipe not found: nope-d2")],
            "nope-d2",
        )
        .await;

        assert_eq!(
            error
                .expect_err("unknown")
                .to_string(),
            "no surface has the ID or name 'nope-d2'; run `fabric agent-stream surfaces list` to see them"
        );
        assert_eq!(sent, [LIST_LINE, "GET /api/v1/pipes/nope-d2 HTTP/1.1"]);
    }

    #[tokio::test]
    async fn a_deleted_surface_left_out_of_the_list_still_opens_by_id() {
        let (id, _) = resolved(
            vec![LIST_ROUTE, ("GET /api/v1/pipes/s-9", "HTTP/1.1 200 OK", r#"{"id":"s-9","status":"deleted"}"#)],
            "s-9",
        )
        .await;

        assert_eq!(id.expect("deleted surfaces still open"), "s-9");
    }

    #[tokio::test]
    async fn a_list_the_token_may_not_read_still_takes_an_id() {
        let (id, sent) = resolved(vec![(LIST, "HTTP/1.1 403 Forbidden", "")], "s-1").await;

        assert_eq!(id.expect("an id needs no list"), "s-1");
        assert_eq!(sent, [LIST_LINE]);
    }

    #[tokio::test]
    async fn a_name_the_token_may_not_look_up_says_to_pass_the_id() {
        let (error, _) = resolved(vec![(LIST, "HTTP/1.1 403 Forbidden", "")], "Support bot").await;

        let error = format!("{:#}", error.expect_err("names need the list"));
        assert!(error.starts_with("list surfaces to find 'Support bot'"), "{error}");
        assert!(
            error.ends_with("if the token lacks `pipes.view`, the CLI can't look names up, so pass the surface's ID"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn an_empty_reference_is_refused_before_anything_is_sent() {
        let (error, sent) = resolved(vec![LIST_ROUTE], "").await;

        assert_eq!(
            error
                .expect_err("empty")
                .to_string(),
            "a surface ID or name can't be empty"
        );
        assert!(sent.is_empty());
    }
}
