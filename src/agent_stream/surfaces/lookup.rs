//! Finds the surface a command names by its ID or by its name, so `surfaces
//! get`, `update`, `delete`, `features`, `add-feature`, `remove-feature`, and
//! `budget` take either.

use anyhow::{Result, bail};
use reqwest::{Method, StatusCode};
use serde_json::Value;

use super::{SURFACES_PATH, check_id, surface_path};
use crate::{
    client::{GatewayClient, response_status, status_error},
    tables,
};

/// The ID of the surface `reference` names. An exact ID in the surface list
/// wins, then a surface whose `name` is `reference`. A name that more than one
/// surface has is refused with each one's ID and name, so the command never
/// acts on the wrong one.
///
/// Agent Stream leaves deleted surfaces out of the list, so a reference that
/// matches nothing listed is read once as an ID: a deleted surface still
/// opens, and an unknown one gets an error that points to `surfaces list`
/// instead of Agent Stream's "Pipe not found".
///
/// When the list can't be read (a 403 because the token lacks `pipes.view`,
/// any other failed answer, or a list that is not a JSON array), any
/// reference that `check_id` accepts is used as typed, since an ID needs no
/// list. So a surface that breaks the list, for example one that no longer
/// reads back, can still be opened and deleted by its ID. Agent Stream
/// surface IDs are any letters, digits, `-`, and `_` up to 128 characters,
/// not UUIDs, so an ID can't be told apart from a one-word name: in that
/// case a one-word name such as `Sales` is sent as an ID, and Agent Stream's
/// answer to that request is what the user sees. Any other reference is
/// refused, since only the list can turn a name into an ID: after a 403 with
/// a hint to pass the surface's ID, otherwise with the list's own error.
/// Errors from an Agent Stream answer keep its HTTP status, so `-o json`
/// prints it under `status`.
pub(super) async fn surface_id(
    client: &GatewayClient,
    reference: &str,
) -> Result<String> {
    if reference.is_empty() {
        bail!("a surface ID or name can't be empty");
    }
    let shown = tables::flatten_capped(reference);
    let listed = match client
        .request(Method::GET, SURFACES_PATH, None)
        .await
    {
        Ok(listed) => listed,
        Err(error) => {
            if check_id(reference).is_ok() {
                return Ok(reference.to_owned());
            }
            let error = error.context(format!("list surfaces to find '{shown}'"));
            if response_status(&error) == Some(StatusCode::FORBIDDEN) {
                return Err(status_error(
                    StatusCode::FORBIDDEN,
                    format!(
                        "{error:#}; if the token lacks `pipes.view`, the CLI can't look names up; pass the surface's \
                         ID instead"
                    ),
                ));
            }
            return Err(error);
        }
    };
    let Some(surfaces) = listed.as_array() else {
        if check_id(reference).is_ok() {
            return Ok(reference.to_owned());
        }
        bail!("Agent Stream's surface list is not a JSON array");
    };
    if surfaces
        .iter()
        .any(|surface| text(surface, "id") == Some(reference))
    {
        return Ok(reference.to_owned());
    }
    let mut named: Vec<&str> = Vec::new();
    for surface in surfaces
        .iter()
        .filter(|surface| text(surface, "name") == Some(reference))
    {
        let Some(id) = text(surface, "id") else {
            bail!(
                "Agent Stream listed a surface named '{shown}' without its id, so the CLI can't tell which one you \
                 mean; pass the surface's ID instead"
            );
        };
        if !named.contains(&id) {
            named.push(id);
        }
    }
    match named.as_slice() {
        [] => by_id_as_typed(client, reference, &shown).await,
        [id] => Ok((*id).to_owned()),
        _ => {
            let candidates = named
                .iter()
                .map(|id| format!("  {}  (name: {shown})", tables::flatten_capped(id)))
                .collect::<Vec<_>>()
                .join("\n");
            bail!("'{shown}' matches more than one surface; pass one of these ids instead:\n{candidates}")
        }
    }
}

/// `reference` as an ID, once Agent Stream has a surface with it: one the
/// list leaves out, such as a deleted surface. A reference with a leading or
/// trailing space gets a hint saying so in the not-found error.
async fn by_id_as_typed(
    client: &GatewayClient,
    reference: &str,
    shown: &str,
) -> Result<String> {
    let hint = if reference.trim() != reference {
        "; the reference starts or ends with a space, which may not be meant"
    } else {
        ""
    };
    let not_found = || {
        format!(
            "surface not found: no surface has the ID or name '{shown}'{hint}; run `fabric agent-stream surfaces \
             list` to see them"
        )
    };
    if check_id(reference).is_err() {
        bail!(not_found());
    }
    match client
        .request(Method::GET, &surface_path(reference)?, None)
        .await
    {
        Ok(_) => Ok(reference.to_owned()),
        Err(error) if response_status(&error) == Some(StatusCode::NOT_FOUND) => {
            Err(status_error(StatusCode::NOT_FOUND, not_found()))
        }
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
            "'Twin' matches more than one surface; pass one of these ids instead:\n  s-3  (name: Twin)\n  s-4  (name: Twin)"
        );
    }

    #[tokio::test]
    async fn an_unknown_name_points_to_surfaces_list_and_reads_nothing_more() {
        let (error, sent) = resolved(vec![LIST_ROUTE], "No such bot").await;

        assert_eq!(
            error
                .expect_err("unknown")
                .to_string(),
            "surface not found: no surface has the ID or name 'No such bot'; run `fabric agent-stream surfaces list` to \
             see them"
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

        let error = error.expect_err("unknown");
        assert_eq!(response_status(&error), Some(StatusCode::NOT_FOUND));
        assert_eq!(
            format!("{error:#}"),
            "surface not found: no surface has the ID or name 'nope-d2'; run `fabric agent-stream surfaces list` to see \
             them"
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

        let error = error.expect_err("names need the list");
        assert_eq!(response_status(&error), Some(StatusCode::FORBIDDEN));
        let error = format!("{error:#}");
        assert!(error.starts_with("list surfaces to find 'Support bot'"), "{error}");
        assert!(
            error.ends_with(
                "if the token lacks `pipes.view`, the CLI can't look names up; pass the surface's ID instead"
            ),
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

    #[tokio::test]
    async fn a_surface_the_list_has_twice_is_one_match() {
        let twice = r#"[{"id":"s-1","name":"Sales"},{"id":"s-1","name":"Sales"}]"#;

        let (id, _) = resolved(vec![(LIST, "HTTP/1.1 200 OK", twice)], "Sales").await;

        assert_eq!(id.expect("one surface"), "s-1");
    }

    #[tokio::test]
    async fn a_name_with_a_space_at_either_end_gets_a_hint() {
        let (error, _) = resolved(vec![LIST_ROUTE], "Support bot ").await;

        assert_eq!(
            error
                .expect_err("no such name")
                .to_string(),
            "surface not found: no surface has the ID or name 'Support bot '; the reference starts or ends with a \
             space, which may not be meant; run `fabric agent-stream surfaces list` to see them"
        );
    }

    #[tokio::test]
    async fn a_one_word_name_the_token_may_not_look_up_is_sent_as_an_id() {
        let (id, sent) = resolved(vec![(LIST, "HTTP/1.1 403 Forbidden", "")], "Sales").await;

        assert_eq!(id.expect("a one-word reference can be an ID"), "Sales");
        assert_eq!(sent, [LIST_LINE]);
    }

    #[tokio::test]
    async fn a_list_that_fails_still_takes_an_id() {
        let (id, sent) = resolved(vec![(LIST, "HTTP/1.1 500 Internal Server Error", "")], "s-broken").await;

        assert_eq!(id.expect("an id needs no list"), "s-broken");
        assert_eq!(sent, [LIST_LINE]);
    }

    #[tokio::test]
    async fn a_name_is_refused_with_the_list_error_and_its_status_when_the_list_fails() {
        let (error, _) = resolved(vec![(LIST, "HTTP/1.1 500 Internal Server Error", "")], "Support bot").await;

        let error = error.expect_err("names need the list");
        assert!(format!("{error:#}").starts_with("list surfaces to find 'Support bot'"), "{error:#}");
        assert_eq!(response_status(&error), Some(StatusCode::INTERNAL_SERVER_ERROR));
    }

    #[tokio::test]
    async fn a_list_that_is_not_an_array_still_takes_an_id() {
        let (id, _) = resolved(vec![(LIST, "HTTP/1.1 200 OK", "{}")], "s-1").await;

        assert_eq!(id.expect("an id needs no list"), "s-1");
    }

    #[tokio::test]
    async fn a_name_is_refused_when_the_list_is_not_an_array() {
        let (error, _) = resolved(vec![(LIST, "HTTP/1.1 200 OK", "{}")], "Support bot").await;

        assert_eq!(
            error
                .expect_err("not a list")
                .to_string(),
            "Agent Stream's surface list is not a JSON array"
        );
    }
}
