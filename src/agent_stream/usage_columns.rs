//! The budget and token columns of `teams list` and `members list`: the spend
//! and tokens of the period Agent Stream checks the limits over (the calendar
//! month for a team, the member's budget period for a member) against each
//! record's monthly limits, as the dashboard's Teams and Members pages show
//! them (`www/default/src/pages/TeamsListPage.tsx` and `MembersPage.tsx`,
//! drawn by `components/usage/CapUsageBar.tsx`). The CLI reads them from each
//! record's own `/usage` route, which needs the same permission as the list.

use std::collections::HashMap;

use reqwest::{Method, StatusCode};
use serde_json::{Map, Value};
use tokio::task::JoinSet;

use super::records::{Kind, text_field};
use crate::{
    client::{GatewayClient, response_status, sanitize_for_terminal},
    tables,
};

/// What a cell shows for a limit that is unset or 0, the dashboard's words.
const NO_LIMIT: &str = "no limit";

/// The `(id, record path)` of each of `records` whose id Agent Stream would
/// accept in a path; a record with no usable id gets no usage read.
pub(super) fn usage_records(
    kind: Kind,
    records: &[Value],
) -> Vec<(String, String)> {
    records
        .iter()
        .filter_map(|record| {
            let id = text_field(record, "id");
            Some((id.to_owned(), kind.record_path(id).ok()?))
        })
        .collect()
}

/// The usage of each record, by id, read from `{record}/usage` for each
/// `(id, record)` in `records`, all at once. A record whose usage can't be
/// read is left out, and the note for standard error says how many of how
/// many were left out and why the first one failed, for example the
/// permission a 403 points to.
pub(super) async fn usage_by_id(
    client: &GatewayClient,
    records: Vec<(String, String)>,
    noun: &str,
    permission: &str,
) -> (HashMap<String, Value>, Option<String>) {
    let total = records.len();
    let mut reads = JoinSet::new();
    for (id, record) in records {
        let client = client.clone();
        let route = format!("{record}/usage");
        reads.spawn(async move {
            let usage = client
                .request(Method::GET, &route, None)
                .await;
            (id, usage)
        });
    }
    let mut found = HashMap::new();
    let mut failed = 0;
    let mut first_reason = None;
    while let Some(read) = reads.join_next().await {
        let Ok((id, usage)) = read else {
            failed += 1;
            continue;
        };
        match usage {
            Ok(usage) if usage.is_object() => {
                found.insert(id, usage);
            }
            Ok(_) => {
                failed += 1;
                first_reason.get_or_insert_with(|| "the answer is not a usage report".to_owned());
            }
            Err(error) => {
                failed += 1;
                first_reason.get_or_insert_with(|| match response_status(&error) {
                    Some(StatusCode::FORBIDDEN) => format!("reading it needs the `{permission}` permission"),
                    Some(status) => format!("Agent Stream answered {status}"),
                    None => sanitize_for_terminal(&format!("{error:#}")),
                });
            }
        }
    }
    let note = (failed > 0).then(|| {
        format!(
            "note: the budget and token columns show - for {failed} of the {total} {noun}, because their usage \
             could not be read: {}",
            first_reason.unwrap_or_else(|| "the read stopped".to_owned())
        )
    });
    (found, note)
}

/// Adds `budget` and `tokens` cells to `row` from `usage`, or `-` for both
/// when there is no usage report for the record.
pub(super) fn add_usage_cells(
    row: &mut Map<String, Value>,
    usage: Option<&Value>,
) {
    let (budget, tokens) =
        usage.map_or_else(|| ("-".to_owned(), "-".to_owned()), |usage| (budget_cell(usage), tokens_cell(usage)));
    row.insert("budget".to_owned(), Value::String(budget));
    row.insert("tokens".to_owned(), Value::String(tokens));
}

/// The spend in the current period (the calendar month for a team, the
/// budget period for a member) against the monthly budget, such as
/// `$1.20 / $50.00`, or `$1.20 / no limit` when there is no budget.
fn budget_cell(usage: &Value) -> String {
    let limit = usage
        .get("monthly_budget_usd")
        .and_then(Value::as_f64)
        .filter(|cap| *cap > 0.0)
        .map_or_else(|| NO_LIMIT.to_owned(), |cap| tables::dollars(Some(&Value::from(cap))));
    format!(
        "{} / {limit}",
        tables::dollars(Some(
            usage
                .get("total_cost")
                .unwrap_or(&Value::from(0))
        ))
    )
}

/// The tokens in the current period against the monthly token cap, such as
/// `1200 / 10000`, or `1200 / no limit` when there is no cap.
fn tokens_cell(usage: &Value) -> String {
    let used = usage
        .get("total_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let limit = usage
        .get("monthly_token_cap")
        .and_then(Value::as_u64)
        .filter(|cap| *cap > 0)
        .map_or_else(|| NO_LIMIT.to_owned(), |cap| cap.to_string());
    format!("{used} / {limit}")
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn the_cells_show_the_use_against_the_limit_or_no_limit() {
        let capped =
            json!({"total_cost": 1.2, "total_tokens": 1200, "monthly_budget_usd": 50.0, "monthly_token_cap": 10000});
        let open = json!({"total_cost": 0.0, "total_tokens": 0, "monthly_budget_usd": 0, "monthly_token_cap": null});

        assert_eq!(
            (budget_cell(&capped), tokens_cell(&capped)),
            ("$1.20 / $50.00".to_owned(), "1200 / 10000".to_owned())
        );
        assert_eq!(
            (budget_cell(&open), tokens_cell(&open)),
            ("$0.00 / no limit".to_owned(), "0 / no limit".to_owned())
        );
    }

    #[test]
    fn a_record_without_a_usage_report_shows_a_dash_in_both_cells() {
        let mut row = Map::new();

        add_usage_cells(&mut row, None);

        assert_eq!(Value::Object(row), json!({"budget": "-", "tokens": "-"}));
    }
}
