//! The one line every create, update, delete, revoke, rotate or deactivate
//! prints in table mode. Agent Gateway keeps its `Deleted issuer 'i-1'` form,
//! and Agent Stream labels the id, `Deleted secret, id: 'd2-gemini'`, so a
//! reader can match it to the id the Agent Stream dashboard shows. The id may
//! be what the user typed, so it is cleaned with [`tables::flatten`] and
//! never cut. `--output json` never prints these lines.

use crate::{product::Product, tables};

/// Agent Gateway's line, such as `Deleted issuer 'i-1'`.
pub(crate) fn confirmation_line(
    verb: &str,
    kind: &str,
    id: &str,
) -> String {
    format!("{verb} {kind} '{}'", tables::flatten(id))
}

/// Agent Stream's line, such as `Deleted secret, id: 'd2-gemini'`. Every
/// Agent Stream confirmation goes through this function.
pub(crate) fn stream_confirmation_line(
    verb: &str,
    kind: &str,
    id: &str,
) -> String {
    format!("{verb} {kind}, id: '{}'", tables::flatten(id))
}

/// The line for the appliance the command ran against, for code that both
/// products share.
pub(crate) fn product_confirmation_line(
    product: Product,
    verb: &str,
    kind: &str,
    id: &str,
) -> String {
    match product {
        Product::AgentGateway => confirmation_line(verb, kind, id),
        Product::AgentStream => stream_confirmation_line(verb, kind, id),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_gateway_keeps_the_bare_quoted_id() {
        assert_eq!(confirmation_line("Deleted", "issuer", "i-1"), "Deleted issuer 'i-1'");
        assert_eq!(
            product_confirmation_line(Product::AgentGateway, "Deleted", "issuer", "i-1"),
            "Deleted issuer 'i-1'"
        );
    }

    #[test]
    fn agent_stream_labels_the_id() {
        assert_eq!(stream_confirmation_line("Created", "secret", "d2-gemini"), "Created secret, id: 'd2-gemini'");
        assert_eq!(
            product_confirmation_line(Product::AgentStream, "Revoked", "access token", "asat_1"),
            "Revoked access token, id: 'asat_1'"
        );
    }

    #[test]
    fn a_typed_id_stays_on_one_line_and_is_never_cut() {
        let long = "x".repeat(200);

        assert_eq!(stream_confirmation_line("Deleted", "team", "a\nb\tc"), "Deleted team, id: 'a b c'");
        assert_eq!(stream_confirmation_line("Deleted", "team", &long), format!("Deleted team, id: '{long}'"));
    }
}
