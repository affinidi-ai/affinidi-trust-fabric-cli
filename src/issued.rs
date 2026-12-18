//! The result block a create or rotate prints on standard error when its
//! answer carries a secret, such as an access token or an API key, so the
//! secret can go alone to standard output.

use crate::{product::Product, rfc3339::rfc3339_seconds, tables};

/// When what was made expires.
pub(crate) enum Expiry {
    /// The CLI picked the expiry, `days` from now, because none was given.
    ByDefault { at: String, days: u64 },
    /// The expiry the command sent or the answer gave.
    Set(String),
}

/// Where the secret goes on standard output.
#[derive(Clone, Copy)]
pub(crate) enum SecretTo {
    /// A terminal, where the secret shows on screen below the block.
    Terminal,
    /// A file or a pipe, such as `> token.txt` or `$(...)`.
    FileOrPipe,
}

impl SecretTo {
    /// Where standard output goes in this run.
    pub(crate) fn of_this_run() -> Self {
        if std::io::IsTerminal::is_terminal(&std::io::stdout()) {
            Self::Terminal
        } else {
            Self::FileOrPipe
        }
    }
}

/// What a create or rotate made on the `product`'s appliance: the `verb`
/// (`Created` or `Rotated`), the `kind`, and the `name` and `id` the answer or
/// the command gave, if any. Agent Stream labels the name and quotes the id,
/// as its confirmation lines do; Agent Gateway keeps its own form.
pub(crate) struct Issued<'a> {
    pub product: Product,
    pub verb: &'a str,
    pub kind: &'a str,
    pub name: Option<&'a str>,
    pub id: Option<&'a str>,
}

impl Issued<'_> {
    /// The first line of the block, such as `Created access token 'ci-read'`
    /// on Agent Gateway and `Created access token, name: 'ci-read'` on Agent
    /// Stream, or `Created access token` when there is no name.
    pub(crate) fn heading(&self) -> String {
        match (self.name, self.product) {
            (Some(name), Product::AgentGateway) => format!("{} {} '{}'", self.verb, self.kind, tables::flatten(name)),
            (Some(name), Product::AgentStream) => {
                format!("{} {}, name: '{}'", self.verb, self.kind, tables::flatten(name))
            }
            (None, _) => format!("{} {}", self.verb, self.kind),
        }
    }

    /// The heading with the id, such as
    /// `Created access token 'ci-read' (id: asat_abc123)` on Agent Gateway and
    /// `Created access token, name: 'ci-read', id: 'asat_abc123'` on Agent
    /// Stream, for an error that has to name what was made on one line.
    pub(crate) fn described(&self) -> String {
        match (self.id, self.product) {
            (Some(id), Product::AgentGateway) => format!("{} (id: {})", self.heading(), tables::flatten(id)),
            (Some(id), Product::AgentStream) => format!("{}, id: '{}'", self.heading(), tables::flatten(id)),
            (None, _) => self.heading(),
        }
    }

    /// The `  id:` row: the bare id on Agent Gateway, the quoted id on Agent
    /// Stream.
    fn id_row(
        &self,
        id: &str,
    ) -> String {
        match self.product {
            Product::AgentGateway => format!("  id: {}", tables::flatten(id)),
            Product::AgentStream => format!("  id: '{}'", tables::flatten(id)),
        }
    }

    /// The lines of the block: the heading, `  id:` when there is an id,
    /// `  expires:` when the expiry is known, with how far away it is from
    /// `now`, and `  secret:` saying where the secret went, `secret_to`, and
    /// that it is shown only this once.
    pub(crate) fn lines(
        &self,
        expiry: Option<&Expiry>,
        secret_to: SecretTo,
        now: u64,
    ) -> Vec<String> {
        let mut lines = vec![self.heading()];
        if let Some(id) = self.id {
            lines.push(self.id_row(id));
        }
        if let Some(expiry) = expiry {
            lines.push(format!("  expires: {}", expires(expiry, now)));
        }
        lines.push(
            match secret_to {
                SecretTo::Terminal => "  secret: printed below, shown only this once; store it securely now",
                SecretTo::FileOrPipe => {
                    "  secret: on standard output (your file or pipe), shown only this once; keep it safe"
                }
            }
            .to_owned(),
        );
        lines
    }
}

/// The text after `expires:`: the time, and how far away it is from `now`
/// to the nearest day, or `less than a day`, with a hint when the CLI picked
/// it. A time that can't be read, or has passed, is shown alone.
fn expires(
    expiry: &Expiry,
    now: u64,
) -> String {
    match expiry {
        Expiry::ByDefault { at, days } => {
            format!("{}, in {days} days by default; --expires-at sets another", tables::flatten(at))
        }
        Expiry::Set(at) => {
            let shown = tables::flatten(at);
            match rfc3339_seconds(at).and_then(|moment| moment.checked_sub(now)) {
                Some(0) | None => shown,
                Some(seconds) if seconds < 86_400 => format!("{shown}, in less than a day"),
                Some(seconds) => match (seconds + 43_200) / 86_400 {
                    1 => format!("{shown}, in 1 day"),
                    days => format!("{shown}, in {days} days"),
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CREATED: Issued<'static> = Issued {
        product: Product::AgentGateway,
        verb: "Created",
        kind: "access token",
        name: Some("ci-read"),
        id: Some("asat_abc123"),
    };

    /// 2026-12-08T00:00:00Z.
    const NOW: u64 = 1_796_688_000;
    const ON_SCREEN: &str = "  secret: printed below, shown only this once; store it securely now";
    const TO_FILE: &str = "  secret: on standard output (your file or pipe), shown only this once; keep it safe";

    #[test]
    fn the_block_names_what_was_made_then_labels_its_id_and_where_the_secret_went() {
        assert_eq!(
            CREATED.lines(None, SecretTo::Terminal, NOW),
            ["Created access token 'ci-read'", "  id: asat_abc123", ON_SCREEN]
        );
        assert_eq!(
            CREATED.lines(None, SecretTo::FileOrPipe, NOW),
            ["Created access token 'ci-read'", "  id: asat_abc123", TO_FILE]
        );
        assert_eq!(CREATED.described(), "Created access token 'ci-read' (id: asat_abc123)");
    }

    #[test]
    fn a_default_expiry_gets_the_hint_and_a_given_one_says_how_far_away_it_is() {
        let default = Expiry::ByDefault {
            at: "2027-03-08T00:00:00Z".to_owned(),
            days: 90,
        };
        let given = Expiry::Set("2027-01-31T00:00:00Z".to_owned());

        assert_eq!(
            CREATED.lines(Some(&default), SecretTo::Terminal, NOW)[2],
            "  expires: 2027-03-08T00:00:00Z, in 90 days by default; --expires-at sets another"
        );
        assert_eq!(
            CREATED.lines(Some(&given), SecretTo::Terminal, NOW)[2],
            "  expires: 2027-01-31T00:00:00Z, in 54 days"
        );
    }

    #[test]
    fn an_expiry_near_past_or_unreadable_is_shown_plainly() {
        for (at, shown) in [
            ("2026-12-09T00:00:00Z", "2026-12-09T00:00:00Z, in 1 day"),
            ("2026-12-09T18:00:00Z", "2026-12-09T18:00:00Z, in 2 days"),
            ("2026-12-09T11:00:00Z", "2026-12-09T11:00:00Z, in 1 day"),
            ("2026-12-08T06:00:00Z", "2026-12-08T06:00:00Z, in less than a day"),
            ("2026-12-01T00:00:00Z", "2026-12-01T00:00:00Z"),
            ("next week", "next week"),
        ] {
            assert_eq!(expires(&Expiry::Set(at.to_owned()), NOW), shown);
        }
    }

    #[test]
    fn a_missing_name_leaves_the_heading_bare_and_keeps_the_labelled_id() {
        let unnamed = Issued { name: None, ..CREATED };

        assert_eq!(
            unnamed.lines(None, SecretTo::Terminal, NOW),
            ["Created access token", "  id: asat_abc123", ON_SCREEN]
        );
        assert_eq!(unnamed.described(), "Created access token (id: asat_abc123)");
    }

    #[test]
    fn a_name_with_a_line_break_stays_on_one_line() {
        let named = Issued {
            name: Some("ci\nread"),
            ..CREATED
        };

        assert_eq!(named.heading(), "Created access token 'ci read'");
    }

    #[test]
    fn agent_stream_labels_the_name_and_quotes_the_id() {
        let stream = Issued {
            product: Product::AgentStream,
            ..CREATED
        };
        let unnamed = Issued { name: None, ..stream };

        assert_eq!(
            stream.lines(None, SecretTo::Terminal, NOW),
            ["Created access token, name: 'ci-read'", "  id: 'asat_abc123'", ON_SCREEN]
        );
        assert_eq!(stream.described(), "Created access token, name: 'ci-read', id: 'asat_abc123'");
        assert_eq!(
            unnamed.lines(None, SecretTo::Terminal, NOW),
            ["Created access token", "  id: 'asat_abc123'", ON_SCREEN]
        );
        assert_eq!(unnamed.described(), "Created access token, id: 'asat_abc123'");
    }
}
