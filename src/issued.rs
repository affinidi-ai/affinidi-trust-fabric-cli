//! The result block a create or rotate prints on standard error when its
//! answer carries a secret, such as an access token or an API key, so the
//! secret can go alone to standard output.

use crate::tables;

/// What a create or rotate made: the `verb` (`Created` or `Rotated`), the
/// `kind`, and the `name` and `id` the answer or the command gave, if any.
pub(crate) struct Issued<'a> {
    pub verb: &'a str,
    pub kind: &'a str,
    pub name: Option<&'a str>,
    pub id: Option<&'a str>,
}

impl Issued<'_> {
    /// The first line of the block, such as `Created access token 'ci-read'`,
    /// or `Created access token` when there is no name.
    pub(crate) fn heading(&self) -> String {
        match self.name {
            Some(name) => format!("{} {} '{}'", self.verb, self.kind, tables::flatten(name)),
            None => format!("{} {}", self.verb, self.kind),
        }
    }

    /// The heading with the id in brackets, such as
    /// `Created access token 'ci-read' (id: asat_abc123)`, for an error that
    /// has to name what was made on one line.
    pub(crate) fn described(&self) -> String {
        match self.id {
            Some(id) => format!("{} (id: {})", self.heading(), tables::flatten(id)),
            None => self.heading(),
        }
    }

    /// The lines of the block: the heading, then `  id:` when there is an id.
    pub(crate) fn lines(&self) -> Vec<String> {
        let mut lines = vec![self.heading()];
        if let Some(id) = self.id {
            lines.push(format!("  id: {}", tables::flatten(id)));
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CREATED: Issued<'static> = Issued {
        verb: "Created",
        kind: "access token",
        name: Some("ci-read"),
        id: Some("asat_abc123"),
    };

    #[test]
    fn the_block_names_what_was_made_then_labels_its_id() {
        assert_eq!(CREATED.lines(), ["Created access token 'ci-read'", "  id: asat_abc123"]);
        assert_eq!(CREATED.described(), "Created access token 'ci-read' (id: asat_abc123)");
    }

    #[test]
    fn a_missing_name_leaves_the_heading_bare_and_keeps_the_labelled_id() {
        let unnamed = Issued { name: None, ..CREATED };

        assert_eq!(unnamed.lines(), ["Created access token", "  id: asat_abc123"]);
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
}
