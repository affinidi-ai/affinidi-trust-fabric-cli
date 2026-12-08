//! How a failed command reports its error on standard error: an `error:` line
//! in table output, and one JSON object with `--output json`, so a script
//! reading JSON can read the failure the same way.

use serde_json::{Map, Value, json};

use crate::{client::response_status, commands::Output};

/// The text printed on standard error for `error` in `output`: `error:` and
/// the message for table output, or, for JSON output, one line holding an
/// object with the message under `error` and, when the error came from an
/// HTTP answer, its code under `status`.
pub fn error_text(
    error: &anyhow::Error,
    output: Output,
) -> String {
    let message = format!("{error:#}");
    match output {
        Output::Table => format!("error: {message}"),
        Output::Json => {
            let mut fields = Map::new();
            fields.insert("error".to_owned(), Value::String(message));
            if let Some(status) = response_status(error) {
                fields.insert("status".to_owned(), json!(status.as_u16()));
            }
            Value::Object(fields).to_string()
        }
    }
}

#[cfg(test)]
mod tests {
    use anyhow::{Context, anyhow};
    use reqwest::StatusCode;

    use super::*;

    #[test]
    fn table_output_keeps_the_error_line_with_its_causes() {
        let error = Err::<(), _>(anyhow!("connection refused"))
            .context("list surfaces")
            .unwrap_err();

        assert_eq!(error_text(&error, Output::Table), "error: list surfaces: connection refused");
    }

    #[test]
    fn json_output_prints_one_object_with_the_message() {
        let error = Err::<(), _>(anyhow!("connection refused"))
            .context("list surfaces")
            .unwrap_err();

        assert_eq!(error_text(&error, Output::Json), r#"{"error":"list surfaces: connection refused"}"#);
    }

    #[test]
    fn json_output_adds_the_status_of_an_http_answer() {
        let error = crate::client::gateway_error(StatusCode::NOT_FOUND, br#"{"error":"Pipe not found"}"#, &[]);

        let printed: Value = serde_json::from_str(&error_text(&error, Output::Json)).expect("one JSON object");

        assert_eq!(printed["status"], 404);
        assert_eq!(printed["error"], format!("{error:#}"));
        assert!(!error_text(&error, Output::Json).contains('\n'));
    }
}
