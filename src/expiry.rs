//! Checks on the `--expires-at` value of `tokens create`, shared by Agent
//! Gateway and Agent Stream.

use crate::rfc3339::rfc3339_seconds;

/// Parses `--expires-at`: a full RFC 3339 time, with its offset, that
/// [`rfc3339_seconds`] can read. A real calendar date with no time, such as
/// `2027-01-31`, is refused with the start and the end of that day, because
/// the CLI should not pick a time of day for a credential. Anything else is
/// refused with both full forms of a time, so the appliance never gets a value
/// it can't read.
pub fn expires_at(value: &str) -> Result<String, String> {
    if rfc3339_seconds(value).is_some() {
        return Ok(value.to_owned());
    }
    if is_calendar_date(value) {
        return Err(format!(
            "a date alone does not say when the token stops working; pass {value}T00:00:00Z for the start of that \
             day or {value}T23:59:59Z for its end (both UTC)"
        ));
    }
    Err("pass a full time with its offset, such as 2027-01-31T00:00:00Z for UTC or 2027-01-31T08:00:00+08:00"
        .to_owned())
}

/// Whether `value` is a real calendar date shaped `YYYY-MM-DD` with nothing
/// after it.
fn is_calendar_date(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 10
        && bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| match index {
                4 | 7 => *byte == b'-',
                _ => byte.is_ascii_digit(),
            })
        && rfc3339_seconds(&format!("{value}T00:00:00Z")).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOT_A_TIME: &str =
        "pass a full time with its offset, such as 2027-01-31T00:00:00Z for UTC or 2027-01-31T08:00:00+08:00";

    #[test]
    fn a_date_alone_is_refused_with_the_start_and_the_end_of_that_day() {
        let error = expires_at("2027-01-31").expect_err("a date alone");

        assert_eq!(
            error,
            "a date alone does not say when the token stops working; pass 2027-01-31T00:00:00Z for the start of \
             that day or 2027-01-31T23:59:59Z for its end (both UTC)"
        );
    }

    #[test]
    fn a_full_time_with_an_offset_is_passed_on_as_typed() {
        for value in ["2027-01-31T00:00:00Z", "2027-01-31T08:00:00+08:00", "2027-01-31T00:00:00.5Z"] {
            assert_eq!(expires_at(value).as_deref(), Ok(value));
        }
    }

    #[test]
    fn anything_else_is_refused_with_both_full_forms() {
        for value in ["2027-13-45", "2027-02-30", "2027-01-31T00:00:00", "next week", "2027-1-31", ""] {
            assert_eq!(expires_at(value), Err(NOT_A_TIME.to_owned()), "{value}");
        }
    }
}
