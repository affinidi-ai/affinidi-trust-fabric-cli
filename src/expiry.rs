//! Checks on the `--expires-at` value of `tokens create`, shared by Agent
//! Gateway and Agent Stream.

use crate::rfc3339::rfc3339_seconds;

/// Parses `--expires-at`: a full RFC 3339 time, with its offset, that
/// [`rfc3339_seconds`] can read. A real calendar date with no time, such as
/// `2027-01-31`, is refused with the start and the end of that day, because
/// the CLI should not pick a time of day for a credential. A real time or date
/// before 1970, which [`rfc3339_seconds`] can't read, is refused as already
/// past. Anything else is refused with both full forms of a time, so the
/// appliance never gets a value it can't read.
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
    if is_before_1970(value) {
        return Err(
            "that is before 1970, so the token would already have stopped working; pass a time in the future, \
             such as 2027-01-31T00:00:00Z"
                .to_owned(),
        );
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

/// Whether `value`, which [`expires_at`] calls only after [`rfc3339_seconds`]
/// and [`is_calendar_date`] refused it, is a real full time or calendar date
/// before 1970. Its year is moved 2000 years on, a multiple of 400 that keeps
/// every leap day, so the shifted value reads only if the one typed is real.
/// A readable 1970 value also returns true, which is why the order matters.
fn is_before_1970(value: &str) -> bool {
    let Some(year) = value
        .get(..4)
        .filter(|year| {
            year.bytes()
                .all(|byte| byte.is_ascii_digit())
        })
        .and_then(|year| year.parse::<u16>().ok())
    else {
        return false;
    };
    if year > 1970 {
        return false;
    }
    let shifted = format!("{}{}", year + 2000, &value[4..]);
    rfc3339_seconds(&shifted).is_some() || is_calendar_date(&shifted)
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
    fn a_time_or_date_before_1970_is_refused_as_already_past() {
        for value in ["1969-12-31T00:00:00Z", "1970-01-01T00:30:00+01:00", "1969-12-31", "1968-02-29", "0001-01-01"] {
            assert_eq!(
                expires_at(value),
                Err("that is before 1970, so the token would already have stopped working; pass a time in the \
                     future, such as 2027-01-31T00:00:00Z"
                    .to_owned()),
                "{value}"
            );
        }
    }

    #[test]
    fn anything_else_is_refused_with_both_full_forms() {
        for value in [
            "2027-13-45",
            "2027-02-30",
            "2027-01-31T00:00:00",
            "next week",
            "2027-1-31",
            "",
            "1969-02-29",
            "1969-12-31T00:00:00",
        ] {
            assert_eq!(expires_at(value), Err(NOT_A_TIME.to_owned()), "{value}");
        }
    }
}
