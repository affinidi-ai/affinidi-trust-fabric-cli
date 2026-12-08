//! Checks on the `--expires-at` value of `tokens create`, shared by Agent
//! Gateway and Agent Stream.

/// Parses `--expires-at`. A date with no time, such as `2027-01-31`, is
/// refused with both full forms of that date, because the CLI should not pick
/// a time of day for a credential. Any other value is passed on as typed, for
/// the appliance to check.
pub fn expires_at(value: &str) -> Result<String, String> {
    if is_date_only(value) {
        return Err(format!(
            "a date alone does not say when the token stops working; pass {value}T00:00:00Z for the start of that \
             day or {value}T23:59:59Z for its end (both UTC)"
        ));
    }
    Ok(value.to_owned())
}

/// Whether `value` is a calendar date shaped `YYYY-MM-DD` with nothing after
/// it.
fn is_date_only(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 10
        && bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| match index {
                4 | 7 => *byte == b'-',
                _ => byte.is_ascii_digit(),
            })
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn a_full_timestamp_or_any_other_value_is_passed_on_as_typed() {
        for value in ["2027-01-31T00:00:00Z", "2027-01-31T08:00:00+08:00", "next week", "2027-1-31"] {
            assert_eq!(expires_at(value).as_deref(), Ok(value));
        }
    }
}
