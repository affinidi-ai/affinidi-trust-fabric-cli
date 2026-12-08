//! The moments and durations the `governance` and `drift` commands take on
//! the command line: `--since`, `--until`, and `--window`.

use anyhow::{Result, bail};

use crate::{
    rfc3339::{days_in_month, rfc3339_seconds},
    tables::flatten,
};

/// Seconds in each unit a duration such as `24h` can be written in.
const UNITS: &[(char, u64)] = &[('s', 1), ('m', 60), ('h', 3_600), ('d', 86_400), ('w', 604_800)];

/// The help shared by every flag that takes a moment.
const MOMENT_FORMS: &str = "an RFC 3339 time (2026-11-20T09:00:00Z), unix seconds (not an 8-digit date such as \
                                20261120), or a duration before now (30m, 24h, 7d)";

/// Reads a moment typed on the command line as unix seconds: an RFC 3339
/// time, a count of unix seconds, or a duration (see [`parse_duration`])
/// counted back from `now`. Eight digits that make a date, such as
/// `20261120`, are refused rather than read as seconds in 1970, since they
/// are far more likely a date written without dashes. `flag` names the
/// option in the error.
pub fn parse_moment(
    flag: &str,
    text: &str,
    now: u64,
) -> Result<u64> {
    let text = text.trim();
    if !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_digit())
    {
        if is_compact_date(text) {
            bail!(
                "{flag} '{}' looks like a date; write it as an RFC 3339 time, such as {}-{}-{}T00:00:00Z",
                flatten(text),
                &text[..4],
                &text[4..6],
                &text[6..]
            );
        }
        return text
            .parse()
            .map_err(|_| moment_error(flag, text));
    }
    if let Some(seconds) = duration_seconds(text) {
        return now
            .checked_sub(seconds)
            .ok_or_else(|| moment_error(flag, text));
    }
    rfc3339_seconds(text).ok_or_else(|| moment_error(flag, text))
}

/// Whether `digits` are eight digits that make a date as `YYYYMMDD`, from
/// 1970 on.
fn is_compact_date(digits: &str) -> bool {
    if digits.len() != 8 {
        return false;
    }
    let number = |range: std::ops::Range<usize>| {
        digits[range]
            .parse::<i64>()
            .unwrap_or(0)
    };
    let (year, month, day) = (number(0..4), number(4..6), number(6..8));
    year >= 1970 && (1..=12).contains(&month) && day >= 1 && day <= days_in_month(year, month)
}

/// Reads a duration such as `90s`, `30m`, `24h`, `7d` or `2w` as seconds.
/// `flag` names the option in the error.
pub fn parse_duration(
    flag: &str,
    text: &str,
) -> Result<u64> {
    let text = text.trim();
    match duration_seconds(text) {
        Some(seconds) if seconds > 0 => Ok(seconds),
        _ => bail!(
            "{flag} '{}' is not a duration; write a number and a unit: s, m, h, d or w (for example 24h)",
            flatten(text)
        ),
    }
}

fn moment_error(
    flag: &str,
    text: &str,
) -> anyhow::Error {
    anyhow::anyhow!("{flag} '{}' is not {MOMENT_FORMS}", flatten(text))
}

/// A whole number followed by one unit letter, as seconds.
fn duration_seconds(text: &str) -> Option<u64> {
    let unit = text.chars().last()?;
    let (_, scale) = UNITS
        .iter()
        .find(|(letter, _)| *letter == unit.to_ascii_lowercase())?;
    let count = &text[..text.len() - unit.len_utf8()];
    if count.is_empty()
        || !count
            .chars()
            .all(|c| c.is_ascii_digit())
    {
        return None;
    }
    count
        .parse::<u64>()
        .ok()?
        .checked_mul(*scale)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_764_000_000;

    #[test]
    fn test_parse_moment_reads_rfc3339_times() {
        let cases = [
            ("1970-01-01T00:00:00Z", 0),
            ("2000-02-29T00:00:00Z", 951_782_400),
            ("2023-11-14T22:13:20Z", 1_700_000_000),
            ("2023-11-14T22:13:20.123456Z", 1_700_000_000),
            ("2023-11-15T06:13:20+08:00", 1_700_000_000),
            ("2023-11-14T17:13:20-05:00", 1_700_000_000),
            ("2099-12-31T23:59:59Z", 4_102_444_799),
        ];
        for (text, expected) in cases {
            assert_eq!(parse_moment("--since", text, NOW).expect(text), expected, "{text}");
        }
    }

    #[test]
    fn test_parse_moment_reads_unix_seconds_and_durations() {
        assert_eq!(parse_moment("--since", "1700000000", NOW).expect("unix"), 1_700_000_000);
        assert_eq!(parse_moment("--since", "24h", NOW).expect("24h"), NOW - 86_400);
        assert_eq!(parse_moment("--since", "7d", NOW).expect("7d"), NOW - 7 * 86_400);
        assert_eq!(parse_moment("--since", "30m", NOW).expect("30m"), NOW - 1_800);
        assert_eq!(parse_moment("--since", "0s", NOW).expect("0s"), NOW);
        assert_eq!(parse_moment("--since", "0", NOW).expect("0"), 0);
        assert_eq!(parse_moment("--since", "19691231", NOW).expect("not a date from 1970 on"), 19_691_231);
        assert_eq!(parse_moment("--since", "20261320", NOW).expect("no month 13"), 20_261_320);
    }

    #[test]
    fn test_parse_moment_refuses_a_date_written_without_dashes() {
        let error = parse_moment("--since", "20261120", NOW).expect_err("a date");
        assert_eq!(
            error.to_string(),
            "--since '20261120' looks like a date; write it as an RFC 3339 time, such as 2026-11-20T00:00:00Z"
        );
    }

    #[test]
    fn test_parse_moment_refuses_anything_else() {
        for text in [
            "",
            "yesterday",
            "h",
            "-1h",
            "1.5h",
            "2023-02-30T00:00:00Z",
            "2023-11-14T25:00:00Z",
            "2023-11-14T22:13:20",
            "2023-11-14T22:13:20+0800",
            "2023-11-14T22:13:20+-1:00",
            "2023-11-14T22:13:20+0-:00",
            "2023-11-14T22:13:20+01:-1",
            "2023-11-14",
            "1969-12-31T23:59:59Z",
            "99999999999999999999",
            "99999999999999999w",
        ] {
            let error = parse_moment("--since", text, NOW).expect_err(text);
            assert!(
                error
                    .to_string()
                    .starts_with("--since '"),
                "{text}: {error}"
            );
        }
    }

    #[test]
    fn test_parse_duration_reads_units_and_refuses_moments() {
        assert_eq!(parse_duration("--window", "90s").expect("90s"), 90);
        assert_eq!(parse_duration("--window", "7d").expect("7d"), 604_800);
        assert_eq!(parse_duration("--window", "2w").expect("2w"), 1_209_600);
        for text in ["0h", "1700000000", "2023-11-14T22:13:20Z", "d", "7 d"] {
            let error = parse_duration("--window", text).expect_err(text);
            assert!(
                error
                    .to_string()
                    .contains("is not a duration"),
                "{text}: {error}"
            );
        }
    }

    #[test]
    fn test_parse_moment_flattens_control_characters_in_errors() {
        let error = parse_moment("--until", "\u{1b}[31mred", NOW).expect_err("escape");
        assert!(
            !error
                .to_string()
                .contains('\u{1b}'),
            "{error}"
        );
    }
}
