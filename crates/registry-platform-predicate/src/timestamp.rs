// SPDX-License-Identifier: Apache-2.0
//! PostgreSQL microsecond-precision RFC 3339 timestamp parsing and comparison.
//!
//! Mirrors PostgreSQL's `timestamptz` input rounding (`rint(strtod(fraction) * 1e6)`),
//! leap-second handling (`:60` becomes the start of the next minute), and the two
//! boundary renderings (`0001-... BC` and `10000-01-01T...`).

use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

/// Parse an RFC 3339 timestamp (or PostgreSQL BC/10000 boundary string) into
/// microseconds since the Unix epoch.
pub fn parse_timestamp_micros(value: &str) -> Option<i128> {
    let (normalized, day_offset) = if let Some(bc) = value.strip_suffix(" BC") {
        let rest = bc.strip_prefix("0001-")?;
        (format!("0000-{rest}"), 0i128)
    } else if let Some(rest) = value.strip_prefix("10000-01-01T") {
        (format!("9999-12-31T{rest}"), 1i128)
    } else {
        (value.to_owned(), 0i128)
    };
    let parsed = OffsetDateTime::parse(&normalized, &Rfc3339).ok()?;
    // RFC 3339 fixes date and time digits, so seconds are bytes 17..19 and any
    // fractional second starts at byte 19.
    let leap_second = normalized.get(17..19) == Some("60");
    let micros = match normalized.get(19..)?.strip_prefix('.') {
        Some(rest) => {
            let digits = rest
                .find(|c: char| !c.is_ascii_digit())
                .map_or(rest, |end| &rest[..end]);
            let fraction = format!("0.{digits}").parse::<f64>().ok()?;
            (fraction * 1_000_000.0).round_ties_even() as i128
        }
        None => 0,
    };
    let secs = i128::from(parsed.unix_timestamp()) + i128::from(leap_second) + day_offset * 86_400;
    Some(secs * 1_000_000 + micros)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_at_microsecond_precision_and_offsets() {
        let utc = parse_timestamp_micros("2026-05-01T12:00:00Z").unwrap();
        let offset = parse_timestamp_micros("2026-05-01T14:00:00+02:00").unwrap();
        assert_eq!(utc, offset);

        let a = parse_timestamp_micros("2026-05-01T12:00:00.1234561Z").unwrap();
        let b = parse_timestamp_micros("2026-05-01T12:00:00.1234564Z").unwrap();
        assert_eq!(a, b);

        let c = parse_timestamp_micros("2026-05-01T12:00:00.1234566Z").unwrap();
        assert_eq!(c, a + 1);
    }

    #[test]
    fn handles_leap_second_and_pg_boundaries() {
        let leap = parse_timestamp_micros("2016-12-31T23:59:60Z").unwrap();
        let next = parse_timestamp_micros("2017-01-01T00:00:00Z").unwrap();
        assert_eq!(leap, next);

        assert!(parse_timestamp_micros("0001-12-31T23:59:59Z BC").is_some());
        assert!(parse_timestamp_micros("10000-01-01T00:00:00Z").is_some());
        assert!(parse_timestamp_micros("not-a-timestamp").is_none());
    }
}
