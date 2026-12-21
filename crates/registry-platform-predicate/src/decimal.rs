// SPDX-License-Identifier: Apache-2.0
//! Exact arbitrary-precision decimal parsing, normalization, and comparison.
//!
//! Decimals are authored and transmitted as base-10 strings without exponents
//! (for example `"0"`, `"-12.50"`). Equality and ordering compare numeric
//! value, so `"1.0"` equals `"1.00"` and `"-0.0"` equals `"0"`.

use std::cmp::Ordering;
use std::fmt;

/// A validated, canonicalized decimal value supporting exact equality and order.
#[derive(Clone, Debug)]
pub struct DecimalValue {
    /// Whether the number is strictly negative (`-0` normalizes to `false`).
    negative: bool,
    /// Significant integer digits with leading zeros stripped; empty means `0`.
    int_digits: String,
    /// Fractional digits with trailing zeros stripped; empty means no fraction.
    frac_digits: String,
}

impl DecimalValue {
    /// Parse a strict decimal string matching `^-?(0|[1-9][0-9]*)(\.[0-9]+)?$`.
    pub fn parse(raw: &str) -> Option<Self> {
        if raw.is_empty() {
            return None;
        }
        let (negative_flag, rest) = match raw.strip_prefix('-') {
            Some(stripped) => (true, stripped),
            None => (false, raw),
        };
        if rest.is_empty() {
            return None;
        }
        let (int_part, frac_part) = match rest.split_once('.') {
            Some((i, f)) => {
                if f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                (i, f)
            }
            None => (rest, ""),
        };
        if int_part.is_empty() || !int_part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        // Reject leading zeros on multi-digit integer parts (e.g. "01", "00").
        if int_part.len() > 1 && int_part.starts_with('0') {
            return None;
        }
        let int_digits = int_part.trim_start_matches('0').to_owned();
        let frac_digits = frac_part.trim_end_matches('0').to_owned();
        let is_zero = int_digits.is_empty() && frac_digits.is_empty();
        Some(Self {
            negative: negative_flag && !is_zero,
            int_digits,
            frac_digits,
        })
    }

    /// Return the canonical string representation (`"-0.0"` -> `"0"`, `"1.50"` -> `"1.5"`).
    pub fn canonical_string(&self) -> String {
        if self.int_digits.is_empty() && self.frac_digits.is_empty() {
            return "0".to_owned();
        }
        let mut out = String::new();
        if self.negative {
            out.push('-');
        }
        if self.int_digits.is_empty() {
            out.push('0');
        } else {
            out.push_str(&self.int_digits);
        }
        if !self.frac_digits.is_empty() {
            out.push('.');
            out.push_str(&self.frac_digits);
        }
        out
    }

    /// Return the signed magnitude ordering of two decimals.
    fn cmp_magnitude(&self, other: &Self) -> Ordering {
        match self.int_digits.len().cmp(&other.int_digits.len()) {
            Ordering::Equal => {}
            ord => return ord,
        }
        match self.int_digits.cmp(&other.int_digits) {
            Ordering::Equal => {}
            ord => return ord,
        }
        // Fractional parts have no trailing zeros, so bytewise lexicographical
        // order equals numeric order.
        self.frac_digits.cmp(&other.frac_digits)
    }

    /// Compare a decimal value parsed from JSON (string only, matching CFG-VAL-4).
    pub fn from_json_str(value: &str) -> Option<Self> {
        Self::parse(value)
    }
}

impl PartialEq for DecimalValue {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for DecimalValue {}

impl PartialOrd for DecimalValue {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for DecimalValue {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self.negative, other.negative) {
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            (false, false) => self.cmp_magnitude(other),
            (true, true) => other.cmp_magnitude(self),
        }
    }
}

impl fmt::Display for DecimalValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_and_orders_exact_decimals() {
        let a = DecimalValue::parse("1.0").unwrap();
        let b = DecimalValue::parse("1.00").unwrap();
        assert_eq!(a, b);
        assert_eq!(a.canonical_string(), "1");

        assert_eq!(
            DecimalValue::parse("-0.0").unwrap(),
            DecimalValue::parse("0").unwrap()
        );
        assert_eq!(
            DecimalValue::parse("-0.00").unwrap().canonical_string(),
            "0"
        );
        assert!(DecimalValue::parse("1.19").unwrap() < DecimalValue::parse("1.2").unwrap());
        assert!(DecimalValue::parse("-1.2").unwrap() < DecimalValue::parse("-1.19").unwrap());
        assert!(
            DecimalValue::parse("999999999999999999999.01").unwrap()
                > DecimalValue::parse("999999999999999999999.009").unwrap()
        );
    }

    #[test]
    fn rejects_invalid_decimal_forms() {
        for bad in ["", "+1", "01", "00", "1.", ".5", "1e3", "abc", "-01", "-"] {
            assert!(DecimalValue::parse(bad).is_none(), "expected reject: {bad}");
        }
    }
}
