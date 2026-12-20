// SPDX-License-Identifier: Apache-2.0

use registry_platform_canonical_json::parse_json_preserving_integers;
use serde_json::Value;

use crate::schema_keywords;

/// Keep parser details, input and dynamic keys out of the diagnostic.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("expected one JSON document with unique keys and lossless numbers")]
pub struct ExactJsonError;

/// Rhai integers are signed. Its Serde bridge otherwise falls back to
/// binary64 for larger unsigned values, even on a scalar copy.
#[must_use]
pub fn integers_fit_engine(value: &Value) -> bool {
    match value {
        Value::Number(n) => n.is_i64() || n.is_f64(),
        Value::Array(items) => items.iter().all(integers_fit_engine),
        Value::Object(fields) => fields.values().all(integers_fit_engine),
        _ => true,
    }
}

/// Only descend as a schema through actual subschema positions. A data
/// object can itself contain a property named "minimum" or "maximum".
fn schema_integers_fit(value: &Value) -> bool {
    let Value::Object(fields) = value else {
        return integers_fit_engine(value);
    };
    fields.iter().all(|(key, member)| match key.as_str() {
        "minimum" | "maximum" | "exclusiveMinimum" | "exclusiveMaximum" if member.is_u64() => true,
        name if schema_keywords::SINGLE.contains(&name) => schema_integers_fit(member),
        name if schema_keywords::LIST.contains(&name) => member
            .as_array()
            .is_some_and(|items| items.iter().all(schema_integers_fit)),
        name if schema_keywords::MAP.contains(&name) => member
            .as_object()
            .is_some_and(|map| map.values().all(schema_integers_fit)),
        _ => integers_fit_engine(member),
    })
}

/// Decode JSON without rounding a decimal, changing a number's kind or
/// collapsing duplicates. Integer comparisons never pass through binary64.
pub fn parse_exact_json(bytes: &[u8]) -> Result<Value, ExactJsonError> {
    parse(bytes, false)
}

/// The schema validator compares integer range bounds as native u64/i64.
/// These constraints never enter Rhai. Keep the signed limit for record
/// values and for other keywords, such as const, that can compare via f64.
pub fn parse_exact_schema_json(bytes: &[u8]) -> Result<Value, ExactJsonError> {
    parse(bytes, true)
}

fn parse(bytes: &[u8], schema: bool) -> Result<Value, ExactJsonError> {
    let parsed = parse_json_preserving_integers(bytes).map_err(|_| ExactJsonError)?;
    // Syntax is already checked. Visit just the number tokens, skipping
    // strings (including escaped quotes and keys), before their spelling
    // is lost. Checking against serde's serialized token allows 1.20e-1
    // and 0.12 to compare equal while keeping them distinct from integers.
    let mut at = 0;
    let mut wide_bounds = false;
    while at < bytes.len() {
        match bytes[at] {
            b'"' => {
                at += 1;
                while bytes[at] != b'"' {
                    at += if bytes[at] == b'\\' { 2 } else { 1 };
                }
                at += 1;
            }
            b'-' | b'0'..=b'9' => {
                let start = at;
                while matches!(
                    bytes.get(at),
                    Some(b'0'..=b'9' | b'.' | b'-' | b'+' | b'E' | b'e')
                ) {
                    at += 1;
                }
                let token = std::str::from_utf8(&bytes[start..at]).map_err(|_| ExactJsonError)?;
                let value: serde_json::Number = token.parse().map_err(|_| ExactJsonError)?;
                if token.contains(['.', 'e', 'E']) {
                    if !value.is_f64() || decimal(token)? != decimal(&value.to_string())? {
                        return Err(ExactJsonError);
                    }
                } else if !value.is_i64() {
                    if !schema || !value.is_u64() {
                        return Err(ExactJsonError);
                    }
                    wide_bounds = true;
                }
            }
            _ => at += 1,
        }
    }
    if wide_bounds && !schema_integers_fit(&parsed) {
        return Err(ExactJsonError);
    }
    Ok(parsed)
}

/// Signed significand and power of ten, without insignificant zeros.
/// Input has already passed the JSON parser.
fn decimal(token: &str) -> Result<(bool, String, i64), ExactJsonError> {
    let negative = token.starts_with('-');
    let mut parts = token.trim_start_matches('-').split(['e', 'E']);
    let mantissa = parts.next().ok_or(ExactJsonError)?;
    let exponent: i64 = parts
        .next()
        .unwrap_or("0")
        .parse()
        .map_err(|_| ExactJsonError)?;
    let places = mantissa
        .split_once('.')
        .map_or(0, |(_, digits)| digits.len());
    let digits = mantissa.replace('.', "");
    let digits = digits.trim_start_matches('0');
    if digits.is_empty() {
        return Ok((negative, String::new(), 0));
    }
    let significant = digits.trim_end_matches('0');
    let power = exponent
        .checked_sub(places as i64)
        .and_then(|x| x.checked_add((digits.len() - significant.len()) as i64))
        .ok_or(ExactJsonError)?;
    Ok((negative, significant.to_owned(), power))
}
