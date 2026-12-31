// SPDX-License-Identifier: Apache-2.0
use crate::{problem, Basis, Checked, Field, Fields, Index, Type};
use registry_platform_yaml::{BoundedU32, LocalId, UniqueList};
use serde::Deserialize;
use serde_json::Value;
use time::{
    format_description::well_known::Rfc3339, macros::format_description, Date, OffsetDateTime,
};

pub(crate) const EXACT: i64 = 9_007_199_254_740_991;
/// The longest UTC timestamp at nanosecond precision, before JSON quotes.
pub(crate) const INSTANT_BYTES: usize = "2000-01-01T00:00:00.000000000Z".len();

pub(crate) fn field_name(s: &str) -> bool {
    s.len() <= 64
        && s.starts_with(|c: char| c.is_ascii_lowercase())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
}

pub(crate) fn local(s: &str) -> bool {
    LocalId::new(s).is_ok()
}

pub(crate) fn selection(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

pub(crate) fn qualified(s: &str) -> bool {
    s.split_once('.').is_some_and(|(a, b)| local(a) && local(b))
}

pub(crate) fn integer(s: &str) -> Option<i64> {
    s.parse::<i64>().ok().filter(|x| x.to_string() == s)
}

fn decimal(s: &str, scale: u32) -> bool {
    let v = s.strip_prefix('-').unwrap_or(s);
    let (a, b) = v.split_once('.').unwrap_or((v, ""));
    !a.is_empty()
        && s.len() <= 64
        && (a == "0" || !a.starts_with('0'))
        && (scale > 0) == v.contains('.')
        && b.len() == scale as usize
        && a.bytes().chain(b.bytes()).all(|c| c.is_ascii_digit())
}

impl Basis {
    pub(crate) fn weakest(self, other: Self) -> Self {
        match (self, other) {
            (Self::Proposed, _) | (_, Self::Proposed) => Self::Proposed,
            (Self::Unclassified, _) | (_, Self::Unclassified) => Self::Unclassified,
            (Self::Derived, _) | (_, Self::Derived) => Self::Derived,
            _ => Self::Confirmed,
        }
    }
}

// Omission uses the default domain. Explicit null is an invalid constraint.
pub(crate) fn integer_option<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<i64>, D::Error> {
    i64::deserialize(d).map(Some)
}

/// The endpoints here are actual members, even when the field bounds are
/// between members. Widen before subtraction, including for text-encoded i64.
pub(crate) struct IntegerDomain {
    pub first: i64,
    last: i64,
    step: i64,
}

impl IntegerDomain {
    pub fn at_or_after(&self, n: i64) -> Option<i64> {
        let n = i128::from(n.max(self.first));
        let next = n + (i128::from(self.first) - n).rem_euclid(i128::from(self.step));
        i64::try_from(next).ok().filter(|&value| value <= self.last)
    }

    fn includes(&self, source: &Self) -> bool {
        self.at_or_after(source.first) == Some(source.first)
            && source.last <= self.last
            && (source.first == source.last || source.step % self.step == 0)
    }
}

impl Field {
    pub(crate) fn integer_domain(&self) -> Option<IntegerDomain> {
        let (lo, hi) = self.bounds()?;
        match (self.step, self.origin) {
            (None, None) => Some(IntegerDomain {
                first: lo,
                last: hi,
                step: 1,
            }),
            (Some(step), origin) if self.minimum_text.is_none() && (1..=EXACT).contains(&step) => {
                let origin = origin.unwrap_or(0);
                if !(-EXACT..=EXACT).contains(&origin) {
                    return None;
                }
                // Safe JSON integers differ by at most 2 * EXACT, within i64.
                let first = lo + (origin - lo).rem_euclid(step);
                let last = hi - (hi - origin).rem_euclid(step);
                (first <= last).then_some(IntegerDomain { first, last, step })
            }
            _ => None,
        }
    }

    pub(crate) fn bounds(&self) -> Option<(i64, i64)> {
        match (
            self.minimum,
            self.maximum,
            &self.minimum_text,
            &self.maximum_text,
        ) {
            (Some(a), Some(b), None, None) if a >= -EXACT && b <= EXACT && a <= b => Some((a, b)),
            (None, None, Some(a), Some(b)) => {
                let (a, b) = (integer(a)?, integer(b)?);
                (a <= b && (a < -EXACT || b > EXACT)).then_some((a, b))
            }
            _ => None,
        }
    }

    /// Only the v1alpha2 reader may opt in to recursive collection shapes.
    pub fn is_nested(&self) -> bool {
        self.items
            .as_ref()
            .is_some_and(|row| row.values().any(|f| f.kind == Type::Collection))
    }

    pub(crate) fn contract_field(&self, source: bool) -> bool {
        if self.is_nested() {
            if source {
                crate::nested::shape(self, "item").is_ok()
            } else {
                crate::nested::recipient_shape(self, "item").is_ok()
            }
        } else {
            self.well_formed()
        }
    }

    pub(crate) fn well_formed(&self) -> bool {
        if self.kind == Type::Collection {
            return !self.is_nested() && crate::nested::recipient_shape(self, "item").is_ok();
        }
        self.valid_constraints()
    }

    pub(crate) fn valid_constraints(&self) -> bool {
        let numeric = self.minimum.is_some()
            || self.maximum.is_some()
            || self.minimum_text.is_some()
            || self.maximum_text.is_some()
            || self.step.is_some()
            || self.origin.is_some();
        let k = self.kind;
        let collection = k == Type::Collection;
        (collection == self.items.is_some())
            && (collection == self.maximum_items.is_some())
            && (collection == self.maximum_bytes.is_some())
            && (self.identity.is_none() || collection)
            && self.resource.as_ref().is_none_or(|r| {
                k == Type::Reference && qualified(&r.source) && local(&r.name) && local(&r.kind)
            })
            && (!collection || !self.publish && !self.constant)
            && (k == Type::Integer) == numeric
            && (!numeric || self.integer_domain().is_some())
            && (k == Type::String) == self.maximum_length.is_some()
            && (k == Type::String
                || !(self.allow_empty
                    || self.nonblank_without_controls
                    || self.maximum_utf8_bytes.is_some()))
            && !(self.allow_empty
                && (self.nonblank_without_controls || self.minimum_length.is_some()))
            && self.minimum_length.is_none_or(|minimum| {
                self.string_limits()
                    .is_some_and(|(chars, _)| minimum.get() <= chars)
            })
            && (k == Type::Decimal) == self.scale.is_some()
            && (k == Type::Code) != self.codes.is_empty()
            && self.codes.len() <= 128
    }

    pub(crate) fn number(&self, v: &Value) -> Option<i64> {
        if self.minimum_text.is_some() {
            integer(v.as_str()?)
        } else {
            v.as_i64()
        }
    }

    /// The lower bound in Unicode scalar values, including fields without an explicit minimum.
    pub fn minimum_chars(&self) -> u32 {
        self.minimum_length
            .map_or(u32::from(!self.allow_empty), |n| n.get())
    }

    // A Unicode scalar occupies one to four UTF-8 bytes. Both limits must
    // hold, including when mapping a character-only source to a byte limit.
    pub(crate) fn string_limits(&self) -> Option<(u32, u32)> {
        let chars = self.maximum_length?.get();
        let bytes = self.maximum_utf8_bytes.map_or(4 * chars, |m| m.get());
        Some((chars.min(bytes), bytes.min(4 * chars)))
    }

    pub(crate) fn maximum_chars(&self) -> Option<u32> {
        self.string_limits().map(|(chars, _)| chars)
    }

    pub fn accepts(&self, v: &Value) -> bool {
        let string = v.as_str().unwrap_or_default();
        match self.kind {
            Type::Collection if self.is_nested() => {
                crate::nested::validate(self, v, "item").is_ok()
            }
            // Inferred flat outputs can carry top-level mapping flags. Preserve
            // the existing value check without re-reading them as owner fields.
            Type::Collection => {
                let (Some(row), Some(max), Some(bytes), Some(items)) = (
                    &self.items,
                    self.maximum_items,
                    self.maximum_bytes,
                    v.as_array(),
                ) else {
                    return false;
                };
                if items.len() > max.get() as usize
                    || !registry_platform_canonical_json::canonicalize_json(v)
                        .is_ok_and(|b| b.len() <= bytes.get() as usize)
                {
                    return false;
                }
                let mut ids = std::collections::BTreeSet::new();
                items.iter().all(|item| {
                    validate(row, item, "item").is_ok()
                        && self.identity.as_ref().is_none_or(|id| {
                            item.get(id)
                                .and_then(Value::as_str)
                                .is_some_and(|s| ids.insert(s))
                        })
                })
            }
            Type::Integer => self
                .integer_domain()
                .zip(self.number(v))
                .is_some_and(|(domain, i)| domain.at_or_after(i) == Some(i)),
            Type::Boolean => v.is_boolean(),
            Type::Reference => {
                !string.trim().is_empty()
                    && string.len() <= 512
                    && !string.chars().any(char::is_control)
            }
            Type::String => {
                v.is_string()
                    && self.string_limits().is_some_and(|(chars, bytes)| {
                        string.len() <= bytes as usize
                            && (self.minimum_chars()..=chars)
                                .contains(&(string.chars().count() as u32))
                    })
                    && (!self.nonblank_without_controls
                        || (!string.trim().is_empty() && !string.chars().any(char::is_control)))
            }
            Type::Code => self.codes.iter().any(|c| c.as_str() == string),
            Type::Decimal => self.scale.is_some_and(|scale| decimal(string, scale.get())),
            Type::Date => {
                string.len() == 10
                    && Date::parse(string, format_description!("[year]-[month]-[day]")).is_ok()
            }
            Type::Instant => {
                string.len() <= INSTANT_BYTES
                    && string.ends_with('Z')
                    && OffsetDateTime::parse(string, &Rfc3339).is_ok()
            }
        }
    }

    /// A plain integer range can return any interior value, even if both
    /// endpoints are on the receiving field's step.
    pub fn accepts_integer_range(&self, minimum: &Value, maximum: &Value) -> bool {
        let (Some(first), Some(last)) = (minimum.as_i64(), maximum.as_i64()) else {
            return false;
        };
        self.kind == Type::Integer
            && self.minimum_text.is_none()
            && first <= last
            && self.integer_domain().is_some_and(|domain| {
                domain.includes(&IntegerDomain {
                    first,
                    last,
                    step: 1,
                })
            })
    }

    pub(crate) fn accepts_type(&self, source: &Field) -> bool {
        self.kind == source.kind
            && self.resource == source.resource
            && (self.kind != Type::Collection
                || self
                    .items
                    .as_ref()
                    .zip(source.items.as_ref())
                    .is_some_and(|(to, from)| {
                        self.maximum_items >= source.maximum_items
                            && self.maximum_bytes >= source.maximum_bytes
                            && self.identity == source.identity
                            && to.keys().eq(from.keys())
                            && to.iter().all(|(key, f)| f.accepts_type(&from[key]))
                    }))
            && (self.optional || !source.optional)
            && self.basis.weakest(source.basis) == self.basis
            && match self.kind {
                Type::String => {
                    self.minimum_chars() <= source.minimum_chars()
                        && (!self.nonblank_without_controls || source.nonblank_without_controls)
                        && self
                            .string_limits()
                            .zip(source.string_limits())
                            .is_some_and(|((chars, bytes), (source_chars, source_bytes))| {
                                source_chars <= chars && source_bytes <= bytes
                            })
                }
                Type::Integer => {
                    self.minimum_text.is_some() == source.minimum_text.is_some()
                        && self
                            .integer_domain()
                            .zip(source.integer_domain())
                            .is_some_and(|(target, source)| target.includes(&source))
                }
                Type::Decimal => self.scale == source.scale,
                Type::Code => source.codes.iter().all(|code| self.codes.contains(code)),
                _ => true,
            }
    }
    pub(crate) fn literal(&self, s: &str) -> Option<Value> {
        let v = match self.kind {
            Type::Integer if self.minimum_text.is_none() => Value::from(integer(s)?),
            Type::Boolean => Value::Bool(s.parse().ok()?),
            _ => Value::from(s),
        };
        (self.constant && self.accepts(&v)).then_some(v)
    }
}

/// Validate the complete projection, including the absence of fields restricted
/// to another result. Never return response values in a diagnostic.
pub(crate) fn validate(fields: &Fields, v: &Value, step: &str) -> Checked<()> {
    let error = |field: &str| {
        problem(
            "value.invalid",
            field,
            "A field is missing, unexpected or outside its declared type.",
            "Supply exactly the fields permitted by this result and their declared types.",
        )
    };
    let obj = v.as_object().ok_or_else(|| error(step))?;
    if obj.keys().any(|k| !fields.contains_key(k)) {
        return Err(error(step));
    }
    for (name, field) in fields {
        let active = field.on.is_empty()
            || field
                .on
                .iter()
                .any(|c| v.get("status").and_then(Value::as_str) == Some(c.as_str()));
        if !match obj.get(name) {
            None => !active || field.optional,
            Some(v) if active && field.is_nested() => {
                crate::nested::validate(field, v, &format!("{step}.{name}"))?;
                true
            }
            Some(v) => active && field.accepts(v),
        } {
            return Err(error(&format!("{step}.{name}")));
        }
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct RequestSchema {
    #[serde(rename = "$schema")]
    schema: String,
    #[serde(rename = "type")]
    kind: String,
    properties: Index<Property>,
    #[serde(default)]
    required: UniqueList<String>,
    additional_properties: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Property {
    #[serde(rename = "type")]
    kind: String,
    minimum: Option<i64>,
    maximum: Option<i64>,
    #[serde(default, deserialize_with = "integer_option")]
    multiple_of: Option<i64>,
    #[serde(default, deserialize_with = "integer_option")]
    step: Option<i64>,
    #[serde(default, deserialize_with = "integer_option")]
    origin: Option<i64>,
    min_length: Option<BoundedU32<0, 65536>>,
    max_length: Option<BoundedU32<1, 65536>>,
    format: Option<String>,
    #[serde(rename = "enum", default)]
    codes: UniqueList<LocalId>,
}

impl RequestSchema {
    pub(crate) fn into_fields(self) -> Checked<Fields> {
        let invalid = || {
            problem(
                "request.schema",
                "",
                "The request is outside the supported closed JSON Schema profile.",
                "Declare a closed object with bounded typed properties.",
            )
        };
        if self.schema != "https://json-schema.org/draft/2020-12/schema"
            || self.kind != "object"
            || self.additional_properties
            || self
                .required
                .iter()
                .any(|k| !self.properties.contains_key(k))
            || self.properties.len() > 128
        {
            return Err(invalid());
        }
        let mut fields = Fields::new();
        for (k, v) in self.properties {
            if !field_name(&k) {
                return Err(invalid());
            }
            let kind = match (v.kind.as_str(), v.format.as_deref(), v.codes.is_empty()) {
                ("string", None, true) => Type::String,
                ("string", None, false) => Type::Code,
                ("integer", None, true) => Type::Integer,
                ("boolean", None, true) => Type::Boolean,
                ("string", Some("date"), true) => Type::Date,
                ("string", Some("date-time"), true) => Type::Instant,
                _ => return Err(invalid()),
            };
            if kind == Type::Integer {
                for (bound, value) in [("minimum", v.minimum), ("maximum", v.maximum)] {
                    if value.is_none() {
                        return Err(problem(
                            "request.schema",
                            &format!("properties.{k}.{bound}"),
                            &format!("The integer property {k} is missing its {bound}."),
                            &format!("Supply an integer {bound} in the request schema."),
                        ));
                    }
                }
            }
            // JSON Schema multipleOf always starts at zero. Never shift its
            // meaning by accepting a second, conflicting declaration.
            let step = v.multiple_of.or(v.step);
            let invalid_step = || {
                problem(
                    "request.schema",
                    &format!("properties.{k}"),
                    "The integer step or origin does not describe a nonempty exact domain.",
                    "Use a positive integer multipleOf, or step with an optional integer origin. \
                     Include a legal value between the bounds.",
                )
            };
            if (v.multiple_of.is_some() && (v.step.is_some() || v.origin.is_some()))
                || (v.origin.is_some() && v.step.is_none())
                || (step.is_some() && kind != Type::Integer)
            {
                return Err(invalid_step());
            }
            let field = Field {
                kind,
                step,
                origin: step.map(|_| v.origin.unwrap_or(0)),
                minimum: v.minimum,
                maximum: v.maximum,
                maximum_length: v.max_length,
                minimum_length: v
                    .min_length
                    .filter(|n| n.get() > 1)
                    .and_then(|n| BoundedU32::new(n.get()).ok()),
                allow_empty: kind == Type::String && v.min_length.is_none_or(|m| m.get() == 0),
                optional: !self.required.contains(&k),
                codes: v.codes,
                ..Default::default()
            };
            if step.is_some() && field.integer_domain().is_none() {
                return Err(invalid_step());
            }
            if !field.well_formed() || kind != Type::String && v.min_length.is_some() {
                return Err(invalid());
            }
            fields.insert(k, field);
        }
        Ok(fields)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_utc_instant_fits_the_row_budget_through_nanoseconds() {
        let field = Field {
            kind: Type::Instant,
            ..Field::default()
        };
        let longest = "2027-01-03T08:00:00.123456789Z";
        assert!(field.accepts(&json!("2027-01-03T08:00:00Z")));
        assert!(field.accepts(&json!(longest)));
        assert!(!field.accepts(&json!("2027-01-03T08:00:00.1234567890Z")));
        assert!(!field.accepts(&json!("2027-01-03T08:00:00+00:00")));
        let row = Fields::from([("readAt".into(), field)]);
        let bytes = json!([{"readAt":longest}]).to_string().len();
        assert_eq!(crate::work::list_bound(&row, 1), bytes as u64);
        // The separate scalar charge is part of approved package digests.
        assert_eq!(crate::work::object_bound(&row), 1_048_576 + 11);
    }

    #[test]
    fn integer_domains_match_enumeration_over_small_signed_bounds() {
        let mut ranges = Vec::new();
        for lo in -2..=3 {
            for hi in lo..=3 {
                for step in 1..=4 {
                    for origin in -2..=2 {
                        let field = Field {
                            kind: Type::Integer,
                            minimum: Some(lo),
                            maximum: Some(hi),
                            step: Some(step),
                            origin: Some(origin),
                            ..Field::default()
                        };
                        let expected: Vec<i64> =
                            (lo..=hi).filter(|n| (n - origin) % step == 0).collect();
                        assert_eq!(field.well_formed(), !expected.is_empty());
                        if let Some(domain) = field.integer_domain() {
                            for cut in -4..=5 {
                                assert_eq!(
                                    domain.at_or_after(cut),
                                    expected.iter().copied().find(|&n| n >= cut)
                                );
                            }
                            ranges.push((domain, expected));
                        }
                    }
                }
            }
        }
        for (target, allowed) in &ranges {
            for (source, values) in &ranges {
                assert_eq!(
                    target.includes(source),
                    values.iter().all(|n| allowed.contains(n))
                );
            }
        }
    }

    #[test]
    fn integer_mapping_checks_the_entire_set_of_legal_values() {
        let field = |lo: i64, hi: i64, step: i64, origin: i64| -> Field {
            serde_json::from_value(json!({"type":"integer","minimum":lo,"maximum":hi,
                "step":step,"origin":origin}))
            .unwrap()
        };
        let slots = field(-10, 65, 15, 5);
        assert!(slots.accepts_type(&field(-11, 69, 30, 20)));
        assert!(slots.accepts_type(&field(18, 23, 11, 20)));
        assert!(!slots.accepts_type(&field(5, 65, 1, 0)));
        assert!(!slots.accepts_type(&field(5, 65, 10, 5)));
        assert!(!slots.accepts_type(&field(5, 65, 15, 6)));
        assert!(!slots.accepts_type(&field(5, 80, 15, 5)));
        assert!(!slots.accepts_type(&field(6, 18, 15, 5)));
        assert!(field(-10, 65, 1, 0).accepts_type(&slots));
        let wide = field(-EXACT, EXACT, EXACT, -EXACT);
        for n in [-EXACT, 0, EXACT] {
            assert!(wide.accepts(&json!(n)));
        }
        assert!(!wide.accepts(&json!(EXACT - 1)));
    }
}
