// SPDX-License-Identifier: Apache-2.0
use crate::{problem, words, Basis, Checked, Field, Fields, Index, Type};
use registry_platform_yaml::{BoundedU32, LocalId, UniqueList};
use serde::Deserialize;
use serde_json::Value;
use time::{
    format_description::well_known::Rfc3339, macros::format_description, Date, OffsetDateTime,
};

const EXACT: i64 = 9_007_199_254_740_991;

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

impl Field {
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

    pub(crate) fn contract_field(&self, v2: bool, source: bool) -> bool {
        if self.is_nested() && v2 {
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
            || self.maximum_text.is_some();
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
            && (!numeric || self.bounds().is_some())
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

    /// The lower bound in Unicode scalar values, including legacy fields.
    pub fn minimum_chars(&self) -> u32 {
        self.minimum_length
            .map_or(u32::from(!self.allow_empty), |n| n.get())
    }

    // A Unicode scalar occupies one to four UTF-8 bytes. Both limits must
    // hold, including when mapping a character-only source to a byte limit.
    fn string_limits(&self) -> Option<(u32, u32)> {
        let chars = self.maximum_length?.get();
        let bytes = self.maximum_utf8_bytes.map_or(4 * chars, |m| m.get());
        Some((chars.min(bytes), bytes.min(4 * chars)))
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
                .bounds()
                .zip(self.number(v))
                .is_some_and(|((a, b), i)| (a..=b).contains(&i)),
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
                string.ends_with('Z') && OffsetDateTime::parse(string, &Rfc3339).is_ok()
            }
        }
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
                            .bounds()
                            .zip(source.bounds())
                            .is_some_and(|((a, b), (x, y))| a <= x && y <= b)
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
    let error = |at: &str, message: &str, fix: &str| problem("value.invalid", at, message, fix);
    let known = || {
        if fields.is_empty() {
            "Leave the object empty.".to_owned()
        } else {
            format!("Use only: {}.", words::listed(fields.keys()))
        }
    };
    let obj = v
        .as_object()
        .ok_or_else(|| error(step, "This is no object with named fields.", &known()))?;
    if obj.keys().any(|k| !fields.contains_key(k)) {
        return Err(error(
            step,
            "There is a field that does not belong here.",
            &known(),
        ));
    }
    for (name, field) in fields {
        let active = field.on.is_empty()
            || field
                .on
                .iter()
                .any(|c| v.get("status").and_then(Value::as_str) == Some(c.as_str()));
        let at = || format!("{step}.{name}");
        match obj.get(name) {
            None if !active || field.optional => {}
            None => {
                return Err(error(
                    &at(),
                    &format!("The field \"{name}\" is missing."),
                    "Add it with a value.",
                ))
            }
            Some(_) if !active => {
                return Err(error(
                    &at(),
                    &format!("The field \"{name}\" does not belong to this result."),
                    "Remove it, or choose the result that has it.",
                ))
            }
            Some(v) if field.is_nested() => crate::nested::validate(field, v, &at())?,
            Some(v) if field.accepts(v) => {}
            Some(_) => {
                return Err(error(
                    &at(),
                    &format!("The value of \"{name}\" does not fit."),
                    &format!("Write {}.", words::allowed(field)),
                ))
            }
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
            let field = Field {
                kind,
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
            if !field.well_formed() || kind != Type::String && v.min_length.is_some() {
                return Err(invalid());
            }
            fields.insert(k, field);
        }
        Ok(fields)
    }
}
