// SPDX-License-Identifier: Apache-2.0
//! The unified product-neutral predicate syntax tree, strict serde codec, and
//! JSON Schema shape.

use crate::diagnostic::{join_index, join_key, PredicateDiagnostic};
use serde::de::{self, MapAccess, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fmt;

pub const MAX_LEAVES: usize = 16;
pub const MAX_CONNECTIVE_DEPTH: usize = 3;
pub const MIN_GROUP_SIZE: usize = 2;
pub const MAX_GROUP_SIZE: usize = 16;
pub const MIN_IN_VALUES: usize = 1;
pub const MAX_IN_VALUES: usize = 32;
pub const MIN_TODAY_OFFSET_DAYS: i32 = -365_000;
pub const MAX_TODAY_OFFSET_DAYS: i32 = 365_000;
pub const MIN_TODAY_OFFSET_MONTHS: i32 = -12_000;
pub const MAX_TODAY_OFFSET_MONTHS: i32 = 12_000;

/// Neutral scalar literal carried in an authored predicate.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ScalarValue {
    Boolean(bool),
    Integer(i64),
    String(String),
}

impl ScalarValue {
    pub fn to_json(&self) -> Value {
        match self {
            Self::Boolean(b) => Value::Bool(*b),
            Self::Integer(n) => Value::Number((*n).into()),
            Self::String(s) => Value::String(s.clone()),
        }
    }

    pub fn from_json(value: &Value) -> Option<Self> {
        match value {
            Value::Bool(b) => Some(Self::Boolean(*b)),
            Value::Number(n) => n.as_i64().map(Self::Integer),
            Value::String(s) => Some(Self::String(s.clone())),
            _ => None,
        }
    }

    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::Boolean(_) => "boolean",
            Self::Integer(_) => "integer",
            Self::String(_) => "string",
        }
    }
}

impl Serialize for ScalarValue {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Boolean(b) => serializer.serialize_bool(*b),
            Self::Integer(n) => serializer.serialize_i64(*n),
            Self::String(s) => serializer.serialize_str(s),
        }
    }
}

impl<'de> Deserialize<'de> for ScalarValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ScalarVisitor;

        impl<'de> Visitor<'de> for ScalarVisitor {
            type Value = ScalarValue;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a boolean, integer, or string literal")
            }

            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(ScalarValue::Boolean(v))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(ScalarValue::Integer(v))
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                i64::try_from(v)
                    .map(ScalarValue::Integer)
                    .map_err(|_| de::Error::custom("integer literal is out of i64 range"))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(ScalarValue::String(v.to_owned()))
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(ScalarValue::String(v))
            }
        }

        deserializer.deserialize_any(ScalarVisitor)
    }
}

/// Optional calendar shift relative to the host's local "today".
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub enum TodayOffset {
    #[default]
    None,
    Days(i32),
    Months(i32),
}

impl TodayOffset {
    pub fn offset_days(self) -> i32 {
        match self {
            Self::Days(d) => d,
            _ => 0,
        }
    }

    pub fn offset_months(self) -> i32 {
        match self {
            Self::Months(m) => m,
            _ => 0,
        }
    }

    /// Shift a local calendar date using whole calendar months (clamping to
    /// the last day of shorter months) or whole days, keeping years in 1..=9999.
    pub fn resolve(self, today: chrono::NaiveDate) -> Option<chrono::NaiveDate> {
        let shifted = match self {
            Self::None => today,
            Self::Days(days) => {
                if days >= 0 {
                    today.checked_add_days(chrono::Days::new(u64::from(days.unsigned_abs())))?
                } else {
                    today.checked_sub_days(chrono::Days::new(u64::from(days.unsigned_abs())))?
                }
            }
            Self::Months(months) => {
                if months >= 0 {
                    today.checked_add_months(chrono::Months::new(months.unsigned_abs()))?
                } else {
                    today.checked_sub_months(chrono::Months::new(months.unsigned_abs()))?
                }
            }
        };
        (1..=9999)
            .contains(&chrono::Datelike::year(&shifted))
            .then_some(shifted)
    }
}

/// An operand compared against a field or output.
///
/// The YAML/JSON representation differs by node kind (CFG-ID-7 / CFG-SCHEMA-8):
/// bare scalars are literals; single-key objects are `{input: <id>}` or
/// `{today: {} | {offsetDays: n} | {offsetMonths: n}}`.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum Operand {
    Literal(ScalarValue),
    Input(String),
    Today(TodayOffset),
}

impl Operand {
    pub fn kind(&self) -> OperandKind {
        match self {
            Self::Literal(_) => OperandKind::Literal,
            Self::Input(_) => OperandKind::Input,
            Self::Today(_) => OperandKind::Today,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum OperandKind {
    Literal,
    Input,
    Today,
}

impl OperandKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Literal => "literal",
            Self::Input => "input",
            Self::Today => "today",
        }
    }
}

impl Serialize for Operand {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Literal(scalar) => scalar.serialize(serializer),
            Self::Input(id) => {
                let mut map = serializer.serialize_map(Some(1))?;
                map.serialize_entry("input", id)?;
                map.end()
            }
            Self::Today(offset) => {
                let mut map = serializer.serialize_map(Some(1))?;
                match offset {
                    TodayOffset::None => map.serialize_entry("today", &serde_json::json!({}))?,
                    TodayOffset::Days(d) => {
                        map.serialize_entry("today", &serde_json::json!({ "offsetDays": d }))?
                    }
                    TodayOffset::Months(m) => {
                        map.serialize_entry("today", &serde_json::json!({ "offsetMonths": m }))?
                    }
                }
                map.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for Operand {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct OperandVisitor;

        impl<'de> Visitor<'de> for OperandVisitor {
            type Value = Operand;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a scalar literal, {input: <id>}, or {today: {...}}")
            }

            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(Operand::Literal(ScalarValue::Boolean(v)))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(Operand::Literal(ScalarValue::Integer(v)))
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                i64::try_from(v)
                    .map(|n| Operand::Literal(ScalarValue::Integer(n)))
                    .map_err(|_| de::Error::custom("integer literal is out of i64 range"))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(Operand::Literal(ScalarValue::String(v.to_owned())))
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(Operand::Literal(ScalarValue::String(v)))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let Some(key) = map.next_key::<String>()? else {
                    return Err(de::Error::custom(
                        "expected {input: <id>} or {today: {...}}, not an empty mapping",
                    ));
                };
                let operand = match key.as_str() {
                    "input" => {
                        let id = map.next_value::<String>()?;
                        Operand::Input(id)
                    }
                    "today" => {
                        let raw = map.next_value::<RawToday>()?;
                        let offset = match (raw.offset_days, raw.offset_months) {
                            (None, None) => TodayOffset::None,
                            (Some(d), None) => {
                                if !(MIN_TODAY_OFFSET_DAYS..=MAX_TODAY_OFFSET_DAYS).contains(&d) {
                                    return Err(de::Error::custom(
                                        "offsetDays must be between -365000 and 365000",
                                    ));
                                }
                                if d == 0 {
                                    TodayOffset::None
                                } else {
                                    TodayOffset::Days(d)
                                }
                            }
                            (None, Some(m)) => {
                                if !(MIN_TODAY_OFFSET_MONTHS..=MAX_TODAY_OFFSET_MONTHS).contains(&m)
                                {
                                    return Err(de::Error::custom(
                                        "offsetMonths must be between -12000 and 12000",
                                    ));
                                }
                                if m == 0 {
                                    TodayOffset::None
                                } else {
                                    TodayOffset::Months(m)
                                }
                            }
                            (Some(_), Some(_)) => {
                                return Err(de::Error::custom(
                                    "today accepts offsetDays or offsetMonths, not both",
                                ));
                            }
                        };
                        Operand::Today(offset)
                    }
                    _ => {
                        return Err(de::Error::custom("expected operand key `input` or `today`"));
                    }
                };
                if map.next_key::<String>()?.is_some() {
                    return Err(de::Error::custom(
                        "operand mapping must contain exactly one key (`input` or `today`)",
                    ));
                }
                Ok(operand)
            }
        }

        deserializer.deserialize_any(OperandVisitor)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RawToday {
    #[serde(default)]
    offset_days: Option<i32>,
    #[serde(default)]
    offset_months: Option<i32>,
}

/// Which namespace a predicate leaf addresses.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum SubjectKind {
    Field,
    Output,
}

impl SubjectKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Field => "field",
            Self::Output => "output",
        }
    }
}

/// A leaf operator in the predicate tree.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FieldOperator {
    Equals(Operand),
    In(Vec<ScalarValue>),
    IsNull(bool),
    AtLeast(Operand),
    AtMost(Operand),
    LessThan(Operand),
    GreaterThan(Operand),
    /// Caller-only `$filter` prefix match (case-insensitive in SQL `ILIKE`).
    StartsWith(String),
    /// Caller-only `$filter` substring match (case-insensitive in SQL `ILIKE`).
    Contains(String),
    /// Reserved for #3525. Accepted during deserialization so `typecheck` emits
    /// `predicate.test-reserved` at the authored path; omitted from JSON Schema.
    Within(Value),
}

impl FieldOperator {
    pub const fn kind(&self) -> TestKind {
        match self {
            Self::Equals(_) => TestKind::Equals,
            Self::In(_) => TestKind::In,
            Self::IsNull(_) => TestKind::IsNull,
            Self::AtLeast(_) => TestKind::AtLeast,
            Self::AtMost(_) => TestKind::AtMost,
            Self::LessThan(_) => TestKind::LessThan,
            Self::GreaterThan(_) => TestKind::GreaterThan,
            Self::StartsWith(_) => TestKind::StartsWith,
            Self::Contains(_) => TestKind::Contains,
            Self::Within(_) => TestKind::Within,
        }
    }

    pub fn operand(&self) -> Option<&Operand> {
        match self {
            Self::Equals(op)
            | Self::AtLeast(op)
            | Self::AtMost(op)
            | Self::LessThan(op)
            | Self::GreaterThan(op) => Some(op),
            Self::In(_)
            | Self::IsNull(_)
            | Self::StartsWith(_)
            | Self::Contains(_)
            | Self::Within(_) => None,
        }
    }

    pub fn operand_mut(&mut self) -> Option<&mut Operand> {
        match self {
            Self::Equals(op)
            | Self::AtLeast(op)
            | Self::AtMost(op)
            | Self::LessThan(op)
            | Self::GreaterThan(op) => Some(op),
            Self::In(_)
            | Self::IsNull(_)
            | Self::StartsWith(_)
            | Self::Contains(_)
            | Self::Within(_) => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum TestKind {
    Equals,
    In,
    IsNull,
    AtLeast,
    AtMost,
    LessThan,
    GreaterThan,
    StartsWith,
    Contains,
    /// Reserved for #3525. Always refused with `predicate.test-reserved`.
    Within,
}

impl TestKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Equals => "equals",
            Self::In => "in",
            Self::IsNull => "isNull",
            Self::AtLeast => "atLeast",
            Self::AtMost => "atMost",
            Self::LessThan => "lessThan",
            Self::GreaterThan => "greaterThan",
            Self::StartsWith => "startswith",
            Self::Contains => "contains",
            Self::Within => "within",
        }
    }

    pub const fn is_ordering(self) -> bool {
        matches!(
            self,
            Self::AtLeast | Self::AtMost | Self::LessThan | Self::GreaterThan
        )
    }

    pub const fn is_caller_only(self) -> bool {
        matches!(self, Self::StartsWith | Self::Contains)
    }
}

/// One leaf test targeting a single `field` or `output`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FieldTest {
    pub subject_kind: SubjectKind,
    pub subject: String,
    pub operator: FieldOperator,
}

/// The unified predicate syntax tree.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PredicateExpr {
    AllOf(Vec<PredicateExpr>),
    AnyOf(Vec<PredicateExpr>),
    Not(Box<PredicateExpr>),
    Test(FieldTest),
}

impl PredicateExpr {
    /// Count leaf tests in this tree.
    pub fn leaf_count(&self) -> usize {
        match self {
            Self::AllOf(items) | Self::AnyOf(items) => items.iter().map(Self::leaf_count).sum(),
            Self::Not(inner) => inner.leaf_count(),
            Self::Test(_) => 1,
        }
    }

    /// Maximum number of connectives (`allOf`, `anyOf`, `not`) on any root-to-leaf path.
    pub fn connective_depth(&self) -> usize {
        match self {
            Self::AllOf(items) | Self::AnyOf(items) => {
                1 + items.iter().map(Self::connective_depth).max().unwrap_or(0)
            }
            Self::Not(inner) => 1 + inner.connective_depth(),
            Self::Test(_) => 0,
        }
    }

    /// Push `not` down to leaves via De Morgan's laws without changing meaning.
    ///
    /// Returns a negation-normal form where `Not` wraps only non-`IsNull` leaf
    /// tests (and `Not(IsNull(b))` flips to `IsNull(!b)`).
    pub fn to_nnf(&self) -> Self {
        self.to_nnf_inner(false)
    }

    /// Return a structurally canonicalized copy with `allOf` and `anyOf`
    /// members sorted deterministically by their serialized JSON form.
    pub fn canonicalized(&self) -> Self {
        match self {
            Self::AllOf(items) => {
                let mut mapped: Vec<Self> = items.iter().map(Self::canonicalized).collect();
                mapped.sort_by_cached_key(|item| serde_json::to_string(item).unwrap_or_default());
                Self::AllOf(mapped)
            }
            Self::AnyOf(items) => {
                let mut mapped: Vec<Self> = items.iter().map(Self::canonicalized).collect();
                mapped.sort_by_cached_key(|item| serde_json::to_string(item).unwrap_or_default());
                Self::AnyOf(mapped)
            }
            Self::Not(inner) => Self::Not(Box::new(inner.canonicalized())),
            Self::Test(test) => Self::Test(test.clone()),
        }
    }

    fn to_nnf_inner(&self, negated: bool) -> Self {
        match self {
            Self::AllOf(items) => {
                let mapped = items.iter().map(|i| i.to_nnf_inner(negated)).collect();
                if negated {
                    Self::AnyOf(mapped)
                } else {
                    Self::AllOf(mapped)
                }
            }
            Self::AnyOf(items) => {
                let mapped = items.iter().map(|i| i.to_nnf_inner(negated)).collect();
                if negated {
                    Self::AllOf(mapped)
                } else {
                    Self::AnyOf(mapped)
                }
            }
            Self::Not(inner) => inner.to_nnf_inner(!negated),
            Self::Test(test) => match (&test.operator, negated) {
                (FieldOperator::IsNull(b), true) => Self::Test(FieldTest {
                    subject_kind: test.subject_kind,
                    subject: test.subject.clone(),
                    operator: FieldOperator::IsNull(!b),
                }),
                (_, true) => Self::Not(Box::new(Self::Test(test.clone()))),
                (_, false) => Self::Test(test.clone()),
            },
        }
    }

    /// Collect all referenced subject names (in sorted order).
    pub fn subjects(&self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        self.collect_subjects(&mut out);
        out
    }

    fn collect_subjects(&self, out: &mut BTreeSet<String>) {
        match self {
            Self::AllOf(items) | Self::AnyOf(items) => {
                for item in items {
                    item.collect_subjects(out);
                }
            }
            Self::Not(inner) => inner.collect_subjects(out),
            Self::Test(test) => {
                out.insert(test.subject.clone());
            }
        }
    }

    /// Collect all referenced `{input: id}` names (in sorted order).
    pub fn inputs(&self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        self.collect_inputs(&mut out);
        out
    }

    fn collect_inputs(&self, out: &mut BTreeSet<String>) {
        match self {
            Self::AllOf(items) | Self::AnyOf(items) => {
                for item in items {
                    item.collect_inputs(out);
                }
            }
            Self::Not(inner) => inner.collect_inputs(out),
            Self::Test(test) => {
                if let Some(Operand::Input(id)) = test.operator.operand() {
                    out.insert(id.clone());
                }
            }
        }
    }

    /// Whether any leaf uses `{today: ...}`.
    pub fn uses_today(&self) -> bool {
        match self {
            Self::AllOf(items) | Self::AnyOf(items) => items.iter().any(Self::uses_today),
            Self::Not(inner) => inner.uses_today(),
            Self::Test(test) => matches!(test.operator.operand(), Some(Operand::Today(_))),
        }
    }

    /// Validate authored structural limits (depth, leaves, group sizes, `in`
    /// sizes, redundant negation) and report diagnostics with exact paths.
    pub fn validate_authored_limits(&self, base_path: &str, errors: &mut Vec<PredicateDiagnostic>) {
        let mut leaves = 0usize;
        validate_node(self, base_path, 0, &mut leaves, errors);
        if leaves > MAX_LEAVES {
            errors.push(PredicateDiagnostic::new(
                "predicate.too-many-leaves",
                base_path,
                format!("predicate has {leaves} leaf tests; at most {MAX_LEAVES} are allowed"),
            ));
        }
    }
}

fn validate_node(
    node: &PredicateExpr,
    path: &str,
    depth: usize,
    leaves: &mut usize,
    errors: &mut Vec<PredicateDiagnostic>,
) {
    match node {
        PredicateExpr::AllOf(items) | PredicateExpr::AnyOf(items) => {
            let key = if matches!(node, PredicateExpr::AllOf(_)) {
                "allOf"
            } else {
                "anyOf"
            };
            let group_path = join_key(path, key);
            let next_depth = depth + 1;
            if next_depth > MAX_CONNECTIVE_DEPTH {
                errors.push(PredicateDiagnostic::new(
                    "predicate.too-deep",
                    &group_path,
                    format!(
                        "predicate nests more than {MAX_CONNECTIVE_DEPTH} connectives on one path"
                    ),
                ));
            }
            if !(MIN_GROUP_SIZE..=MAX_GROUP_SIZE).contains(&items.len()) {
                errors.push(PredicateDiagnostic::new(
                    "predicate.group-size",
                    &group_path,
                    format!(
                        "{key} must contain between {MIN_GROUP_SIZE} and {MAX_GROUP_SIZE} members"
                    ),
                ));
            }
            for (idx, item) in items.iter().enumerate() {
                validate_node(
                    item,
                    &join_index(&group_path, idx),
                    next_depth,
                    leaves,
                    errors,
                );
            }
        }
        PredicateExpr::Not(inner) => {
            let not_path = join_key(path, "not");
            let next_depth = depth + 1;
            if next_depth > MAX_CONNECTIVE_DEPTH {
                errors.push(PredicateDiagnostic::new(
                    "predicate.too-deep",
                    &not_path,
                    format!(
                        "predicate nests more than {MAX_CONNECTIVE_DEPTH} connectives on one path"
                    ),
                ));
            }
            match inner.as_ref() {
                PredicateExpr::Not(_) => {
                    errors.push(PredicateDiagnostic::new(
                        "predicate.negation-redundant",
                        &not_path,
                        "do not nest `not` inside `not`; remove the double negation",
                    ));
                }
                PredicateExpr::Test(test) if matches!(test.operator, FieldOperator::IsNull(_)) => {
                    errors.push(PredicateDiagnostic::new(
                        "predicate.negation-redundant",
                        &not_path,
                        "do not negate `isNull`; write `isNull: false` or `isNull: true` directly",
                    ));
                }
                _ => {}
            }
            validate_node(inner, &not_path, next_depth, leaves, errors);
        }
        PredicateExpr::Test(test) => {
            *leaves += 1;
            if let FieldOperator::In(values) = &test.operator {
                let in_path = join_key(path, "in");
                if !(MIN_IN_VALUES..=MAX_IN_VALUES).contains(&values.len()) {
                    errors.push(PredicateDiagnostic::new(
                        "predicate.in-size",
                        &in_path,
                        format!(
                            "`in` must contain between {MIN_IN_VALUES} and {MAX_IN_VALUES} distinct values"
                        ),
                    ));
                }
                let mut seen = BTreeSet::new();
                for v in values {
                    if !seen.insert(v) {
                        errors.push(PredicateDiagnostic::new(
                            "predicate.in-size",
                            &in_path,
                            "`in` values must be distinct",
                        ));
                        break;
                    }
                }
            }
        }
    }
}

impl Serialize for PredicateExpr {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::AllOf(items) => {
                let mut map = serializer.serialize_map(Some(1))?;
                map.serialize_entry("allOf", items)?;
                map.end()
            }
            Self::AnyOf(items) => {
                let mut map = serializer.serialize_map(Some(1))?;
                map.serialize_entry("anyOf", items)?;
                map.end()
            }
            Self::Not(inner) => {
                let mut map = serializer.serialize_map(Some(1))?;
                map.serialize_entry("not", inner.as_ref())?;
                map.end()
            }
            Self::Test(test) => {
                let mut map = serializer.serialize_map(Some(2))?;
                map.serialize_entry(test.subject_kind.as_str(), &test.subject)?;
                match &test.operator {
                    FieldOperator::Equals(op) => map.serialize_entry("equals", op)?,
                    FieldOperator::In(values) => map.serialize_entry("in", values)?,
                    FieldOperator::IsNull(b) => map.serialize_entry("isNull", b)?,
                    FieldOperator::AtLeast(op) => map.serialize_entry("atLeast", op)?,
                    FieldOperator::AtMost(op) => map.serialize_entry("atMost", op)?,
                    FieldOperator::LessThan(op) => map.serialize_entry("lessThan", op)?,
                    FieldOperator::GreaterThan(op) => map.serialize_entry("greaterThan", op)?,
                    FieldOperator::StartsWith(s) => map.serialize_entry("startswith", s)?,
                    FieldOperator::Contains(s) => map.serialize_entry("contains", s)?,
                    FieldOperator::Within(v) => map.serialize_entry("within", v)?,
                }
                map.end()
            }
        }
    }
}

/// Read a predicate that may hold the string functions of `$filter`, which an
/// authored predicate cannot. For stored predicates that filter text produced.
pub fn deserialize_with_string_functions<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<PredicateExpr, D::Error> {
    Node::<true>::deserialize(deserializer).map(|node| node.0)
}

impl<'de> Deserialize<'de> for PredicateExpr {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Node::<false>::deserialize(deserializer).map(|node| node.0)
    }
}

/// One node of the tree, and whether it may be a string function.
struct Node<const STRING_FUNCTIONS: bool>(PredicateExpr);

impl<'de, const STRING_FUNCTIONS: bool> Deserialize<'de> for Node<STRING_FUNCTIONS> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PredicateVisitor<const STRING_FUNCTIONS: bool>;

        impl<'de, const STRING_FUNCTIONS: bool> Visitor<'de> for PredicateVisitor<STRING_FUNCTIONS> {
            type Value = PredicateExpr;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a predicate mapping (allOf, anyOf, not, or a leaf test)")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut all_of: Option<Vec<Node<STRING_FUNCTIONS>>> = None;
                let mut any_of: Option<Vec<Node<STRING_FUNCTIONS>>> = None;
                let mut not_expr: Option<Node<STRING_FUNCTIONS>> = None;
                let mut field: Option<String> = None;
                let mut output: Option<String> = None;
                let mut op: Option<FieldOperator> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "allOf" => {
                            if all_of.is_some() {
                                return Err(de::Error::duplicate_field("allOf"));
                            }
                            all_of = Some(map.next_value()?);
                        }
                        "anyOf" => {
                            if any_of.is_some() {
                                return Err(de::Error::duplicate_field("anyOf"));
                            }
                            any_of = Some(map.next_value()?);
                        }
                        "not" => {
                            if not_expr.is_some() {
                                return Err(de::Error::duplicate_field("not"));
                            }
                            not_expr = Some(map.next_value()?);
                        }
                        "field" => {
                            if field.is_some() {
                                return Err(de::Error::duplicate_field("field"));
                            }
                            field = Some(map.next_value()?);
                        }
                        "output" => {
                            if output.is_some() {
                                return Err(de::Error::duplicate_field("output"));
                            }
                            output = Some(map.next_value()?);
                        }
                        "within" => {
                            let val: Value = map.next_value()?;
                            set_op(&mut op, FieldOperator::Within(val))?;
                        }
                        "equals" => set_op(&mut op, FieldOperator::Equals(map.next_value()?))?,
                        "in" => set_op(&mut op, FieldOperator::In(map.next_value()?))?,
                        "isNull" => set_op(&mut op, FieldOperator::IsNull(map.next_value()?))?,
                        "atLeast" => set_op(&mut op, FieldOperator::AtLeast(map.next_value()?))?,
                        "atMost" => set_op(&mut op, FieldOperator::AtMost(map.next_value()?))?,
                        "lessThan" => set_op(&mut op, FieldOperator::LessThan(map.next_value()?))?,
                        "greaterThan" => {
                            set_op(&mut op, FieldOperator::GreaterThan(map.next_value()?))?
                        }
                        "startswith" if STRING_FUNCTIONS => {
                            set_op(&mut op, FieldOperator::StartsWith(map.next_value()?))?
                        }
                        "contains" if STRING_FUNCTIONS => {
                            set_op(&mut op, FieldOperator::Contains(map.next_value()?))?
                        }
                        "startswith" | "contains" => {
                            let _: serde::de::IgnoredAny = map.next_value()?;
                            return Err(de::Error::custom(
                                "predicate.test-not-allowed: string functions are only available in $filter",
                            ));
                        }
                        _ => {
                            return Err(de::Error::unknown_field(
                                &key,
                                &[
                                    "allOf",
                                    "anyOf",
                                    "not",
                                    "field",
                                    "output",
                                    "equals",
                                    "in",
                                    "isNull",
                                    "atLeast",
                                    "atMost",
                                    "lessThan",
                                    "greaterThan",
                                ],
                            ));
                        }
                    }
                }

                let has_leaf = field.is_some() || output.is_some() || op.is_some();
                let connective_count = usize::from(all_of.is_some())
                    + usize::from(any_of.is_some())
                    + usize::from(not_expr.is_some());

                if connective_count > 1 || (connective_count == 1 && has_leaf) {
                    return Err(de::Error::custom(
                        "predicate node must be exactly one of allOf, anyOf, not, or a leaf test",
                    ));
                }
                let inner = |items: Vec<Node<STRING_FUNCTIONS>>| {
                    items.into_iter().map(|node| node.0).collect()
                };
                if let Some(items) = all_of {
                    return Ok(PredicateExpr::AllOf(inner(items)));
                }
                if let Some(items) = any_of {
                    return Ok(PredicateExpr::AnyOf(inner(items)));
                }
                if let Some(node) = not_expr {
                    return Ok(PredicateExpr::Not(Box::new(node.0)));
                }

                let (subject_kind, subject) = match (field, output) {
                    (Some(f), None) => (SubjectKind::Field, f),
                    (None, Some(o)) => (SubjectKind::Output, o),
                    (Some(_), Some(_)) => {
                        return Err(de::Error::custom(
                            "leaf test must name either `field` or `output`, not both",
                        ));
                    }
                    (None, None) => {
                        return Err(de::Error::custom(
                            "predicate must contain allOf, anyOf, not, or a leaf test with `field` or `output`",
                        ));
                    }
                };
                let Some(operator) = op else {
                    return Err(de::Error::custom(
                        "leaf test must specify one operator (equals, in, isNull, atLeast, atMost, lessThan, or greaterThan)",
                    ));
                };
                Ok(PredicateExpr::Test(FieldTest {
                    subject_kind,
                    subject,
                    operator,
                }))
            }
        }

        fn set_op<E: de::Error>(
            slot: &mut Option<FieldOperator>,
            next: FieldOperator,
        ) -> Result<(), E> {
            if slot.is_some() {
                return Err(de::Error::custom(
                    "leaf test must specify exactly one operator",
                ));
            }
            *slot = Some(next);
            Ok(())
        }

        deserializer
            .deserialize_map(PredicateVisitor::<STRING_FUNCTIONS>)
            .map(Self)
    }
}

/// Parse a predicate from a `serde_json::Value` while preserving exact authored
/// paths and reporting `predicate.test-reserved` cleanly.
pub fn parse_json_value(
    value: &Value,
    base_path: &str,
) -> Result<PredicateExpr, PredicateDiagnostic> {
    parse_value_node(value, base_path)
}

fn parse_value_node(value: &Value, path: &str) -> Result<PredicateExpr, PredicateDiagnostic> {
    let Some(map) = value.as_object() else {
        return Err(PredicateDiagnostic::new(
            "predicate.syntax",
            path,
            "predicate must be a mapping",
        ));
    };
    if let Some(raw_list) = map.get("allOf") {
        if map.len() != 1 {
            return Err(PredicateDiagnostic::new(
                "predicate.syntax",
                path,
                "`allOf` cannot be combined with other keys",
            ));
        }
        let Some(items) = raw_list.as_array() else {
            return Err(PredicateDiagnostic::new(
                "predicate.syntax",
                join_key(path, "allOf"),
                "`allOf` must be a list",
            ));
        };
        let mut parsed = Vec::with_capacity(items.len());
        let group_path = join_key(path, "allOf");
        for (idx, item) in items.iter().enumerate() {
            parsed.push(parse_value_node(item, &join_index(&group_path, idx))?);
        }
        return Ok(PredicateExpr::AllOf(parsed));
    }
    if let Some(raw_list) = map.get("anyOf") {
        if map.len() != 1 {
            return Err(PredicateDiagnostic::new(
                "predicate.syntax",
                path,
                "`anyOf` cannot be combined with other keys",
            ));
        }
        let Some(items) = raw_list.as_array() else {
            return Err(PredicateDiagnostic::new(
                "predicate.syntax",
                join_key(path, "anyOf"),
                "`anyOf` must be a list",
            ));
        };
        let mut parsed = Vec::with_capacity(items.len());
        let group_path = join_key(path, "anyOf");
        for (idx, item) in items.iter().enumerate() {
            parsed.push(parse_value_node(item, &join_index(&group_path, idx))?);
        }
        return Ok(PredicateExpr::AnyOf(parsed));
    }
    if let Some(raw_inner) = map.get("not") {
        if map.len() != 1 {
            return Err(PredicateDiagnostic::new(
                "predicate.syntax",
                path,
                "`not` cannot be combined with other keys",
            ));
        }
        return Ok(PredicateExpr::Not(Box::new(parse_value_node(
            raw_inner,
            &join_key(path, "not"),
        )?)));
    }
    if map.contains_key("within") && !map.contains_key("field") && !map.contains_key("output") {
        return Err(PredicateDiagnostic::new(
            "predicate.test-reserved",
            join_key(path, "within"),
            "`within` is reserved and not yet supported",
        ));
    }
    let (subject_kind, subject) = match (map.get("field"), map.get("output")) {
        (Some(f), None) => (
            SubjectKind::Field,
            f.as_str()
                .ok_or_else(|| {
                    PredicateDiagnostic::new(
                        "predicate.syntax",
                        join_key(path, "field"),
                        "`field` must be a string identifier",
                    )
                })?
                .to_owned(),
        ),
        (None, Some(o)) => (
            SubjectKind::Output,
            o.as_str()
                .ok_or_else(|| {
                    PredicateDiagnostic::new(
                        "predicate.syntax",
                        join_key(path, "output"),
                        "`output` must be a string identifier",
                    )
                })?
                .to_owned(),
        ),
        (Some(_), Some(_)) => {
            return Err(PredicateDiagnostic::new(
                "predicate.syntax",
                path,
                "leaf test must name either `field` or `output`, not both",
            ));
        }
        (None, None) => {
            return Err(PredicateDiagnostic::new(
                "predicate.syntax",
                path,
                "predicate must contain `allOf`, `anyOf`, `not`, or a leaf test with `field` or `output`",
            ));
        }
    };
    let mut op: Option<FieldOperator> = None;
    for (key, val) in map {
        if key == "field" || key == "output" {
            continue;
        }
        let op_path = join_key(path, key);
        if op.is_some() {
            return Err(PredicateDiagnostic::new(
                "predicate.syntax",
                &op_path,
                "leaf test must specify exactly one operator",
            ));
        }
        op = Some(match key.as_str() {
            "equals" => FieldOperator::Equals(parse_operand_value(val, &op_path)?),
            "atLeast" => FieldOperator::AtLeast(parse_operand_value(val, &op_path)?),
            "atMost" => FieldOperator::AtMost(parse_operand_value(val, &op_path)?),
            "lessThan" => FieldOperator::LessThan(parse_operand_value(val, &op_path)?),
            "greaterThan" => FieldOperator::GreaterThan(parse_operand_value(val, &op_path)?),
            "isNull" => FieldOperator::IsNull(val.as_bool().ok_or_else(|| {
                PredicateDiagnostic::new(
                    "predicate.literal-type",
                    &op_path,
                    "`isNull` expects a boolean (`true` or `false`)",
                )
            })?),
            "in" => {
                let Some(arr) = val.as_array() else {
                    return Err(PredicateDiagnostic::new(
                        "predicate.syntax",
                        &op_path,
                        "`in` expects a list of scalar literals",
                    ));
                };
                let mut values = Vec::with_capacity(arr.len());
                for (i, item) in arr.iter().enumerate() {
                    let s = ScalarValue::from_json(item).ok_or_else(|| {
                        PredicateDiagnostic::new(
                            "predicate.literal-type",
                            join_index(&op_path, i),
                            "`in` items must be boolean, integer, or string literals",
                        )
                    })?;
                    values.push(s);
                }
                FieldOperator::In(values)
            }
            "startswith" | "contains" => {
                return Err(PredicateDiagnostic::new(
                    "predicate.test-not-allowed",
                    &op_path,
                    "string functions are only available in `$filter`",
                ));
            }
            "within" => {
                return Err(PredicateDiagnostic::new(
                    "predicate.test-reserved",
                    &op_path,
                    "`within` is reserved and not yet supported",
                ));
            }
            _ => {
                return Err(PredicateDiagnostic::new(
                    "predicate.syntax",
                    &op_path,
                    "unknown predicate operator",
                ));
            }
        });
    }
    let operator = op.ok_or_else(|| {
        PredicateDiagnostic::new(
            "predicate.syntax",
            path,
            "leaf test must specify one operator",
        )
    })?;
    Ok(PredicateExpr::Test(FieldTest {
        subject_kind,
        subject,
        operator,
    }))
}

fn parse_operand_value(value: &Value, path: &str) -> Result<Operand, PredicateDiagnostic> {
    if let Some(scalar) = ScalarValue::from_json(value) {
        return Ok(Operand::Literal(scalar));
    }
    let Some(map) = value.as_object() else {
        return Err(PredicateDiagnostic::new(
            "predicate.literal-type",
            path,
            "operand must be a scalar literal, `{input: <id>}`, or `{today: {...}}`",
        ));
    };
    if map.len() != 1 {
        return Err(PredicateDiagnostic::new(
            "predicate.syntax",
            path,
            "operand mapping must contain exactly one key (`input` or `today`)",
        ));
    }
    if let Some(raw_input) = map.get("input") {
        let id = raw_input.as_str().ok_or_else(|| {
            PredicateDiagnostic::new(
                "predicate.syntax",
                join_key(path, "input"),
                "`input` must be a string identifier",
            )
        })?;
        return Ok(Operand::Input(id.to_owned()));
    }
    if let Some(raw_today) = map.get("today") {
        let Some(today_map) = raw_today.as_object() else {
            return Err(PredicateDiagnostic::new(
                "predicate.syntax",
                join_key(path, "today"),
                "`today` must be a mapping (`{}`, `{offsetDays: n}`, or `{offsetMonths: n}`)",
            ));
        };
        let mut offset_days = None;
        let mut offset_months = None;
        for (k, v) in today_map {
            let p = join_key(&join_key(path, "today"), k);
            match k.as_str() {
                "offsetDays" => {
                    let n = v
                        .as_i64()
                        .and_then(|n| i32::try_from(n).ok())
                        .ok_or_else(|| {
                            PredicateDiagnostic::new(
                                "predicate.literal-type",
                                &p,
                                "`offsetDays` must be an integer between -365000 and 365000",
                            )
                        })?;
                    if !(MIN_TODAY_OFFSET_DAYS..=MAX_TODAY_OFFSET_DAYS).contains(&n) {
                        return Err(PredicateDiagnostic::new(
                            "predicate.literal-type",
                            &p,
                            "`offsetDays` must be between -365000 and 365000",
                        ));
                    }
                    offset_days = Some(n);
                }
                "offsetMonths" => {
                    let n = v
                        .as_i64()
                        .and_then(|n| i32::try_from(n).ok())
                        .ok_or_else(|| {
                            PredicateDiagnostic::new(
                                "predicate.literal-type",
                                &p,
                                "`offsetMonths` must be an integer between -12000 and 12000",
                            )
                        })?;
                    if !(MIN_TODAY_OFFSET_MONTHS..=MAX_TODAY_OFFSET_MONTHS).contains(&n) {
                        return Err(PredicateDiagnostic::new(
                            "predicate.literal-type",
                            &p,
                            "`offsetMonths` must be between -12000 and 12000",
                        ));
                    }
                    offset_months = Some(n);
                }
                _ => {
                    return Err(PredicateDiagnostic::new(
                        "predicate.syntax",
                        &p,
                        "unknown `today` key; expected `offsetDays` or `offsetMonths`",
                    ));
                }
            }
        }
        let offset = match (offset_days, offset_months) {
            (None, None) => TodayOffset::None,
            (Some(d), None) => TodayOffset::Days(d),
            (None, Some(m)) => TodayOffset::Months(m),
            (Some(_), Some(_)) => {
                return Err(PredicateDiagnostic::new(
                    "predicate.syntax",
                    join_key(path, "today"),
                    "`today` accepts `offsetDays` or `offsetMonths`, not both",
                ));
            }
        };
        return Ok(Operand::Today(offset));
    }
    Err(PredicateDiagnostic::new(
        "predicate.syntax",
        path,
        "operand mapping key must be `input` or `today`",
    ))
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for PredicateExpr {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("Predicate")
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        let _ = generator;
        let scalar = serde_json::json!({
            "oneOf": [
                { "type": "boolean" },
                { "type": "integer", "minimum": i64::MIN, "maximum": i64::MAX },
                { "type": "string" }
            ]
        });
        let local_id = serde_json::json!({
            "type": "string",
            "pattern": "^[a-z][a-z0-9_-]{0,63}$"
        });
        let described = |schema: &serde_json::Value, description: &str| {
            let mut schema = schema.clone();
            schema["description"] = description.into();
            schema
        };
        let operand = serde_json::json!({
            "oneOf": [
                scalar,
                {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["input"],
                    "properties": {
                        "input": described(
                            &local_id,
                            "Compare with this input, which must be required and of the same type."
                        )
                    }
                },
                {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["today"],
                    "properties": {
                        "today": {
                            "description": "Compare with today's date in the project's time zone. Only for a date.",
                            "type": "object",
                            "additionalProperties": false,
                            "properties": {
                                "offsetDays": {
                                    "description": "Move the date by this many days. A negative number goes back.",
                                    "type": "integer",
                                    "minimum": MIN_TODAY_OFFSET_DAYS,
                                    "maximum": MAX_TODAY_OFFSET_DAYS
                                },
                                "offsetMonths": {
                                    "description": "Move the date by this many months. A negative number goes back. A day the month does not have becomes its last day.",
                                    "type": "integer",
                                    "minimum": MIN_TODAY_OFFSET_MONTHS,
                                    "maximum": MAX_TODAY_OFFSET_MONTHS
                                }
                            },
                            "not": { "required": ["offsetDays", "offsetMonths"] }
                        }
                    }
                }
            ]
        });
        let leaf_subject = serde_json::json!({
            "oneOf": [
                { "required": ["field"], "not": { "required": ["output"] } },
                { "required": ["output"], "not": { "required": ["field"] } }
            ]
        });
        let leaf_op = serde_json::json!({
            "oneOf": [
                { "required": ["equals"] },
                { "required": ["in"] },
                { "required": ["isNull"] },
                { "required": ["atLeast"] },
                { "required": ["atMost"] },
                { "required": ["lessThan"] },
                { "required": ["greaterThan"] }
            ]
        });
        let schema = serde_json::json!({
            "title": "Predicate",
            "description": "A test that holds or does not. Use at most 16 single tests, nested at most 3 deep.",
            "oneOf": [
                {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["allOf"],
                    "properties": {
                        "allOf": {
                            "description": "Holds when every one of these tests holds.",
                            "type": "array",
                            "minItems": MIN_GROUP_SIZE,
                            "maxItems": MAX_GROUP_SIZE,
                            "items": { "$ref": "#/$defs/Predicate" }
                        }
                    }
                },
                {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["anyOf"],
                    "properties": {
                        "anyOf": {
                            "description": "Holds when at least one of these tests holds.",
                            "type": "array",
                            "minItems": MIN_GROUP_SIZE,
                            "maxItems": MAX_GROUP_SIZE,
                            "items": { "$ref": "#/$defs/Predicate" }
                        }
                    }
                },
                {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["not"],
                    "properties": {
                        "not": {
                            "description": "Holds when this test does not. A test on a missing value fails, so `not` around it holds.",
                            "$ref": "#/$defs/Predicate"
                        }
                    }
                },
                {
                    "type": "object",
                    "additionalProperties": false,
                    "allOf": [leaf_subject, leaf_op],
                    "properties": {
                        "field": described(
                            &local_id,
                            "The value to test, by the id of a field or input. When it is missing, every test except `isNull` fails."
                        ),
                        "output": described(
                            &local_id,
                            "The value to test, by the name of an answer from an Evidence provider. Use it only in a check of that Evidence."
                        ),
                        "equals": described(
                            &operand,
                            "Holds when the value is the same. Upper and lower case differ."
                        ),
                        "in": {
                            "description": "Holds when the value is one of these, from 1 to 32.",
                            "type": "array",
                            "minItems": MIN_IN_VALUES,
                            "maxItems": MAX_IN_VALUES,
                            "uniqueItems": true,
                            "items": scalar
                        },
                        "isNull": {
                            "description": "`true` holds when there is no value, `false` when there is one.",
                            "type": "boolean"
                        },
                        "atLeast": described(
                            &operand,
                            "Holds when the value is this or more. For a date, this day or later."
                        ),
                        "atMost": described(
                            &operand,
                            "Holds when the value is this or less. For a date, this day or earlier."
                        ),
                        "lessThan": described(
                            &operand,
                            "Holds when the value is less than this. For a date, before this day."
                        ),
                        "greaterThan": described(
                            &operand,
                            "Holds when the value is more than this. For a date, after this day."
                        )
                    }
                }
            ]
        });
        schemars::Schema::try_from(schema).expect("static Predicate schema is valid")
    }
}
