// SPDX-License-Identifier: Apache-2.0
//! Two-valued Rust evaluator for [`CheckedPredicate`] and [`PredicateExpr`].
//!
//! Null rule: any test on a null, missing, or wrongly typed value evaluates to
//! `false`, except `isNull: true` (and `isNull: false` returns `true` only when
//! the value is present and non-null). Text equality is exact UTF-8 byte
//! equality with no normalization. Decimals compare numerically. Timestamps
//! compare at PostgreSQL microsecond precision.

use crate::ast::{FieldOperator, FieldTest, Operand, PredicateExpr, ScalarValue};
use crate::decimal::DecimalValue;
use crate::timestamp::parse_timestamp_micros;
use crate::typecheck::{CheckedPredicate, NeutralType};
use serde_json::{Map, Value};
use std::cmp::Ordering;
use std::collections::BTreeMap;

/// Evaluation context carrying inputs and the host-supplied local calendar date.
#[derive(Clone, Debug, Default)]
pub struct EvalContext<'a> {
    pub inputs: Option<&'a Map<String, Value>>,
    pub today: Option<chrono::NaiveDate>,
}

impl<'a> EvalContext<'a> {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn with_today(today: chrono::NaiveDate) -> Self {
        Self {
            inputs: None,
            today: Some(today),
        }
    }

    pub fn with_inputs_and_today(
        inputs: &'a Map<String, Value>,
        today: Option<chrono::NaiveDate>,
    ) -> Self {
        Self {
            inputs: Some(inputs),
            today,
        }
    }
}

/// Evaluate a [`CheckedPredicate`] against a row (or snapshot/output map).
pub fn evaluate_checked(
    predicate: &CheckedPredicate,
    row: &Map<String, Value>,
    ctx: &EvalContext<'_>,
) -> bool {
    evaluate_expr(&predicate.expr, &predicate.subject_types, row, ctx)
}

/// Evaluate a raw [`PredicateExpr`] given subject types.
pub fn evaluate_expr(
    expr: &PredicateExpr,
    subject_types: &BTreeMap<String, NeutralType>,
    row: &Map<String, Value>,
    ctx: &EvalContext<'_>,
) -> bool {
    match expr {
        PredicateExpr::AllOf(items) => items
            .iter()
            .all(|item| evaluate_expr(item, subject_types, row, ctx)),
        PredicateExpr::AnyOf(items) => items
            .iter()
            .any(|item| evaluate_expr(item, subject_types, row, ctx)),
        PredicateExpr::Not(inner) => !evaluate_expr(inner, subject_types, row, ctx),
        PredicateExpr::Test(test) => evaluate_test(test, subject_types, row, ctx),
    }
}

fn evaluate_test(
    test: &FieldTest,
    subject_types: &BTreeMap<String, NeutralType>,
    row: &Map<String, Value>,
    ctx: &EvalContext<'_>,
) -> bool {
    let raw = row.get(&test.subject);
    match &test.operator {
        FieldOperator::IsNull(want_null) => {
            let is_null = matches!(raw, None | Some(Value::Null));
            is_null == *want_null
        }
        other => {
            let Some(actual) = raw else {
                return false;
            };
            if actual.is_null() {
                return false;
            }
            let Some(&ty) = subject_types.get(&test.subject) else {
                return false;
            };
            match other {
                FieldOperator::Equals(operand) => resolve_operand(operand, ctx)
                    .is_some_and(|expected| values_equal(actual, &expected, ty)),
                FieldOperator::In(values) => values
                    .iter()
                    .any(|expected| values_equal(actual, &expected.to_json(), ty)),
                FieldOperator::AtLeast(operand) => resolve_operand(operand, ctx)
                    .and_then(|bound| compare_values(actual, &bound, ty))
                    .is_some_and(Ordering::is_ge),
                FieldOperator::AtMost(operand) => resolve_operand(operand, ctx)
                    .and_then(|bound| compare_values(actual, &bound, ty))
                    .is_some_and(Ordering::is_le),
                FieldOperator::LessThan(operand) => resolve_operand(operand, ctx)
                    .and_then(|bound| compare_values(actual, &bound, ty))
                    .is_some_and(Ordering::is_lt),
                FieldOperator::GreaterThan(operand) => resolve_operand(operand, ctx)
                    .and_then(|bound| compare_values(actual, &bound, ty))
                    .is_some_and(Ordering::is_gt),
                FieldOperator::StartsWith(prefix) => {
                    ty.is_text_like()
                        && actual
                            .as_str()
                            .is_some_and(|s| s.to_lowercase().starts_with(&prefix.to_lowercase()))
                }
                FieldOperator::Contains(needle) => {
                    ty.is_text_like()
                        && actual
                            .as_str()
                            .is_some_and(|s| s.to_lowercase().contains(&needle.to_lowercase()))
                }
                FieldOperator::Within(_) => false,
                FieldOperator::IsNull(_) => unreachable!(),
            }
        }
    }
}

fn resolve_operand(operand: &Operand, ctx: &EvalContext<'_>) -> Option<Value> {
    match operand {
        Operand::Literal(scalar) => Some(scalar.to_json()),
        Operand::Input(id) => ctx.inputs?.get(id).cloned().filter(|v| !v.is_null()),
        Operand::Today(offset) => {
            let today = ctx.today?;
            let shifted = offset.resolve(today)?;
            Some(Value::String(shifted.format("%Y-%m-%d").to_string()))
        }
    }
}

fn values_equal(actual: &Value, expected: &Value, ty: NeutralType) -> bool {
    match ty {
        NeutralType::Boolean => match (actual.as_bool(), expected.as_bool()) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        },
        NeutralType::Int64 => match (actual.as_i64(), expected.as_i64()) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        },
        NeutralType::String
        | NeutralType::Text
        | NeutralType::VocabularyCode
        | NeutralType::Uuid
        | NeutralType::Reference => match (actual.as_str(), expected.as_str()) {
            (Some(a), Some(b)) => a.as_bytes() == b.as_bytes(),
            _ => false,
        },
        NeutralType::Decimal => match (actual.as_str(), expected.as_str()) {
            (Some(a), Some(b)) => DecimalValue::parse(a)
                .zip(DecimalValue::parse(b))
                .is_some_and(|(a, b)| a == b),
            _ => false,
        },
        NeutralType::Date => match (actual.as_str(), expected.as_str()) {
            (Some(a), Some(b)) => parse_date(a)
                .zip(parse_date(b))
                .is_some_and(|(a, b)| a == b),
            _ => false,
        },
        NeutralType::Timestamp => match (actual.as_str(), expected.as_str()) {
            (Some(a), Some(b)) => parse_timestamp_micros(a)
                .zip(parse_timestamp_micros(b))
                .is_some_and(|(a, b)| a == b),
            _ => false,
        },
        NeutralType::Structured | NeutralType::Geometry => false,
    }
}

fn compare_values(actual: &Value, bound: &Value, ty: NeutralType) -> Option<Ordering> {
    match ty {
        NeutralType::Int64 => Some(actual.as_i64()?.cmp(&bound.as_i64()?)),
        NeutralType::Decimal => {
            let a = DecimalValue::parse(actual.as_str()?)?;
            let b = DecimalValue::parse(bound.as_str()?)?;
            Some(a.cmp(&b))
        }
        NeutralType::Date => Some(parse_date(actual.as_str()?)?.cmp(&parse_date(bound.as_str()?)?)),
        NeutralType::Timestamp => Some(
            parse_timestamp_micros(actual.as_str()?)?
                .cmp(&parse_timestamp_micros(bound.as_str()?)?),
        ),
        _ => None,
    }
}

fn parse_date(value: &str) -> Option<chrono::NaiveDate> {
    if value.len() != 10 {
        return None;
    }
    chrono::NaiveDate::parse_from_str(value, "%Y-%m-%d").ok()
}

/// Evaluate a conditional `requiredWhen` rule against a row.
///
/// The field must hold a non-null value whenever the predicate evaluates to `true`.
pub fn required_when_satisfied(
    predicate: &CheckedPredicate,
    governed_field: &str,
    row: &Map<String, Value>,
    ctx: &EvalContext<'_>,
) -> bool {
    if !evaluate_checked(predicate, row, ctx) {
        return true;
    }
    !matches!(row.get(governed_field), None | Some(Value::Null))
}

/// Evaluate a conditional `allowedWhen` rule against a row.
///
/// The field must be empty (null or absent) whenever the predicate evaluates to `false`.
pub fn allowed_when_satisfied(
    predicate: &CheckedPredicate,
    governed_field: &str,
    row: &Map<String, Value>,
    ctx: &EvalContext<'_>,
) -> bool {
    if evaluate_checked(predicate, row, ctx) {
        return true;
    }
    matches!(row.get(governed_field), None | Some(Value::Null))
}

/// Partially evaluate `expr` under literal field substitutions (for checking
/// whether an Action's literal writes falsify a `current-revision` guard).
///
/// Returns `Some(true)` / `Some(false)` when the writes force a constant result,
/// or `None` if any needed field or operand is not statically known.
pub fn partial_eval_const(
    expr: &PredicateExpr,
    subject_types: &BTreeMap<String, NeutralType>,
    writes: &BTreeMap<String, Option<ScalarValue>>,
) -> Option<bool> {
    match expr {
        PredicateExpr::AllOf(items) => {
            let mut unknown = false;
            for item in items {
                match partial_eval_const(item, subject_types, writes) {
                    Some(false) => return Some(false),
                    Some(true) => {}
                    None => unknown = true,
                }
            }
            if unknown {
                None
            } else {
                Some(true)
            }
        }
        PredicateExpr::AnyOf(items) => {
            let mut unknown = false;
            for item in items {
                match partial_eval_const(item, subject_types, writes) {
                    Some(true) => return Some(true),
                    Some(false) => {}
                    None => unknown = true,
                }
            }
            if unknown {
                None
            } else {
                Some(false)
            }
        }
        PredicateExpr::Not(inner) => partial_eval_const(inner, subject_types, writes).map(|b| !b),
        PredicateExpr::Test(test) => {
            let written = writes.get(&test.subject)?;
            let mut row = Map::new();
            match written {
                Some(scalar) => {
                    row.insert(test.subject.clone(), scalar.to_json());
                }
                None => {
                    row.insert(test.subject.clone(), Value::Null);
                }
            }
            // Dynamic operands (`input`, `today`) cannot be folded statically.
            if matches!(
                test.operator.operand(),
                Some(Operand::Input(_) | Operand::Today(_))
            ) {
                return None;
            }
            Some(evaluate_test(
                test,
                subject_types,
                &row,
                &EvalContext::empty(),
            ))
        }
    }
}
