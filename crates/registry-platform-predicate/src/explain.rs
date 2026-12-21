// SPDX-License-Identifier: Apache-2.0
//! Plain-English rendering of predicates for `bregctl explain`.
//!
//! Negated leaves read `"<subject> is empty or is not ..."` so readers see the
//! null rule explicitly (#3522 D12).

use crate::ast::{FieldOperator, FieldTest, Operand, PredicateExpr, ScalarValue, TodayOffset};

/// Render a predicate expression as plain words.
pub fn explain_predicate(expr: &PredicateExpr) -> String {
    explain_nnf(&expr.to_nnf(), true)
}

/// Render a `requiredWhen` rule in plain words.
pub fn explain_required_when(field: &str, expr: &PredicateExpr) -> String {
    format!("{field} is required when {}", explain_predicate(expr))
}

/// Render an `allowedWhen` rule in plain words.
pub fn explain_allowed_when(field: &str, expr: &PredicateExpr) -> String {
    format!("{field} must be empty unless {}", explain_predicate(expr))
}

fn explain_nnf(expr: &PredicateExpr, top_level: bool) -> String {
    match expr {
        PredicateExpr::AllOf(items) => {
            let joined = items
                .iter()
                .map(|i| explain_nnf(i, false))
                .collect::<Vec<_>>()
                .join(", and ");
            if top_level {
                joined
            } else {
                format!("({joined})")
            }
        }
        PredicateExpr::AnyOf(items) => {
            let joined = items
                .iter()
                .map(|i| explain_nnf(i, false))
                .collect::<Vec<_>>()
                .join(" or ");
            if top_level {
                joined
            } else {
                format!("({joined})")
            }
        }
        PredicateExpr::Not(inner) => match inner.as_ref() {
            PredicateExpr::Test(test) => explain_negated_leaf(test),
            other => format!("not ({})", explain_nnf(other, false)),
        },
        PredicateExpr::Test(test) => explain_positive_leaf(test),
    }
}

fn explain_positive_leaf(test: &FieldTest) -> String {
    let s = &test.subject;
    match &test.operator {
        FieldOperator::Equals(op) => match op {
            Operand::Input(id) => format!("{s} equals the {id} input"),
            _ => format!("{s} is {}", explain_operand(op)),
        },
        FieldOperator::In(values) => {
            let formatted = format_list(values);
            format!("{s} is {formatted}")
        }
        FieldOperator::IsNull(true) => format!("{s} is empty"),
        FieldOperator::IsNull(false) => format!("{s} is present"),
        FieldOperator::AtLeast(op) => format!("{s} is at least {}", explain_operand(op)),
        FieldOperator::AtMost(op) => format!("{s} is at most {}", explain_operand(op)),
        FieldOperator::LessThan(op) => format!("{s} is less than {}", explain_operand(op)),
        FieldOperator::GreaterThan(op) => format!("{s} is greater than {}", explain_operand(op)),
        FieldOperator::StartsWith(prefix) => format!("{s} starts with {prefix}"),
        FieldOperator::Contains(needle) => format!("{s} contains {needle}"),
        FieldOperator::Within(_) => format!("{s} is within a reserved hierarchy"),
    }
}

fn explain_negated_leaf(test: &FieldTest) -> String {
    let s = &test.subject;
    match &test.operator {
        FieldOperator::Equals(op) => format!("{s} is empty or is not {}", explain_operand(op)),
        FieldOperator::In(values) => {
            format!("{s} is empty or is not {}", format_list(values))
        }
        FieldOperator::IsNull(true) => format!("{s} is present"),
        FieldOperator::IsNull(false) => format!("{s} is empty"),
        FieldOperator::AtLeast(op) => {
            format!("{s} is empty or is less than {}", explain_operand(op))
        }
        FieldOperator::AtMost(op) => {
            format!("{s} is empty or is greater than {}", explain_operand(op))
        }
        FieldOperator::LessThan(op) => {
            format!("{s} is empty or is at least {}", explain_operand(op))
        }
        FieldOperator::GreaterThan(op) => {
            format!("{s} is empty or is at most {}", explain_operand(op))
        }
        FieldOperator::StartsWith(prefix) => {
            format!("{s} is empty or does not start with {prefix}")
        }
        FieldOperator::Contains(needle) => format!("{s} is empty or does not contain {needle}"),
        FieldOperator::Within(_) => format!("{s} is not within a reserved hierarchy"),
    }
}

fn explain_operand(operand: &Operand) -> String {
    match operand {
        Operand::Literal(scalar) => explain_scalar(scalar),
        Operand::Input(id) => format!("the {id} input"),
        Operand::Today(TodayOffset::None) => "today".to_owned(),
        Operand::Today(TodayOffset::Days(d)) if *d == 0 => "today".to_owned(),
        Operand::Today(TodayOffset::Days(d)) if *d > 0 => format!("today plus {d} days"),
        Operand::Today(TodayOffset::Days(d)) => format!("today minus {} days", d.unsigned_abs()),
        Operand::Today(TodayOffset::Months(m)) if *m == 0 => "today".to_owned(),
        Operand::Today(TodayOffset::Months(m)) if *m > 0 => format!("today plus {m} months"),
        Operand::Today(TodayOffset::Months(m)) => {
            format!("today minus {} months", m.unsigned_abs())
        }
    }
}

fn explain_scalar(scalar: &ScalarValue) -> String {
    match scalar {
        ScalarValue::Boolean(b) => b.to_string(),
        ScalarValue::Integer(n) => n.to_string(),
        ScalarValue::String(s) => s.clone(),
    }
}

fn format_list(values: &[ScalarValue]) -> String {
    let parts = values.iter().map(explain_scalar).collect::<Vec<_>>();
    match parts.as_slice() {
        [] => "nothing".to_owned(),
        [only] => only.clone(),
        [a, b] => format!("{a} or {b}"),
        _ => {
            let last = parts.last().unwrap();
            let head = &parts[..parts.len() - 1];
            format!("{}, or {last}", head.join(", "))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::{FieldOperator, FieldTest, Operand, PredicateExpr, ScalarValue, SubjectKind};

    #[test]
    fn explains_negation_and_connectives_in_words() {
        let expr = PredicateExpr::AnyOf(vec![
            PredicateExpr::Test(FieldTest {
                subject_kind: SubjectKind::Field,
                subject: "status".to_owned(),
                operator: FieldOperator::IsNull(true),
            }),
            PredicateExpr::Not(Box::new(PredicateExpr::Test(FieldTest {
                subject_kind: SubjectKind::Field,
                subject: "status".to_owned(),
                operator: FieldOperator::Equals(Operand::Literal(ScalarValue::String(
                    "revoked".to_owned(),
                ))),
            }))),
        ]);
        assert_eq!(
            explain_predicate(&expr),
            "status is empty or status is empty or is not revoked"
        );

        let guard = PredicateExpr::AllOf(vec![
            PredicateExpr::Test(FieldTest {
                subject_kind: SubjectKind::Field,
                subject: "status".to_owned(),
                operator: FieldOperator::Equals(Operand::Literal(ScalarValue::String(
                    "active".to_owned(),
                ))),
            }),
            PredicateExpr::Test(FieldTest {
                subject_kind: SubjectKind::Field,
                subject: "jurisdiction".to_owned(),
                operator: FieldOperator::Equals(Operand::Input("jurisdiction".to_owned())),
            }),
        ]);
        assert_eq!(
            explain_predicate(&guard),
            "status is active, and jurisdiction equals the jurisdiction input"
        );
    }

    #[test]
    fn explains_field_rules() {
        let married = PredicateExpr::Test(FieldTest {
            subject_kind: SubjectKind::Field,
            subject: "marital-status".to_owned(),
            operator: FieldOperator::In(vec![
                ScalarValue::String("married".to_owned()),
                ScalarValue::String("civil-partnership".to_owned()),
            ]),
        });
        assert_eq!(
            explain_required_when("spouse-name", &married),
            "spouse-name is required when marital-status is married or civil-partnership"
        );
        let deceased = PredicateExpr::Test(FieldTest {
            subject_kind: SubjectKind::Field,
            subject: "vital-status".to_owned(),
            operator: FieldOperator::Equals(Operand::Literal(ScalarValue::String(
                "deceased".to_owned(),
            ))),
        });
        assert_eq!(
            explain_allowed_when("date-of-death", &deceased),
            "date-of-death must be empty unless vital-status is deceased"
        );
    }
}
