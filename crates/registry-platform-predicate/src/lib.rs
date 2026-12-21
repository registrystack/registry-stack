// SPDX-License-Identifier: Apache-2.0
//! Product-neutral predicate language shared by Registry Stack products.

pub mod ast;
pub mod decimal;
pub mod diagnostic;
pub mod eval;
pub mod explain;
pub mod filter;
pub mod fixtures;
pub mod timestamp;
pub mod typecheck;

pub use ast::{
    parse_json_value, FieldOperator, FieldTest, Operand, OperandKind, PredicateExpr, ScalarValue,
    SubjectKind, TestKind, TodayOffset, MAX_CONNECTIVE_DEPTH, MAX_GROUP_SIZE, MAX_IN_VALUES,
    MAX_LEAVES, MAX_TODAY_OFFSET_DAYS, MAX_TODAY_OFFSET_MONTHS, MIN_GROUP_SIZE, MIN_IN_VALUES,
    MIN_TODAY_OFFSET_DAYS, MIN_TODAY_OFFSET_MONTHS,
};
pub use decimal::DecimalValue;
pub use diagnostic::PredicateDiagnostic;
pub use eval::{
    allowed_when_satisfied, evaluate_checked, evaluate_expr, partial_eval_const,
    required_when_satisfied, EvalContext,
};
pub use explain::{explain_allowed_when, explain_predicate, explain_required_when};
pub use filter::{parse_filter, FilterParseError};
pub use timestamp::parse_timestamp_micros;
pub use typecheck::{
    typecheck, CheckedPredicate, InputSpec, NeutralType, SiteProfile, SubjectCatalog, SubjectSpec,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{data_literals_to_json_map, load_core_fixtures};

    #[test]
    fn runs_shared_conformance_fixtures() {
        let suite = load_core_fixtures();
        assert!(!suite.cases.is_empty());

        for case in &suite.cases {
            let catalog = case.catalog();
            let profile = case.profile();
            let today = case.parsed_today();
            let inputs_json = case.inputs.as_ref().map(data_literals_to_json_map);
            let ctx = match (&inputs_json, today) {
                (Some(inputs), t) => EvalContext::with_inputs_and_today(inputs, t),
                (None, Some(t)) => EvalContext::with_today(t),
                (None, None) => EvalContext::empty(),
            };

            if let Some(expected_code) = &case.refused {
                let parsed = case.parsed_predicate();
                let got_code = match parsed {
                    Err(code) => Some(code),
                    Ok(Some(expr)) => typecheck(&expr, &catalog, &profile, "predicate")
                        .err()
                        .and_then(|errs| errs.first().map(|e| e.code.to_owned())),
                    Ok(None) => None,
                };
                assert_eq!(
                    got_code.as_deref(),
                    Some(expected_code.as_str()),
                    "fixture case `{}` refusal mismatch",
                    case.id
                );
                continue;
            }

            if let Some(rule) = &case.required_when {
                let expr = parse_json_value(&rule.when, "requiredWhen").expect("valid rule");
                let checked = typecheck(
                    &expr,
                    &catalog,
                    &SiteProfile::literal_fields("rule"),
                    "requiredWhen",
                )
                .expect("rule typechecks");
                for row_case in &case.rows {
                    let row = data_literals_to_json_map(&row_case.row);
                    let got = required_when_satisfied(&checked, &rule.field, &row, &ctx);
                    assert_eq!(
                        got, row_case.expect,
                        "fixture case `{}` requiredWhen row mismatch: {:?}",
                        case.id, row_case.row
                    );
                }
                continue;
            }

            if let Some(rule) = &case.allowed_when {
                let expr = parse_json_value(&rule.when, "allowedWhen").expect("valid rule");
                let checked = typecheck(
                    &expr,
                    &catalog,
                    &SiteProfile::literal_fields("rule"),
                    "allowedWhen",
                )
                .expect("rule typechecks");
                for row_case in &case.rows {
                    let row = data_literals_to_json_map(&row_case.row);
                    let got = allowed_when_satisfied(&checked, &rule.field, &row, &ctx);
                    assert_eq!(
                        got, row_case.expect,
                        "fixture case `{}` allowedWhen row mismatch: {:?}",
                        case.id, row_case.row
                    );
                }
                continue;
            }

            let expr = case
                .parsed_predicate()
                .expect("predicate parses")
                .expect("predicate present");
            if let Some(filter_str) = &case.filter {
                let parsed_filter = parse_filter(filter_str).expect("filter parses");
                assert_eq!(
                    parsed_filter, expr,
                    "fixture case `{}` filter AST mismatch",
                    case.id
                );
            }
            let checked =
                typecheck(&expr, &catalog, &profile, "predicate").expect("predicate typechecks");
            for row_case in &case.rows {
                let row = data_literals_to_json_map(&row_case.row);
                let got = evaluate_checked(&checked, &row, &ctx);
                assert_eq!(
                    got, row_case.expect,
                    "fixture case `{}` row mismatch: {:?}",
                    case.id, row_case.row
                );
            }
        }
    }

    #[test]
    fn predicate_schema_compiles_with_jsonschema() {
        #[cfg(feature = "schema")]
        {
            let schema = schemars::schema_for!(PredicateExpr);
            let mut value = serde_json::to_value(&schema).unwrap();
            let mut root = value.clone();
            root.as_object_mut().unwrap().remove("$defs");
            root.as_object_mut().unwrap().remove("$schema");
            value
                .as_object_mut()
                .unwrap()
                .entry("$defs")
                .or_insert_with(|| serde_json::json!({}))
                .as_object_mut()
                .unwrap()
                .entry("Predicate")
                .or_insert(root);
            let compiled = jsonschema::JSONSchema::options()
                .with_draft(jsonschema::Draft::Draft202012)
                .compile(&value)
                .expect("valid JSON Schema");
            assert!(compiled.is_valid(&serde_json::json!({
                "field": "status",
                "equals": "active"
            })));
            assert!(compiled.is_valid(&serde_json::json!({
                "allOf": [
                    {"field": "status", "equals": "active"},
                    {"field": "date-of-birth", "atLeast": {"today": {"offsetMonths": -12}}}
                ]
            })));
            assert!(!compiled.is_valid(&serde_json::json!({
                "field": "status",
                "within": "node-1"
            })));
        }
    }
}
