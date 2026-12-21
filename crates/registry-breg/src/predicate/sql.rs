// SPDX-License-Identifier: Apache-2.0
//! PostgreSQL SQL renderer for `registry-platform-predicate` trees (#3522 D5, D7).
//!
//! - Pushes `not` down to leaves via De Morgan (`to_nnf`).
//! - Keeps positive leaves as plain, indexable SQL comparisons.
//! - Renders negated leaves null-safely (`IS DISTINCT FROM`, or `NOT coalesce(..., false)`).
//! - Wraps `CHECK` and selected-boolean expressions in `IS TRUE`; omits outer
//!   `IS TRUE` for `WHERE` and partial unique index predicates.
//! - Resolves `{today}` in Rust as a bound `$n::date` parameter (SQL never reads a clock).

use crate::contract::FieldTypeSource;
use registry_platform_predicate::{FieldOperator, FieldTest, Operand, PredicateExpr, ScalarValue};
use std::collections::BTreeMap;

/// A bound parameter produced alongside rendered SQL.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SqlBoundValue {
    Text(String),
    Date(chrono::NaiveDate),
}

/// Maps a logical field identifier to its SQL expression and declared type.
pub struct SqlColumnResolver<'a> {
    pub resolve: &'a dyn Fn(&str) -> Option<(String, FieldTypeSource)>,
    pub inputs: Option<&'a serde_json::Map<String, serde_json::Value>>,
    pub today: Option<chrono::NaiveDate>,
}

/// Rendered SQL fragment plus ordered bound parameters.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SqlPredicate {
    pub sql: String,
    pub params: Vec<SqlBoundValue>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SqlRenderError {
    UnknownField(String),
    MissingInput(String),
    MissingToday,
    InvalidOperand,
    UnsupportedLiteralMode,
}

/// Render a predicate for a `WHERE` clause or partial unique index (no outer `IS TRUE`).
pub fn render_where_sql(
    expr: &PredicateExpr,
    resolver: &SqlColumnResolver<'_>,
    param_offset: usize,
    inline_literals: bool,
) -> Result<SqlPredicate, SqlRenderError> {
    let mut params = Vec::new();
    let sql = render_node(
        &expr.to_nnf(),
        resolver,
        param_offset,
        inline_literals,
        &mut params,
    )?;
    Ok(SqlPredicate { sql, params })
}

/// Render a predicate as a two-valued boolean expression suitable for `SELECT`
/// columns and `CHECK` constraints (`(<expr>) IS TRUE`).
pub fn render_select_bool_sql(
    expr: &PredicateExpr,
    resolver: &SqlColumnResolver<'_>,
    param_offset: usize,
    inline_literals: bool,
) -> Result<SqlPredicate, SqlRenderError> {
    let rendered = render_where_sql(expr, resolver, param_offset, inline_literals)?;
    Ok(SqlPredicate {
        sql: format!("({}) IS TRUE", rendered.sql),
        params: rendered.params,
    })
}

/// Render a PostgreSQL `CHECK` expression for `#3523` (`requiredWhen` / `allowedWhen`).
///
/// - `requiredWhen`: `(<pred>) IS NOT TRUE OR "<col>" IS NOT NULL`
/// - `allowedWhen`: `(<pred>) IS TRUE OR "<col>" IS NULL`
pub fn render_check_sql(
    expr: &PredicateExpr,
    governed_col_sql: &str,
    required_when: bool,
    resolver: &SqlColumnResolver<'_>,
) -> Result<String, SqlRenderError> {
    let rendered = render_where_sql(expr, resolver, 0, true)?;
    if required_when {
        Ok(format!(
            "({}) IS NOT TRUE OR {} IS NOT NULL",
            rendered.sql, governed_col_sql
        ))
    } else {
        Ok(format!(
            "({}) IS TRUE OR {} IS NULL",
            rendered.sql, governed_col_sql
        ))
    }
}

fn render_node(
    expr: &PredicateExpr,
    resolver: &SqlColumnResolver<'_>,
    offset: usize,
    inline: bool,
    params: &mut Vec<SqlBoundValue>,
) -> Result<String, SqlRenderError> {
    match expr {
        PredicateExpr::AllOf(items) => {
            let mut parts = Vec::with_capacity(items.len());
            for item in items {
                parts.push(render_node(item, resolver, offset, inline, params)?);
            }
            Ok(format!("({})", parts.join(" AND ")))
        }
        PredicateExpr::AnyOf(items) => {
            let mut parts = Vec::with_capacity(items.len());
            for item in items {
                parts.push(render_node(item, resolver, offset, inline, params)?);
            }
            Ok(format!("({})", parts.join(" OR ")))
        }
        PredicateExpr::Not(inner) => match inner.as_ref() {
            PredicateExpr::Test(test) => {
                render_negated_leaf(test, resolver, offset, inline, params)
            }
            other => {
                let inner_sql = render_node(other, resolver, offset, inline, params)?;
                Ok(format!("NOT coalesce({inner_sql}, false)"))
            }
        },
        PredicateExpr::Test(test) => render_positive_leaf(test, resolver, offset, inline, params),
    }
}

fn render_positive_leaf(
    test: &FieldTest,
    resolver: &SqlColumnResolver<'_>,
    offset: usize,
    inline: bool,
    params: &mut Vec<SqlBoundValue>,
) -> Result<String, SqlRenderError> {
    let (col_sql, field_type) = (resolver.resolve)(&test.subject)
        .ok_or_else(|| SqlRenderError::UnknownField(test.subject.clone()))?;
    match &test.operator {
        FieldOperator::IsNull(true) => Ok(format!("{col_sql} IS NULL")),
        FieldOperator::IsNull(false) => Ok(format!("{col_sql} IS NOT NULL")),
        FieldOperator::Equals(operand) => {
            match render_operand(operand, &field_type, resolver, offset, inline, params)? {
                Some(rhs) => Ok(format!("{col_sql} = {rhs}")),
                None => Ok("FALSE".to_owned()),
            }
        }
        FieldOperator::AtLeast(operand) => {
            match render_operand(operand, &field_type, resolver, offset, inline, params)? {
                Some(rhs) => Ok(format!("{col_sql} >= {rhs}")),
                None => Ok("FALSE".to_owned()),
            }
        }
        FieldOperator::AtMost(operand) => {
            match render_operand(operand, &field_type, resolver, offset, inline, params)? {
                Some(rhs) => Ok(format!("{col_sql} <= {rhs}")),
                None => Ok("FALSE".to_owned()),
            }
        }
        FieldOperator::LessThan(operand) => {
            match render_operand(operand, &field_type, resolver, offset, inline, params)? {
                Some(rhs) => Ok(format!("{col_sql} < {rhs}")),
                None => Ok("FALSE".to_owned()),
            }
        }
        FieldOperator::GreaterThan(operand) => {
            match render_operand(operand, &field_type, resolver, offset, inline, params)? {
                Some(rhs) => Ok(format!("{col_sql} > {rhs}")),
                None => Ok("FALSE".to_owned()),
            }
        }
        FieldOperator::In(values) => {
            let mut rendered = Vec::with_capacity(values.len());
            for v in values {
                rendered.push(render_scalar(v, &field_type, offset, inline, params)?);
            }
            Ok(format!("{col_sql} IN ({})", rendered.join(", ")))
        }
        FieldOperator::StartsWith(prefix) => {
            let pat = format!("{}%", escape_like(prefix));
            let rhs = push_text_or_inline(&pat, "text", offset, inline, params);
            Ok(format!("{col_sql} ILIKE {rhs} ESCAPE '\\'"))
        }
        FieldOperator::Contains(needle) => {
            let pat = format!("%{}%", escape_like(needle));
            let rhs = push_text_or_inline(&pat, "text", offset, inline, params);
            Ok(format!("{col_sql} ILIKE {rhs} ESCAPE '\\'"))
        }
        FieldOperator::Within(_) => Err(SqlRenderError::InvalidOperand),
    }
}

fn render_negated_leaf(
    test: &FieldTest,
    resolver: &SqlColumnResolver<'_>,
    offset: usize,
    inline: bool,
    params: &mut Vec<SqlBoundValue>,
) -> Result<String, SqlRenderError> {
    let (col_sql, field_type) = (resolver.resolve)(&test.subject)
        .ok_or_else(|| SqlRenderError::UnknownField(test.subject.clone()))?;
    match &test.operator {
        FieldOperator::IsNull(true) => Ok(format!("{col_sql} IS NOT NULL")),
        FieldOperator::IsNull(false) => Ok(format!("{col_sql} IS NULL")),
        FieldOperator::Equals(operand) => {
            match render_operand(operand, &field_type, resolver, offset, inline, params)? {
                Some(rhs) => Ok(format!("{col_sql} IS DISTINCT FROM {rhs}")),
                None => Ok("TRUE".to_owned()),
            }
        }
        other => {
            let positive = render_positive_leaf(
                &FieldTest {
                    subject_kind: test.subject_kind,
                    subject: test.subject.clone(),
                    operator: other.clone(),
                },
                resolver,
                offset,
                inline,
                params,
            )?;
            Ok(format!("NOT coalesce({positive}, false)"))
        }
    }
}

fn render_operand(
    operand: &Operand,
    field_type: &FieldTypeSource,
    resolver: &SqlColumnResolver<'_>,
    offset: usize,
    inline: bool,
    params: &mut Vec<SqlBoundValue>,
) -> Result<Option<String>, SqlRenderError> {
    match operand {
        Operand::Literal(scalar) => {
            render_scalar(scalar, field_type, offset, inline, params).map(Some)
        }
        Operand::Input(input_id) => {
            if inline {
                return Err(SqlRenderError::UnsupportedLiteralMode);
            }
            let inputs = resolver
                .inputs
                .ok_or_else(|| SqlRenderError::MissingInput(input_id.clone()))?;
            let Some(value) = inputs.get(input_id) else {
                return Ok(None);
            };
            if value.is_null() {
                return Ok(None);
            }
            let text = match value {
                serde_json::Value::Bool(b) => b.to_string(),
                serde_json::Value::Number(n) => n.to_string(),
                serde_json::Value::String(s) => s.clone(),
                _ => return Err(SqlRenderError::InvalidOperand),
            };
            Ok(Some(push_text_or_inline(
                &text,
                postgres_cast(field_type),
                offset,
                false,
                params,
            )))
        }
        Operand::Today(today_offset) => {
            if inline {
                return Err(SqlRenderError::UnsupportedLiteralMode);
            }
            let today = resolver.today.ok_or(SqlRenderError::MissingToday)?;
            let shifted = today_offset
                .resolve(today)
                .ok_or(SqlRenderError::MissingToday)?;
            params.push(SqlBoundValue::Date(shifted));
            let idx = offset + params.len();
            Ok(Some(format!("${idx}::date")))
        }
    }
}

fn render_scalar(
    scalar: &ScalarValue,
    field_type: &FieldTypeSource,
    offset: usize,
    inline: bool,
    params: &mut Vec<SqlBoundValue>,
) -> Result<String, SqlRenderError> {
    let text = match scalar {
        ScalarValue::Boolean(b) => b.to_string(),
        ScalarValue::Integer(n) => n.to_string(),
        ScalarValue::String(s) => s.clone(),
    };
    let cast = postgres_cast(field_type);
    Ok(push_text_or_inline(&text, cast, offset, inline, params))
}

fn push_text_or_inline(
    text: &str,
    cast: &str,
    offset: usize,
    inline: bool,
    params: &mut Vec<SqlBoundValue>,
) -> String {
    if inline {
        let escaped = text.replace('\'', "''");
        if cast == "text" {
            format!("'{escaped}'")
        } else {
            format!("'{escaped}'::{cast}")
        }
    } else {
        params.push(SqlBoundValue::Text(text.to_owned()));
        let idx = offset + params.len();
        if cast == "text" {
            format!("${idx}::text")
        } else {
            format!("${idx}::text::{cast}")
        }
    }
}

pub fn postgres_cast(field_type: &FieldTypeSource) -> &'static str {
    match field_type {
        FieldTypeSource::Boolean => "boolean",
        FieldTypeSource::String { .. }
        | FieldTypeSource::Text { .. }
        | FieldTypeSource::VocabularyCode { .. } => "text",
        FieldTypeSource::Int64 => "bigint",
        FieldTypeSource::Decimal { .. } => "numeric",
        FieldTypeSource::Date => "date",
        FieldTypeSource::Timestamp => "timestamptz",
        FieldTypeSource::Uuid | FieldTypeSource::Reference { .. } => "uuid",
        FieldTypeSource::Crs84Point { .. }
        | FieldTypeSource::Crs84Polygon { .. }
        | FieldTypeSource::Structured { .. } => "jsonb",
    }
}

fn escape_like(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        if matches!(ch, '%' | '_' | '\\') {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped
}

/// Build a simple resolver over a field map `(physical_sql_expr, field_type)`.
pub fn map_resolver<'a>(
    fields: &'a BTreeMap<String, (String, FieldTypeSource)>,
) -> impl Fn(&str) -> Option<(String, FieldTypeSource)> + 'a {
    move |id| fields.get(id).cloned()
}

/// Render a predicate expression in the REST `$filter` syntax accepted by
/// `registry_platform_predicate::parse_filter`.
///
/// Maps each field identifier through `field_name` (for example, to its REST
/// `apiName`). Returns `None` if the expression contains non-literal operands
/// or reserved operators (`within`).
pub fn render_filter_expr(
    expr: &PredicateExpr,
    field_name: &dyn Fn(&str) -> String,
) -> Option<String> {
    render_filter_node(&expr.to_nnf(), field_name, FilterPrecedence::Or)
}

/// Render the REST `$filter` expression selecting rows that violate a Record
/// field rule (#3523 D12).
///
/// - `requiredWhen`: `<pred> and <field> eq null`
/// - `allowedWhen`: `<not pred in NNF> and <field> ne null`
///
/// Pushing `not` down via NNF keeps `ne` / `not (...)` null-safe so rows with
/// missing predicate subjects match the two-valued SQL `CHECK` semantics.
pub fn render_field_rule_violation_filter(
    expr: &PredicateExpr,
    governed_field_api_name: &str,
    required_when: bool,
    field_name: &dyn Fn(&str) -> String,
) -> Option<String> {
    let target = if required_when {
        expr.to_nnf()
    } else {
        PredicateExpr::Not(Box::new(expr.clone())).to_nnf()
    };
    let pred_sql = render_filter_node(&target, field_name, FilterPrecedence::And)?;
    let null_check = if required_when { "eq null" } else { "ne null" };
    Some(format!(
        "{pred_sql} and {governed_field_api_name} {null_check}"
    ))
}

#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
enum FilterPrecedence {
    Or,
    And,
}

fn render_filter_node(
    expr: &PredicateExpr,
    field_name: &dyn Fn(&str) -> String,
    parent: FilterPrecedence,
) -> Option<String> {
    match expr {
        PredicateExpr::AllOf(items) => {
            if items.is_empty() {
                return None;
            }
            let mut parts = Vec::with_capacity(items.len());
            for item in items {
                parts.push(render_filter_node(item, field_name, FilterPrecedence::And)?);
            }
            Some(parts.join(" and "))
        }
        PredicateExpr::AnyOf(items) => {
            if items.is_empty() {
                return None;
            }
            let mut parts = Vec::with_capacity(items.len());
            for item in items {
                parts.push(render_filter_node(item, field_name, FilterPrecedence::Or)?);
            }
            let joined = parts.join(" or ");
            if parent > FilterPrecedence::Or {
                Some(format!("({joined})"))
            } else {
                Some(joined)
            }
        }
        PredicateExpr::Not(inner) => match inner.as_ref() {
            PredicateExpr::Test(test) => match &test.operator {
                FieldOperator::IsNull(true) => {
                    Some(format!("{} ne null", field_name(&test.subject)))
                }
                FieldOperator::IsNull(false) => {
                    Some(format!("{} eq null", field_name(&test.subject)))
                }
                FieldOperator::Equals(Operand::Literal(scalar)) => Some(format!(
                    "{} ne {}",
                    field_name(&test.subject),
                    render_filter_scalar(scalar)
                )),
                _ => Some(format!(
                    "not ({})",
                    render_filter_node(inner, field_name, FilterPrecedence::Or)?
                )),
            },
            other => Some(format!(
                "not ({})",
                render_filter_node(other, field_name, FilterPrecedence::Or)?
            )),
        },
        PredicateExpr::Test(test) => {
            let name = field_name(&test.subject);
            match &test.operator {
                FieldOperator::IsNull(true) => Some(format!("{name} eq null")),
                FieldOperator::IsNull(false) => Some(format!("{name} ne null")),
                FieldOperator::Equals(Operand::Literal(scalar)) => {
                    Some(format!("{name} eq {}", render_filter_scalar(scalar)))
                }
                FieldOperator::AtLeast(Operand::Literal(scalar)) => {
                    Some(format!("{name} ge {}", render_filter_scalar(scalar)))
                }
                FieldOperator::AtMost(Operand::Literal(scalar)) => {
                    Some(format!("{name} le {}", render_filter_scalar(scalar)))
                }
                FieldOperator::LessThan(Operand::Literal(scalar)) => {
                    Some(format!("{name} lt {}", render_filter_scalar(scalar)))
                }
                FieldOperator::GreaterThan(Operand::Literal(scalar)) => {
                    Some(format!("{name} gt {}", render_filter_scalar(scalar)))
                }
                FieldOperator::In(values) if !values.is_empty() => {
                    let rendered = values
                        .iter()
                        .map(render_filter_scalar)
                        .collect::<Vec<_>>()
                        .join(", ");
                    Some(format!("{name} in ({rendered})"))
                }
                FieldOperator::StartsWith(prefix) => Some(format!(
                    "startswith({name}, {})",
                    quote_filter_string(prefix)
                )),
                FieldOperator::Contains(needle) => {
                    Some(format!("contains({name}, {})", quote_filter_string(needle)))
                }
                _ => None,
            }
        }
    }
}

fn render_filter_scalar(scalar: &ScalarValue) -> String {
    match scalar {
        ScalarValue::Boolean(b) => b.to_string(),
        ScalarValue::Integer(n) => n.to_string(),
        ScalarValue::String(s) => quote_filter_string(s),
    }
}

fn quote_filter_string(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn missing_or_null_optional_input_matches_rust_false_and_negated_true() {
        let mut fields = BTreeMap::new();
        fields.insert(
            "status".to_owned(),
            (
                "\"status\"".to_owned(),
                FieldTypeSource::String {
                    min_length: 0,
                    max_length: 32,
                },
            ),
        );
        let resolve = map_resolver(&fields);

        let pos: PredicateExpr =
            serde_json::from_value(json!({ "field": "status", "equals": { "input": "opt" } }))
                .expect("positive expr parses");
        let neg: PredicateExpr = serde_json::from_value(
            json!({ "not": { "field": "status", "equals": { "input": "opt" } } }),
        )
        .expect("negated expr parses");
        let neg_cmp: PredicateExpr = serde_json::from_value(
            json!({ "not": { "field": "status", "atLeast": { "input": "opt" } } }),
        )
        .expect("negated comparison expr parses");

        let empty_inputs = serde_json::Map::new();
        let mut null_inputs = serde_json::Map::new();
        null_inputs.insert("opt".to_owned(), serde_json::Value::Null);

        for inputs in [&empty_inputs, &null_inputs] {
            let resolver = SqlColumnResolver {
                resolve: &resolve,
                inputs: Some(inputs),
                today: None,
            };
            let pos_sql = render_select_bool_sql(&pos, &resolver, 0, false).expect("pos renders");
            assert_eq!(pos_sql.sql, "(FALSE) IS TRUE");
            assert!(pos_sql.params.is_empty());

            let neg_sql = render_select_bool_sql(&neg, &resolver, 0, false).expect("neg renders");
            assert_eq!(neg_sql.sql, "(TRUE) IS TRUE");
            assert!(neg_sql.params.is_empty());

            let neg_cmp_sql =
                render_select_bool_sql(&neg_cmp, &resolver, 0, false).expect("neg cmp renders");
            assert_eq!(neg_cmp_sql.sql, "(NOT coalesce(FALSE, false)) IS TRUE");
            assert!(neg_cmp_sql.params.is_empty());
        }

        // Absent inputs map still fails with MissingInput.
        let no_map = SqlColumnResolver {
            resolve: &resolve,
            inputs: None,
            today: None,
        };
        assert_eq!(
            render_select_bool_sql(&pos, &no_map, 0, false),
            Err(SqlRenderError::MissingInput("opt".to_owned()))
        );

        // Non-scalar non-null input still fails with InvalidOperand.
        let mut bad_inputs = serde_json::Map::new();
        bad_inputs.insert("opt".to_owned(), json!(["bad"]));
        let bad_map = SqlColumnResolver {
            resolve: &resolve,
            inputs: Some(&bad_inputs),
            today: None,
        };
        assert_eq!(
            render_select_bool_sql(&pos, &bad_map, 0, false),
            Err(SqlRenderError::InvalidOperand)
        );
    }

    #[test]
    fn field_rule_violation_filters_round_trip_through_parse_filter() {
        let identity = |s: &str| s.to_owned();

        let married: PredicateExpr = serde_json::from_value(json!({
            "field": "marital-status",
            "in": ["married", "civil-partnership"]
        }))
        .expect("married parses");
        let req_filter =
            render_field_rule_violation_filter(&married, "spouseName", true, &identity)
                .expect("requiredWhen filter renders");
        assert_eq!(
            req_filter,
            "marital-status in ('married', 'civil-partnership') and spouseName eq null"
        );
        registry_platform_predicate::parse_filter(&req_filter).expect("requiredWhen filter parses");

        let deceased: PredicateExpr = serde_json::from_value(json!({
            "field": "vital-status",
            "equals": "deceased"
        }))
        .expect("deceased parses");
        let allow_filter =
            render_field_rule_violation_filter(&deceased, "dateOfDeath", false, &identity)
                .expect("allowedWhen filter renders");
        assert_eq!(
            allow_filter,
            "vital-status ne 'deceased' and dateOfDeath ne null"
        );
        registry_platform_predicate::parse_filter(&allow_filter)
            .expect("allowedWhen filter parses");

        let or_rule: PredicateExpr = serde_json::from_value(json!({
            "anyOf": [
                { "field": "a", "equals": "x" },
                { "field": "b", "equals": "O'Brien" }
            ]
        }))
        .expect("or rule parses");
        let or_filter = render_field_rule_violation_filter(&or_rule, "reason", true, &identity)
            .expect("or filter renders");
        assert_eq!(
            or_filter,
            "(a eq 'x' or b eq 'O''Brien') and reason eq null"
        );
        registry_platform_predicate::parse_filter(&or_filter).expect("or filter parses");
        let parsed = registry_platform_predicate::parse_filter(&or_filter).unwrap();
        assert!(matches!(parsed, PredicateExpr::AllOf(_)));

        let in_allow_filter =
            render_field_rule_violation_filter(&married, "spouseName", false, &identity)
                .expect("negated in filter renders");
        assert_eq!(
            in_allow_filter,
            "not (marital-status in ('married', 'civil-partnership')) and spouseName ne null"
        );
        registry_platform_predicate::parse_filter(&in_allow_filter)
            .expect("negated in filter parses");
    }
}
