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
            PredicateExpr::Test(test) => render_negated_leaf(test, resolver, offset, inline, params),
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
            let rhs = render_operand(operand, &field_type, resolver, offset, inline, params)?;
            Ok(format!("{col_sql} = {rhs}"))
        }
        FieldOperator::AtLeast(operand) => {
            let rhs = render_operand(operand, &field_type, resolver, offset, inline, params)?;
            Ok(format!("{col_sql} >= {rhs}"))
        }
        FieldOperator::AtMost(operand) => {
            let rhs = render_operand(operand, &field_type, resolver, offset, inline, params)?;
            Ok(format!("{col_sql} <= {rhs}"))
        }
        FieldOperator::LessThan(operand) => {
            let rhs = render_operand(operand, &field_type, resolver, offset, inline, params)?;
            Ok(format!("{col_sql} < {rhs}"))
        }
        FieldOperator::GreaterThan(operand) => {
            let rhs = render_operand(operand, &field_type, resolver, offset, inline, params)?;
            Ok(format!("{col_sql} > {rhs}"))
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
            let rhs = render_operand(operand, &field_type, resolver, offset, inline, params)?;
            Ok(format!("{col_sql} IS DISTINCT FROM {rhs}"))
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
) -> Result<String, SqlRenderError> {
    match operand {
        Operand::Literal(scalar) => render_scalar(scalar, field_type, offset, inline, params),
        Operand::Input(input_id) => {
            if inline {
                return Err(SqlRenderError::UnsupportedLiteralMode);
            }
            let inputs = resolver
                .inputs
                .ok_or_else(|| SqlRenderError::MissingInput(input_id.clone()))?;
            let value = inputs
                .get(input_id)
                .ok_or_else(|| SqlRenderError::MissingInput(input_id.clone()))?;
            let text = match value {
                serde_json::Value::Bool(b) => b.to_string(),
                serde_json::Value::Number(n) => n.to_string(),
                serde_json::Value::String(s) => s.clone(),
                _ => return Err(SqlRenderError::InvalidOperand),
            };
            Ok(push_text_or_inline(
                &text,
                postgres_cast(field_type),
                offset,
                false,
                params,
            ))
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
            Ok(format!("${idx}::date"))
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
