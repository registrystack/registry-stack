// SPDX-License-Identifier: Apache-2.0
//! Commit guard evaluation in Rust and locked-row PostgreSQL SQL (#3522).

use crate::model::{CompiledCommitGuard, CompiledEntity, CompiledRegistry};
use serde_json::{Map, Value};

/// Evaluate a compiled commit guard predicate in Rust (used for post-rollback
/// guard-reason re-checks and unit tests). Revision guards are checked by the
/// controller and return `false` here.
pub(crate) fn guard_matches(
    guard: &CompiledCommitGuard,
    inputs: &Map<String, Value>,
    current: &Map<String, Value>,
    registry: &CompiledRegistry,
    now: time::OffsetDateTime,
) -> bool {
    if guard.revision_unchanged {
        return false;
    }
    let Some(when) = &guard.when else {
        return false;
    };
    let today = if guard.uses_today() {
        match registry.local_date_at(now) {
            Ok(date) => Some(date),
            Err(_) => {
                #[cfg(feature = "runtime")]
                tracing::error!(
                    guard_input = %guard.input,
                    "a guard using today could not resolve the registry timezone and fails closed"
                );
                return false;
            }
        }
    } else {
        None
    };
    let subject_types = guard
        .field_types
        .iter()
        .map(|(k, v)| (k.clone(), crate::predicate::breg_neutral_type(v)))
        .collect();
    let ctx = registry_platform_predicate::EvalContext::with_inputs_and_today(inputs, today);
    registry_platform_predicate::evaluate_expr(when, &subject_types, current, &ctx)
}

/// Evaluate a compiled commit guard directly as SQL on the locked target row
/// (`SELECT (<guard>) IS TRUE AS guard_0 FROM registry_data."<table>" WHERE record_id = $1 FOR UPDATE`).
#[cfg(feature = "runtime")]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn guard_matches_sql_on_locked_row(
    transaction: &tokio_postgres::Transaction<'_>,
    entity: &CompiledEntity,
    record_id: uuid::Uuid,
    guard: &CompiledCommitGuard,
    inputs: &Map<String, Value>,
    registry: &CompiledRegistry,
    now: time::OffsetDateTime,
    for_update: bool,
) -> Result<Option<bool>, crate::mutation::MutationError> {
    if guard.revision_unchanged {
        return Ok(Some(false));
    }
    let Some(when) = &guard.when else {
        return Ok(Some(false));
    };
    let today = if guard.uses_today() {
        Some(
            registry
                .local_date_at(now)
                .map_err(|_| crate::mutation::MutationError::PreconditionFailed)?,
        )
    } else {
        None
    };
    let (sql, params) = {
        let resolve = |field_id: &str| {
            let field = entity.fields.get(field_id)?;
            Some((
                crate::generated_ddl::quote_identifier(&field.physical_name),
                field.field_type.clone(),
            ))
        };
        let resolver = crate::predicate::SqlColumnResolver {
            resolve: &resolve,
            inputs: Some(inputs),
            today,
        };
        let rendered = crate::predicate::render_select_bool_sql(when, &resolver, 1, false)
            .map_err(|_| crate::mutation::MutationError::PreconditionFailed)?;
        let table = crate::generated_ddl::quote_identifier(&entity.physical_table);
        let lock = if for_update { " FOR UPDATE" } else { "" };
        let sql = format!(
            "SELECT {} AS guard_0 FROM registry_data.{table} WHERE record_id = $1 AND record_lifecycle = 'active'{lock}",
            rendered.sql
        );
        let mut params: Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> =
            Vec::with_capacity(1 + rendered.params.len());
        params.push(Box::new(record_id));
        for p in rendered.params {
            match p {
                crate::predicate::SqlBoundValue::Text(s) => params.push(Box::new(s)),
                crate::predicate::SqlBoundValue::Date(d) => params.push(Box::new(d)),
            }
        }
        (sql, params)
    };
    let refs: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = params
        .iter()
        .map(|b| b.as_ref() as &(dyn tokio_postgres::types::ToSql + Sync))
        .collect();
    let row = transaction
        .query_opt(sql.as_str(), &refs)
        .await
        .map_err(|_| crate::mutation::MutationError::Unavailable)?;
    row.map(|row| {
        row.try_get(0)
            .map_err(|_| crate::mutation::MutationError::Unavailable)
    })
    .transpose()
}
