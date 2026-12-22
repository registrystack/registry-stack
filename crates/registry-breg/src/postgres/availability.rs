// SPDX-License-Identifier: Apache-2.0

//! Read-only dry-run Action availability queries (#3524 D1-D7, D10).
//!
//! Every query runs inside a `READ ONLY`, `READ COMMITTED` transaction under
//! the shared advisory registry fence and `operationalTimeouts.recordLockMilliseconds`.
//! Callers always roll the transaction back before returning.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde_json::{Map, Value};
use tokio_postgres::types::ToSql;
use tokio_postgres::Transaction;
use uuid::Uuid;

use crate::contract::{ConstraintSource, FieldTypeSource};
use crate::generated_ddl::{comparison_operator, quote_identifier};
use crate::model::{
    CompiledCommitGuard, CompiledEntity, CompiledField, CompiledRegistry, DisclosureWithhold,
};
use crate::predicate::sql::{
    render_check_sql, render_select_bool_sql, SqlBoundValue, SqlColumnResolver,
};

use super::{
    begin_registry_read_transaction_with_reason, ClaimContext, ExpectedRegistryIdentity,
    GuardedTransaction, RegistryLockFailure, RegistryLockKey, RegistryTransactionError,
};

/// Closed error vocabulary for dry-run availability database reads.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AvailabilityReadError {
    /// Advisory lock timeout (`55P03`), mapped to HTTP `503 service.unavailable`.
    LockTimeout,
    /// Any other database, configuration, or SQL rendering failure.
    Unavailable,
}

/// Result of inspecting one target record's guards, dynamic withholding state,
/// and stored column values inside a `READ ONLY` transaction (no `FOR UPDATE`).
pub(crate) struct TargetGuardObservation {
    pub(crate) revision: u64,
    /// Boolean evaluation result for each guard passed in, in the same order.
    pub(crate) guard_results: Vec<bool>,
    /// True when any `fields` disclosure condition matching this row withholds
    /// a field referenced by any guard for the caller's profile.
    pub(crate) guard_fields_withheld: bool,
    /// True when any `fields` disclosure condition matching this row withholds
    /// a field referenced by any `requiredWhen`/`allowedWhen` rule or `compare`
    /// constraint for the caller's profile.
    pub(crate) record_rule_fields_withheld: bool,
    /// True when any `fields` disclosure condition matching this row withholds
    /// a field referenced by any row boundary or `record` disclosure condition
    /// for the caller's profile.
    pub(crate) write_boundary_fields_withheld: bool,
    /// Stored values of requested non-encrypted, non-geometry fields, keyed by field ID.
    pub(crate) row_values: Map<String, Value>,
    /// Stored nullness (`IS NOT NULL`) of requested encrypted or geometry fields, keyed by field ID.
    pub(crate) non_jsonb_presence: BTreeMap<String, bool>,
}

/// Open a `READ ONLY`, `READ COMMITTED` transaction under the shared registry
/// advisory fence and `lock_timeout` (`operationalTimeouts.recordLockMilliseconds`).
///
/// The transaction runs under the Record role of the selected profile: a dry
/// run answers only about a Record that profile may read, never under the
/// wider reach of an Action.
pub(crate) async fn begin_availability_read_transaction<'a>(
    client: &'a mut deadpool_postgres::Client,
    lock_key: RegistryLockKey,
    lock_timeout: Duration,
    expected: &ExpectedRegistryIdentity,
    claims: &ClaimContext,
) -> Result<GuardedTransaction<'a>, AvailabilityReadError> {
    let mut guarded =
        begin_registry_read_transaction_with_reason(client, lock_key, lock_timeout, expected)
            .await
            .map_err(|error| match error {
                RegistryTransactionError::Lock(RegistryLockFailure::Timeout) => {
                    AvailabilityReadError::LockTimeout
                }
                _ => AvailabilityReadError::Unavailable,
            })?;
    guarded
        .install_record_claims_as_role(expected, claims)
        .await
        .map_err(|_| AvailabilityReadError::Unavailable)?;
    Ok(guarded)
}

/// All field identifiers referenced by `requiredWhen` / `allowedWhen` record
/// rules (governed and controlling fields) and `compare` constraints.
pub(crate) fn record_rule_fields(entity: &CompiledEntity) -> BTreeSet<String> {
    let mut fields = BTreeSet::new();
    for field in entity.fields.values() {
        if field.required_when.is_some() || field.allowed_when.is_some() {
            fields.insert(field.id.clone());
        }
        if let Some(expr) = &field.required_when {
            fields.extend(expr.subjects());
        }
        if let Some(expr) = &field.allowed_when {
            fields.extend(expr.subjects());
        }
    }
    for constraint in entity.constraints.values() {
        if let ConstraintSource::Compare { left, right, .. } = constraint {
            fields.insert(left.clone());
            fields.insert(right.clone());
        }
    }
    fields
}

fn withholding_sql(
    entity: &CompiledEntity,
    disclosure: &crate::disclosure::DisclosurePlan<'_>,
    target_fields: &BTreeSet<String>,
) -> String {
    if target_fields.is_empty() {
        return "false".to_owned();
    }
    let mut withholds = disclosure
        .conditions()
        .iter()
        .filter_map(|condition| {
            let DisclosureWithhold::Fields(fields) = &condition.withhold else {
                return None;
            };
            (!fields.is_disjoint(target_fields)).then(|| {
                crate::disclosure::when_sql(entity, &condition.when, &|field| {
                    format!(
                        "r.{}",
                        quote_identifier(&entity.fields[field].physical_name)
                    )
                })
            })
        })
        .collect::<Vec<_>>();
    if withholds.is_empty() {
        "false".to_owned()
    } else {
        withholds.push("false".to_owned());
        format!("({}) IS TRUE", withholds.join(" OR "))
    }
}

/// Query one target record with NO `FOR UPDATE`, evaluating:
/// - `r.record_revision`,
/// - one `(<guard_sql>) IS TRUE` column per supplied guard (callers exclude
///   `revision_unchanged` guards and guards with missing `{input}` operands),
/// - three `(<withholding_sql>) IS TRUE` columns covering any `fields`
///   disclosure condition that withholds a field referenced by any supplied
///   guard, record rule, or write boundary for `access_profile`, and
/// - current stored column values (or `r.<col> IS NOT NULL` for encrypted or
///   geometry fields) for `row_fields` to build the post-write candidate row.
///
/// Encrypted plaintext is never selected or returned.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn observe_target_guards_and_row(
    tx: &Transaction<'_>,
    registry: &CompiledRegistry,
    entity: &CompiledEntity,
    record_id: Uuid,
    access_profile: &str,
    guards: &[&CompiledCommitGuard],
    guard_fields: &BTreeSet<String>,
    write_boundary_fields: &BTreeSet<String>,
    inputs: &Map<String, Value>,
    now: time::OffsetDateTime,
    row_fields: &BTreeSet<String>,
) -> Result<Option<TargetGuardObservation>, AvailabilityReadError> {
    let requested_fields = row_fields
        .iter()
        .filter(|field_id| field_id.as_str() != entity.canonical_id.id)
        .filter_map(|field_id| entity.fields.get(field_id.as_str()))
        .collect::<Vec<_>>();

    let (sql, bound_params) = {
        let needs_today = guards.iter().any(|guard| guard.uses_today());
        let today = if needs_today {
            Some(
                crate::predicate::registry_local_date(registry, now)
                    .ok_or(AvailabilityReadError::Unavailable)?,
            )
        } else {
            None
        };

        let resolve = |field_id: &str| {
            let field = entity.fields.get(field_id)?;
            if field.encryption.is_some() {
                return None;
            }
            Some((
                format!("r.{}", quote_identifier(&field.physical_name)),
                field.field_type.clone(),
            ))
        };
        let resolver = SqlColumnResolver {
            resolve: &resolve,
            inputs: Some(inputs),
            today,
        };

        let mut select_items = Vec::with_capacity(1 + guards.len() + 3 + requested_fields.len());
        select_items.push("r.record_revision".to_owned());

        let mut param_offset = 1usize;
        let mut bound_params: Vec<SqlBoundValue> = Vec::new();
        for guard in guards {
            let when = guard
                .when
                .as_ref()
                .ok_or(AvailabilityReadError::Unavailable)?;
            let rendered = render_select_bool_sql(when, &resolver, param_offset, false)
                .map_err(|_| AvailabilityReadError::Unavailable)?;
            param_offset += rendered.params.len();
            bound_params.extend(rendered.params);
            select_items.push(rendered.sql);
        }

        let disclosure = crate::disclosure::plan(entity, access_profile);
        let rule_fields = record_rule_fields(entity);
        select_items.push(withholding_sql(entity, &disclosure, guard_fields));
        select_items.push(withholding_sql(entity, &disclosure, &rule_fields));
        select_items.push(withholding_sql(entity, &disclosure, write_boundary_fields));

        for field in &requested_fields {
            select_items.push(row_select_expr(field));
        }

        let sql = format!(
            "SELECT {} FROM registry_data.{} AS r WHERE r.record_id = $1 AND r.record_lifecycle = 'active'",
            select_items.join(", "),
            quote_identifier(&entity.physical_table),
        );
        (sql, bound_params)
    };

    let mut owned_params: Vec<Box<dyn ToSql + Sync + Send>> =
        Vec::with_capacity(1 + bound_params.len());
    owned_params.push(Box::new(record_id));
    for param in bound_params {
        match param {
            SqlBoundValue::Text(value) => owned_params.push(Box::new(value)),
            SqlBoundValue::Date(value) => owned_params.push(Box::new(value)),
        }
    }
    let param_refs: Vec<&(dyn ToSql + Sync)> = owned_params
        .iter()
        .map(|param| param.as_ref() as &(dyn ToSql + Sync))
        .collect();

    let Some(row) = tx
        .query_opt(sql.as_str(), &param_refs)
        .await
        .map_err(|error| {
            if error.code().map(|code| code.code()) == Some("55P03") {
                AvailabilityReadError::LockTimeout
            } else {
                AvailabilityReadError::Unavailable
            }
        })?
    else {
        return Ok(None);
    };

    let raw_revision: i64 = row
        .try_get(0)
        .map_err(|_| AvailabilityReadError::Unavailable)?;
    let revision = u64::try_from(raw_revision)
        .ok()
        .filter(|value| *value > 0)
        .ok_or(AvailabilityReadError::Unavailable)?;

    let mut col_idx = 1usize;
    let mut guard_results = Vec::with_capacity(guards.len());
    for _ in guards {
        let passed: bool = row
            .try_get(col_idx)
            .map_err(|_| AvailabilityReadError::Unavailable)?;
        guard_results.push(passed);
        col_idx += 1;
    }

    let guard_fields_withheld: bool = row
        .try_get(col_idx)
        .map_err(|_| AvailabilityReadError::Unavailable)?;
    col_idx += 1;

    let record_rule_fields_withheld: bool = row
        .try_get(col_idx)
        .map_err(|_| AvailabilityReadError::Unavailable)?;
    col_idx += 1;

    let write_boundary_fields_withheld: bool = row
        .try_get(col_idx)
        .map_err(|_| AvailabilityReadError::Unavailable)?;
    col_idx += 1;

    let mut row_values = Map::new();
    let mut non_jsonb_presence = BTreeMap::new();
    for field in &requested_fields {
        if is_non_jsonb_field(field) {
            let present: bool = row
                .try_get(col_idx)
                .map_err(|_| AvailabilityReadError::Unavailable)?;
            non_jsonb_presence.insert(field.id.clone(), present);
        } else {
            let value: Option<Value> = row
                .try_get(col_idx)
                .map_err(|_| AvailabilityReadError::Unavailable)?;
            row_values.insert(field.id.clone(), value.unwrap_or(Value::Null));
        }
        col_idx += 1;
    }

    Ok(Some(TargetGuardObservation {
        revision,
        guard_results,
        guard_fields_withheld,
        record_rule_fields_withheld,
        write_boundary_fields_withheld,
        row_values,
        non_jsonb_presence,
    }))
}

/// Evaluate all `requiredWhen` / `allowedWhen` record rules on a candidate row
/// inside the `READ ONLY` transaction via `jsonb_populate_record`.
///
/// Mirrors Milestone C's `check_proposal_candidate_field_rules`: encrypted and
/// geometry governed fields are excluded from `candidate_json` and their
/// nullness is passed directly as `"1"` / `"NULL"` to `render_check_sql`.
/// Returns the IDs of all violated rules (empty when every rule holds).
pub(crate) async fn check_candidate_record_rules_readonly(
    tx: &Transaction<'_>,
    entity: &CompiledEntity,
    after_map: &Map<String, Value>,
    non_jsonb_presence: &BTreeMap<String, bool>,
) -> Result<Vec<String>, AvailabilityReadError> {
    let mut rules = Vec::new();
    for field in entity.fields.values() {
        for (kind, expr) in [
            ("required-when", field.required_when.as_ref()),
            ("allowed-when", field.allowed_when.as_ref()),
        ] {
            if let Some(expr) = expr {
                rules.push((
                    field,
                    kind,
                    crate::predicate::field_rule_id(&field.id, kind),
                    expr,
                ));
            }
        }
    }
    let mut compare_constraints = Vec::new();
    for (constraint_id, constraint) in &entity.constraints {
        if let ConstraintSource::Compare {
            left,
            operator,
            right,
            ..
        } = constraint
        {
            compare_constraints.push((constraint_id, left, *operator, right));
        }
    }
    if rules.is_empty() && compare_constraints.is_empty() {
        return Ok(Vec::new());
    }

    let needed_fields = record_rule_fields(entity);

    let mut candidate_json = Map::new();
    for field_id in &needed_fields {
        let Some(field) = entity.fields.get(field_id) else {
            continue;
        };
        if is_non_jsonb_field(field) {
            continue;
        }
        if let Some(value) = after_map.get(field_id) {
            if !value.is_null() {
                candidate_json.insert(field.physical_name.clone(), value.clone());
            }
        }
    }
    let json_text = serde_json::to_string(&Value::Object(candidate_json))
        .map_err(|_| AvailabilityReadError::Unavailable)?;

    let sql = {
        let non_jsonb_col = |field: &CompiledField| {
            let is_present = non_jsonb_presence
                .get(&field.id)
                .copied()
                .unwrap_or_else(|| after_map.get(&field.id).is_some_and(|v| !v.is_null()));
            if is_present {
                "1".to_owned()
            } else {
                "NULL".to_owned()
            }
        };
        let resolve = |field_id: &str| {
            entity.fields.get(field_id).map(|field| {
                let col_sql = if is_non_jsonb_field(field) {
                    non_jsonb_col(field)
                } else {
                    format!("candidate.{}", quote_identifier(&field.physical_name))
                };
                (col_sql, field.field_type.clone())
            })
        };
        let resolver = SqlColumnResolver {
            resolve: &resolve,
            inputs: None,
            today: None,
        };

        let mut cases = Vec::with_capacity(rules.len() + compare_constraints.len());
        for (field, kind, rule_id, expr) in &rules {
            let governed_col = if is_non_jsonb_field(field) {
                non_jsonb_col(field)
            } else {
                format!("candidate.{}", quote_identifier(&field.physical_name))
            };
            let check_sql =
                render_check_sql(expr, &governed_col, *kind == "required-when", &resolver)
                    .map_err(|_| AvailabilityReadError::Unavailable)?;
            let escaped_rule_id = rule_id.replace('\'', "''");
            cases.push(format!(
                "CASE WHEN ({check_sql}) IS FALSE THEN '{escaped_rule_id}' END"
            ));
        }
        for (constraint_id, left, operator, right) in &compare_constraints {
            let left_field = entity
                .fields
                .get(*left)
                .ok_or(AvailabilityReadError::Unavailable)?;
            let right_field = entity
                .fields
                .get(*right)
                .ok_or(AvailabilityReadError::Unavailable)?;
            if is_non_jsonb_field(left_field) || is_non_jsonb_field(right_field) {
                continue;
            }
            let left_col = format!("candidate.{}", quote_identifier(&left_field.physical_name));
            let right_col = format!("candidate.{}", quote_identifier(&right_field.physical_name));
            let op = comparison_operator(*operator);
            let escaped_id = constraint_id.replace('\'', "''");
            cases.push(format!(
                "CASE WHEN ({left_col} {op} {right_col}) IS FALSE THEN '{escaped_id}' END"
            ));
        }
        if cases.is_empty() {
            return Ok(Vec::new());
        }

        format!(
            "SELECT array_remove(ARRAY[{}], NULL) FROM jsonb_populate_record(NULL::registry_data.{}, $1::text::jsonb) AS candidate",
            cases.join(", "),
            quote_identifier(&entity.physical_table),
        )
    };

    let row = tx
        .query_one(sql.as_str(), &[&json_text])
        .await
        .map_err(|error| {
            if error.code().map(|code| code.code()) == Some("55P03") {
                AvailabilityReadError::LockTimeout
            } else {
                AvailabilityReadError::Unavailable
            }
        })?;
    row.try_get::<_, Vec<String>>(0)
        .map_err(|_| AvailabilityReadError::Unavailable)
}

pub(crate) fn is_non_jsonb_field(field: &CompiledField) -> bool {
    field.encryption.is_some()
        || matches!(
            field.field_type,
            FieldTypeSource::Crs84Point { .. } | FieldTypeSource::Crs84Polygon { .. }
        )
}

fn row_select_expr(field: &CompiledField) -> String {
    let col = format!("r.{}", quote_identifier(&field.physical_name));
    if is_non_jsonb_field(field) {
        return format!("{col} IS NOT NULL");
    }
    match field.field_type {
        FieldTypeSource::Decimal { .. }
        | FieldTypeSource::Uuid
        | FieldTypeSource::Reference { .. } => format!("to_jsonb({col}::text)"),
        FieldTypeSource::Date => {
            format!(
                "CASE WHEN {col} IS NULL THEN NULL ELSE to_jsonb(to_char({col}, 'YYYY-MM-DD')) END"
            )
        }
        FieldTypeSource::Timestamp => {
            format!(
                "CASE WHEN {col} IS NULL THEN NULL ELSE to_jsonb(to_char({col} AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')) END"
            )
        }
        _ => format!("to_jsonb({col})"),
    }
}
