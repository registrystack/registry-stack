// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "postgres-test")]

use std::collections::BTreeMap;
use std::env;

use registry_breg::contract::{FieldTypeSource, ReferenceDelete};
use registry_breg::predicate::sql::{
    map_resolver, postgres_cast, render_check_sql, render_select_bool_sql, render_where_sql,
    SqlBoundValue, SqlColumnResolver,
};
use registry_platform_predicate::fixtures::{data_literals_to_json_map, load_core_fixtures};
use registry_platform_predicate::{
    allowed_when_satisfied, evaluate_checked, parse_json_value, required_when_satisfied, typecheck,
    EvalContext, SiteProfile,
};
use serde_json::{Map, Value};
use tokio_postgres::error::SqlState;
use tokio_postgres::types::ToSql;
use tokio_postgres::{Client, NoTls};

fn fixture_field_type(name: &str) -> FieldTypeSource {
    match name {
        "boolean" => FieldTypeSource::Boolean,
        "string" => FieldTypeSource::String {
            min_length: 0,
            max_length: 255,
        },
        "text" => FieldTypeSource::Text { max_length: 4096 },
        "vocabulary-code" => FieldTypeSource::VocabularyCode {
            vocabulary: "fixture".to_owned(),
            values: Vec::new(),
        },
        "int64" => FieldTypeSource::Int64,
        "decimal" => FieldTypeSource::Decimal {
            precision: 20,
            scale: 6,
            minimum: None,
            maximum: None,
        },
        "date" => FieldTypeSource::Date,
        "timestamp" => FieldTypeSource::Timestamp,
        "uuid" => FieldTypeSource::Uuid,
        "reference" => FieldTypeSource::Reference {
            target: "fixture".to_owned(),
            on_delete: ReferenceDelete::Restrict,
        },
        "structured" => FieldTypeSource::Structured {
            max_bytes: 4096,
            schema: serde_json::json!({}),
        },
        "geometry" => FieldTypeSource::Crs84Point {
            precision: 6,
            bbox: None,
        },
        other => panic!("unknown fixture field type: {other}"),
    }
}

fn pg_column_type(field_type: &FieldTypeSource) -> &'static str {
    match field_type {
        FieldTypeSource::String { .. }
        | FieldTypeSource::Text { .. }
        | FieldTypeSource::VocabularyCode { .. } => "text COLLATE pg_catalog.pg_c_utf8",
        FieldTypeSource::Boolean => "boolean",
        FieldTypeSource::Int64 => "bigint",
        // Unbounded numeric preserves full fixture precision without scale truncation.
        FieldTypeSource::Decimal { .. } => "numeric",
        FieldTypeSource::Date => "date",
        FieldTypeSource::Timestamp => "timestamptz",
        FieldTypeSource::Uuid | FieldTypeSource::Reference { .. } => "uuid",
        FieldTypeSource::Crs84Point { .. }
        | FieldTypeSource::Crs84Polygon { .. }
        | FieldTypeSource::Structured { .. } => "jsonb",
    }
}

fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn json_value_to_pg_text(value: &Value) -> Option<String> {
    match value {
        Value::Null => None,
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        Value::String(s) => Some(s.clone()),
        Value::Array(_) | Value::Object(_) => Some(value.to_string()),
    }
}

fn bound_param_refs(params: &[SqlBoundValue]) -> Vec<&(dyn ToSql + Sync)> {
    params
        .iter()
        .map(|param| match param {
            SqlBoundValue::Text(s) => s as &(dyn ToSql + Sync),
            SqlBoundValue::Date(d) => d as &(dyn ToSql + Sync),
        })
        .collect()
}

async fn create_temp_table(
    client: &Client,
    table: &str,
    fields: &BTreeMap<String, FieldTypeSource>,
) {
    let mut cols = Vec::with_capacity(fields.len() + 1);
    cols.push("_row_id bigint PRIMARY KEY".to_owned());
    for (name, field_type) in fields {
        cols.push(format!(
            "{} {}",
            quote_ident(name),
            pg_column_type(field_type)
        ));
    }
    let ddl = format!("CREATE TABLE {table} ({})", cols.join(", "));
    client
        .batch_execute(&ddl)
        .await
        .unwrap_or_else(|err| panic!("failed to create {table}: {err}\nDDL: {ddl}"));
}

fn build_insert_sql(table: &str, fields: &BTreeMap<String, FieldTypeSource>) -> String {
    let mut col_names = Vec::with_capacity(fields.len() + 1);
    let mut values_sql = Vec::with_capacity(fields.len() + 1);
    col_names.push("_row_id".to_owned());
    values_sql.push("$1::bigint".to_owned());
    for (idx, (name, field_type)) in fields.iter().enumerate() {
        let placeholder = idx + 2;
        let cast = postgres_cast(field_type);
        col_names.push(quote_ident(name));
        if cast == "text" {
            values_sql.push(format!("${placeholder}::text"));
        } else {
            values_sql.push(format!("${placeholder}::text::{cast}"));
        }
    }
    format!(
        "INSERT INTO {table} ({}) VALUES ({})",
        col_names.join(", "),
        values_sql.join(", ")
    )
}

async fn insert_row(
    client: &Client,
    insert_sql: &str,
    row_id: i64,
    fields: &BTreeMap<String, FieldTypeSource>,
    row: &Map<String, Value>,
) -> Result<(), tokio_postgres::Error> {
    let values: Vec<Option<String>> = fields
        .keys()
        .map(|name| row.get(name).and_then(json_value_to_pg_text))
        .collect();
    let mut params: Vec<&(dyn ToSql + Sync)> = Vec::with_capacity(values.len() + 1);
    params.push(&row_id);
    for value in &values {
        params.push(value);
    }
    client.execute(insert_sql, &params).await.map(|_| ())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_predicate_sql_matches_core_conformance_fixtures() {
    let url = env::var("BREG_TEST_DATABASE_URL").expect(
        "BREG_TEST_DATABASE_URL is required for real PostgreSQL predicate conformance tests",
    );
    let (client, connection) = tokio_postgres::connect(&url, NoTls)
        .await
        .expect("real PostgreSQL test connection succeeds");
    let task = tokio::spawn(async move {
        let _ = connection.await;
    });

    let suite = load_core_fixtures();
    assert!(!suite.cases.is_empty(), "core predicate fixtures are empty");

    let mut regular_cases = 0usize;
    let mut rule_cases = 0usize;

    for (case_idx, case) in suite.cases.iter().enumerate() {
        if case.refused.is_some() {
            continue;
        }
        // PostgreSQL columns are strongly typed, so a string cannot be inserted into a bigint column.
        if case.id == "wrong-typed-value-evaluates-false" {
            continue;
        }

        let catalog = case.catalog();
        let profile = case.profile();
        let today = case.parsed_today();
        let inputs_json = case.inputs.as_ref().map(data_literals_to_json_map);
        let ctx = match (&inputs_json, today) {
            (Some(inputs), t) => EvalContext::with_inputs_and_today(inputs, t),
            (None, Some(t)) => EvalContext::with_today(t),
            (None, None) => EvalContext::empty(),
        };

        let fields: BTreeMap<String, FieldTypeSource> = case
            .fields
            .iter()
            .map(|(name, ty)| (name.clone(), fixture_field_type(ty)))
            .collect();
        let resolver_map: BTreeMap<String, (String, FieldTypeSource)> = fields
            .iter()
            .map(|(name, ty)| (name.clone(), (quote_ident(name), ty.clone())))
            .collect();
        let resolve = map_resolver(&resolver_map);
        let resolver = SqlColumnResolver {
            resolve: &resolve,
            inputs: inputs_json.as_ref(),
            today,
        };

        let table = format!("pg_temp.pred_conf_{case_idx}");
        create_temp_table(&client, &table, &fields).await;
        let insert_sql = build_insert_sql(&table, &fields);

        if let Some((rule, is_required_when)) = case
            .required_when
            .as_ref()
            .map(|rule| (rule, true))
            .or_else(|| case.allowed_when.as_ref().map(|rule| (rule, false)))
        {
            let site_label = if is_required_when {
                "requiredWhen"
            } else {
                "allowedWhen"
            };
            let expr = parse_json_value(&rule.when, site_label)
                .unwrap_or_else(|err| panic!("case `{}` rule parses: {err:?}", case.id));
            let checked = typecheck(
                &expr,
                &catalog,
                &SiteProfile::literal_fields("rule"),
                site_label,
            )
            .unwrap_or_else(|errs| panic!("case `{}` rule typechecks: {errs:?}", case.id));

            let check_sql = render_check_sql(
                &expr,
                &quote_ident(&rule.field),
                is_required_when,
                &resolver,
            )
            .unwrap_or_else(|err| panic!("case `{}` render_check_sql failed: {err:?}", case.id));

            let alter_sql =
                format!("ALTER TABLE {table} ADD CONSTRAINT pred_rule_check CHECK ({check_sql})");
            client
                .batch_execute(&alter_sql)
                .await
                .unwrap_or_else(|err| {
                    panic!(
                        "case `{}` failed to add CHECK constraint: {err}\nSQL: {alter_sql}",
                        case.id
                    )
                });

            for (row_idx, row_case) in case.rows.iter().enumerate() {
                let row = data_literals_to_json_map(&row_case.row);
                let rust_ok = if is_required_when {
                    required_when_satisfied(&checked, &rule.field, &row, &ctx)
                } else {
                    allowed_when_satisfied(&checked, &rule.field, &row, &ctx)
                };
                assert_eq!(
                    rust_ok, row_case.expect,
                    "case `{}` {site_label} Rust mismatch on row {row_idx}: {:?}",
                    case.id, row_case.row
                );

                let insert_result =
                    insert_row(&client, &insert_sql, row_idx as i64, &fields, &row).await;
                if row_case.expect {
                    assert!(
                        insert_result.is_ok(),
                        "case `{}` {site_label} CHECK unexpectedly rejected row {row_idx} ({:?}): {:?}\nCHECK: {check_sql}",
                        case.id,
                        row_case.row,
                        insert_result.err()
                    );
                } else {
                    match insert_result {
                        Ok(()) => panic!(
                            "case `{}` {site_label} CHECK unexpectedly accepted row {row_idx} ({:?})\nCHECK: {check_sql}",
                            case.id, row_case.row
                        ),
                        Err(err) => assert_eq!(
                            err.code(),
                            Some(&SqlState::CHECK_VIOLATION),
                            "case `{}` {site_label} row {row_idx} failed for non-CHECK reason: {err}\nCHECK: {check_sql}",
                            case.id
                        ),
                    }
                }
            }
            rule_cases += 1;
            continue;
        }

        let expr = case
            .parsed_predicate()
            .unwrap_or_else(|err| panic!("case `{}` predicate parses: {err}", case.id))
            .unwrap_or_else(|| panic!("case `{}` missing predicate", case.id));
        let checked = typecheck(&expr, &catalog, &profile, "predicate")
            .unwrap_or_else(|errs| panic!("case `{}` predicate typechecks: {errs:?}", case.id));

        let mut expected_matching_ids = Vec::new();
        for (row_idx, row_case) in case.rows.iter().enumerate() {
            let row_id = row_idx as i64;
            let row = data_literals_to_json_map(&row_case.row);
            let rust_matched = evaluate_checked(&checked, &row, &ctx);
            assert_eq!(
                rust_matched, row_case.expect,
                "case `{}` Rust mismatch on row {row_idx}: {:?}",
                case.id, row_case.row
            );
            if row_case.expect {
                expected_matching_ids.push(row_id);
            }
            insert_row(&client, &insert_sql, row_id, &fields, &row)
                .await
                .unwrap_or_else(|err| {
                    panic!(
                        "case `{}` failed to insert row {row_idx} ({:?}): {err}",
                        case.id, row_case.row
                    )
                });
        }

        let select_pred =
            render_select_bool_sql(&expr, &resolver, 1, false).unwrap_or_else(|err| {
                panic!("case `{}` render_select_bool_sql failed: {err:?}", case.id)
            });
        let where_pred_row = render_where_sql(&expr, &resolver, 1, false)
            .unwrap_or_else(|err| panic!("case `{}` render_where_sql failed: {err:?}", case.id));
        let where_pred_bare = render_where_sql(&expr, &resolver, 0, false).unwrap_or_else(|err| {
            panic!("case `{}` bare render_where_sql failed: {err:?}", case.id)
        });

        let select_sql = format!(
            "SELECT {} AS matched FROM {table} WHERE _row_id = $1",
            select_pred.sql
        );
        let where_row_sql = format!(
            "SELECT count(*)::bigint FROM {table} WHERE _row_id = $1 AND ({})",
            where_pred_row.sql
        );

        let select_bound = bound_param_refs(&select_pred.params);
        let where_row_bound = bound_param_refs(&where_pred_row.params);

        for (row_idx, row_case) in case.rows.iter().enumerate() {
            let row_id = row_idx as i64;
            let mut select_params: Vec<&(dyn ToSql + Sync)> =
                Vec::with_capacity(1 + select_bound.len());
            select_params.push(&row_id);
            select_params.extend_from_slice(&select_bound);
            let matched: bool = client
                .query_one(&select_sql, &select_params)
                .await
                .unwrap_or_else(|err| {
                    panic!(
                        "case `{}` SELECT boolean failed on row {row_idx}: {err}\nSQL: {select_sql}",
                        case.id
                    )
                })
                .get(0);
            assert_eq!(
                matched, row_case.expect,
                "case `{}` SELECT boolean mismatch on row {row_idx} ({:?})\nSQL: {select_sql}",
                case.id, row_case.row
            );

            let mut where_params: Vec<&(dyn ToSql + Sync)> =
                Vec::with_capacity(1 + where_row_bound.len());
            where_params.push(&row_id);
            where_params.extend_from_slice(&where_row_bound);
            let count: i64 = client
                .query_one(&where_row_sql, &where_params)
                .await
                .unwrap_or_else(|err| {
                    panic!(
                        "case `{}` WHERE count failed on row {row_idx}: {err}\nSQL: {where_row_sql}",
                        case.id
                    )
                })
                .get(0);
            assert_eq!(
                count == 1,
                row_case.expect,
                "case `{}` WHERE row mismatch on row {row_idx} ({:?}): count={count}\nSQL: {where_row_sql}",
                case.id,
                row_case.row
            );
        }

        let bare_bound = bound_param_refs(&where_pred_bare.params);
        let bare_count_sql = format!(
            "SELECT count(*)::bigint FROM {table} WHERE {}",
            where_pred_bare.sql
        );
        let bare_count: i64 = client
            .query_one(&bare_count_sql, &bare_bound)
            .await
            .unwrap_or_else(|err| {
                panic!(
                    "case `{}` bare WHERE count failed: {err}\nSQL: {bare_count_sql}",
                    case.id
                )
            })
            .get(0);
        assert_eq!(
            bare_count,
            expected_matching_ids.len() as i64,
            "case `{}` bare WHERE count mismatch\nSQL: {bare_count_sql}",
            case.id
        );

        let bare_ids_sql = format!(
            "SELECT _row_id FROM {table} WHERE {} ORDER BY _row_id",
            where_pred_bare.sql
        );
        let actual_ids: Vec<i64> = client
            .query(&bare_ids_sql, &bare_bound)
            .await
            .unwrap_or_else(|err| {
                panic!(
                    "case `{}` bare WHERE ids failed: {err}\nSQL: {bare_ids_sql}",
                    case.id
                )
            })
            .into_iter()
            .map(|row| row.get(0))
            .collect();
        assert_eq!(
            actual_ids, expected_matching_ids,
            "case `{}` bare WHERE matched wrong rows\nSQL: {bare_ids_sql}",
            case.id
        );

        regular_cases += 1;
    }

    drop(client);
    task.abort();

    assert!(
        regular_cases > 0,
        "expected at least one regular predicate case"
    );
    assert!(
        rule_cases > 0,
        "expected at least one field rule CHECK case"
    );
}
