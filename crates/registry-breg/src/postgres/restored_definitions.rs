// SPDX-License-Identifier: Apache-2.0

//! Writes again the definitions whose stored text a logical restore changes.
//!
//! `pg_dump` writes a definition as PostgreSQL shows it, and `pg_restore`
//! reads that text. PostgreSQL shows some definitions that the compiler writes,
//! or an author writes in derived SQL, in another way after it read its own
//! text: three or more pairs in `(a, b) IN (...)`, and `IN` with two or more
//! values on a `varchar` column. The meaning stays the same. The schema
//! fingerprint covers the text, so it differs.

use std::collections::BTreeMap;

use serde::Serialize;
use tokio_postgres::GenericClient;

use super::schema::{execute_compiled_ddl_statement, record_policies};
use super::{
    verify_catalog_identity_for_catalog, ExpectedManagedCatalog, ExpectedRegistryIdentity,
    PostgresKernelError, Result, SqlIdentifier, MANAGED_SCHEMAS,
};
use crate::contract::ConstraintSource;
use crate::generated_ddl::{field_rule_statement_id, quote_identifier, DdlStatementKind};
use crate::model::CompiledRegistry;

/// A definition that holds the active package's text again.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct RewrittenDefinition {
    /// `policy`, `view`, `constraint` or `index`.
    pub kind: String,
    /// The name with its schema, and with its table for a policy or a
    /// constraint.
    pub name: String,
}

/// What is written again together. A later step reads the rows of the tables
/// it touches, so it runs only while the catalog still differs.
#[derive(Clone, Copy)]
enum Step {
    PoliciesAndViews,
    FieldRules,
    ConditionalUniqueIndexes,
}

/// Verifies the active package's catalog. Where only the schema fingerprint
/// differs, writes again what a logical restore can change and verifies it once
/// more, in the caller's transaction.
///
/// Threat: a database whose definitions somebody changed is taken for a
/// restored one and served. Enforcement: the definitions come from the active
/// package through the code an activation installs them with, no object outside
/// these kinds is touched, and only the comparison with the declared
/// fingerprint accepts the database. The caller rolls back on an error.
pub(crate) async fn verify_catalog_after_restore(
    transaction: &impl GenericClient,
    registry: &CompiledRegistry,
    expected: &ExpectedRegistryIdentity,
    expected_catalog: &ExpectedManagedCatalog,
    migration_role: &SqlIdentifier,
    runtime_role: &SqlIdentifier,
) -> Result<Vec<RewrittenDefinition>> {
    let verify = || {
        verify_catalog_identity_for_catalog(
            transaction,
            expected,
            expected_catalog,
            migration_role,
            runtime_role,
        )
    };
    let mut verified = verify().await;
    if verified.is_ok() {
        return Ok(Vec::new());
    }
    let mut restored = None;
    for step in [
        Step::PoliciesAndViews,
        Step::FieldRules,
        Step::ConditionalUniqueIndexes,
    ] {
        if !matches!(
            verified,
            Err(PostgresKernelError::SchemaFingerprintMismatch { .. })
        ) {
            break;
        }
        if restored.is_none() {
            restored = Some(definitions(transaction).await?);
        }
        write_again(transaction, registry, migration_role, runtime_role, step).await?;
        verified = verify().await;
    }
    verified?;
    let restored = restored.unwrap_or_default();
    Ok(definitions(transaction)
        .await?
        .into_iter()
        .filter(|(object, text)| restored.get(object) != Some(text))
        .map(|(object, _)| object)
        .collect())
}

async fn write_again(
    transaction: &impl GenericClient,
    registry: &CompiledRegistry,
    migration_role: &SqlIdentifier,
    runtime_role: &SqlIdentifier,
    step: Step,
) -> Result<()> {
    match step {
        Step::PoliciesAndViews => {
            for policy in record_policies(registry, migration_role, runtime_role)? {
                policy
                    .install(transaction)
                    .await
                    .map_err(|error| PostgresKernelError::from_statement_error(&error))?;
            }
            for statement in &registry.ddl().statements {
                if statement.kind == DdlStatementKind::View {
                    execute_compiled_ddl_statement(
                        transaction,
                        &crate::package::replacement_statement(statement).sql,
                        statement.kind,
                        None,
                        None,
                        runtime_role,
                    )
                    .await?;
                }
            }
        }
        Step::FieldRules => {
            for entity in registry.entities().values() {
                for field in entity.fields.values() {
                    for (kind, rule) in [
                        ("required-when", &field.required_when),
                        ("allowed-when", &field.allowed_when),
                    ] {
                        if rule.is_some() {
                            let name = crate::predicate::field_rule_constraint_name(
                                &entity.id, &field.id, kind,
                            );
                            replace(
                                transaction,
                                registry,
                                &format!(
                                    "ALTER TABLE registry_data.{} DROP CONSTRAINT {}",
                                    quote_identifier(&entity.physical_table),
                                    quote_identifier(&name),
                                ),
                                &field_rule_statement_id(&entity.id, &field.id, kind),
                                runtime_role,
                            )
                            .await?;
                        }
                    }
                }
            }
        }
        Step::ConditionalUniqueIndexes => {
            for entity in registry.entities().values() {
                let names = &registry.physical_names().entities[&entity.id].constraints;
                for (id, constraint) in &entity.constraints {
                    if matches!(constraint, ConstraintSource::Unique { when: Some(_), .. }) {
                        replace(
                            transaction,
                            registry,
                            &format!("DROP INDEX registry_data.{}", quote_identifier(&names[id])),
                            &format!("entity.{}.constraint.{id}", entity.id),
                            runtime_role,
                        )
                        .await?;
                    }
                }
            }
        }
    }
    Ok(())
}

/// Drops one object and runs the compiled statement `id`, which creates it.
async fn replace(
    transaction: &impl GenericClient,
    registry: &CompiledRegistry,
    drop: &str,
    id: &str,
    runtime_role: &SqlIdentifier,
) -> Result<()> {
    let statement = registry
        .ddl()
        .statements
        .iter()
        .find(|statement| statement.id == id)
        .ok_or(PostgresKernelError::Configuration(
            "a compiled definition has no statement",
        ))?;
    for sql in [drop, &statement.sql] {
        execute_compiled_ddl_statement(transaction, sql, statement.kind, None, None, runtime_role)
            .await?;
    }
    Ok(())
}

/// Everything the schema fingerprint covers of each definition of the rewritten
/// kinds in the managed schemas. The text of a constraint and of an index holds
/// their options.
async fn definitions(client: &impl GenericClient) -> Result<BTreeMap<RewrittenDefinition, String>> {
    Ok(client
        .query(
            "WITH managed AS (
                 SELECT c.oid, c.relkind, c.reloptions, n.nspname || '.' || c.relname AS name
                   FROM pg_catalog.pg_class c
                   JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                  WHERE n.nspname = ANY ($1::text[])
             )
             SELECT 'policy', managed.name || '.' || p.polname,
                    pg_catalog.concat_ws(E'\\n', p.polcmd, p.polpermissive, p.polroles::text,
                        'using ' || pg_catalog.pg_get_expr(p.polqual, p.polrelid),
                        'check ' || pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid))
               FROM pg_catalog.pg_policy p JOIN managed ON managed.oid = p.polrelid
             UNION ALL
             SELECT 'view', name, pg_catalog.concat_ws(E'\\n',
                        pg_catalog.array_to_string(reloptions, ','), pg_catalog.pg_get_viewdef(oid))
               FROM managed WHERE relkind = 'v'
             UNION ALL
             SELECT 'constraint', managed.name || '.' || c.conname,
                    pg_catalog.pg_get_constraintdef(c.oid)
               FROM pg_catalog.pg_constraint c JOIN managed ON managed.oid = c.conrelid
              WHERE c.contype = 'c'
             UNION ALL
             SELECT 'index', name, pg_catalog.pg_get_indexdef(oid)
               FROM managed WHERE relkind = 'i'",
            &[&MANAGED_SCHEMAS],
        )
        .await?
        .iter()
        .map(|row| {
            let definition = RewrittenDefinition {
                kind: row.get(0),
                name: row.get(1),
            };
            (definition, row.get(2))
        })
        .collect())
}
