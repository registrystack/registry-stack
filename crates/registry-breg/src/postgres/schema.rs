// SPDX-License-Identifier: Apache-2.0

//! Installation of the compiler-owned PostgreSQL data surface.

use std::collections::BTreeMap;

#[cfg(not(all(feature = "runtime", feature = "tooling")))]
use tokio_postgres::GenericClient;
#[cfg(all(feature = "runtime", feature = "tooling"))]
use tokio_postgres::NoTls;
#[cfg(all(feature = "runtime", feature = "tooling"))]
use tokio_postgres::{Client, GenericClient};

use crate::generated_ddl::{
    policy_definition_sql_for_roles, policy_marker, policy_sql_for_roles, DdlObjectOwner,
    DdlPolicyRole, DdlStatementKind,
};
#[cfg(any(feature = "tooling", feature = "postgres-test"))]
use crate::history_commit::install_empty_history_baseline;
use crate::history_store::install_history_schema_store;
use crate::hooks::prepare_delivery_tables;
use crate::model::CompiledRegistry;
use crate::mutation::{install_mutation_schema, reconcile_action_result_target_index};

#[cfg(all(feature = "runtime", feature = "tooling"))]
use super::config::ConnectionTls;
use super::{
    catalog::install_registry_state_schema, spatial_bbox_role, verify_btree_gist,
    verify_postgis_prerequisites, PostgresKernelError, Result, RuntimeRevoke, SqlIdentifier,
};
#[cfg(all(feature = "runtime", feature = "tooling"))]
use super::{
    catalog::{
        managed_schema_fingerprint, verify_catalog_identity_for_catalog, ExpectedManagedCatalog,
        ExpectedRegistryIdentity,
    },
    verify_migration_role, ConnectionConfig, DatabaseConnectionCause, RegistryLockKey, RuntimePool,
};
#[cfg(any(feature = "tooling", feature = "postgres-test"))]
use crate::history_store::retain_descriptor;

/// Installs one exact compiled Registry data inventory and its closed runtime
/// privilege set. The caller must already be the verified migration role and
/// must own every managed schema.
pub async fn install_compiled_schema(
    migration: &impl GenericClient,
    registry: &CompiledRegistry,
    runtime_role: &SqlIdentifier,
) -> Result<()> {
    verify_postgres_17_or_newer(migration).await?;
    if registry.ddl().requires_btree_gist {
        verify_btree_gist(migration).await?;
    }
    let migration_role = current_role_identifier(migration).await?;
    let required_policy_roles = super::roles::required_policy_roles(registry, runtime_role);
    super::roles::verify_policy_roles(
        migration,
        &migration_role,
        runtime_role,
        &required_policy_roles,
        registry.ddl().requires_postgis,
    )
    .await?;
    if registry.ddl().requires_postgis {
        verify_postgis_prerequisites(
            migration,
            &migration_role,
            runtime_role,
            registry.ddl().requires_spatial_bbox(),
        )
        .await?;
    }

    install_registry_state_schema(migration, runtime_role).await?;
    install_mutation_schema(migration, runtime_role)
        .await
        .map_err(|_| PostgresKernelError::Connection)?;
    prepare_delivery_tables(migration).await?;
    if crate::generated_identifiers::registry_uses_generated_identifiers(registry) {
        crate::generated_identifiers::install(migration, runtime_role)
            .await
            .map_err(|_| PostgresKernelError::Connection)?;
    }
    install_history_schema_store(migration, runtime_role)
        .await
        .map_err(|_| PostgresKernelError::Connection)?;

    let mut spatial_candidate_view_statements = Vec::new();
    for statement in &registry.ddl().statements {
        if statement.kind == DdlStatementKind::Schema {
            continue;
        }
        if is_spatial_candidate_view_sql(&statement.sql) {
            spatial_candidate_view_statements.push(statement);
            continue;
        }
        execute_compiled_ddl_statement(
            migration,
            &statement.sql,
            statement.kind,
            compiled_pattern_field(registry, &statement.id),
            compiled_membership_source(registry, &statement.id),
            runtime_role,
        )
        .await?;
    }
    for statement in spatial_candidate_view_statements {
        execute_compiled_ddl_statement(
            migration,
            &statement.sql,
            statement.kind,
            None,
            None,
            runtime_role,
        )
        .await?;
    }

    super::external_projection::reconcile(migration, registry, runtime_role)
        .await
        .map_err(super::external_projection::kernel_error)?;
    super::timer::install_record_timer_schema(migration, registry, runtime_role).await?;

    reconcile_compiled_runtime_acl(migration, registry, runtime_role).await
}

/// One compiled Record table policy as this release computes it, with the
/// statements that install it.
pub(crate) struct RecordPolicy {
    table: String,
    name: String,
    sql: String,
    marker: String,
    roles: Vec<String>,
}

impl RecordPolicy {
    /// The policy as an operator finds it in the database.
    pub(crate) fn qualified_name(&self) -> String {
        format!("registry_data.{}.{}", self.table, self.name)
    }

    /// Installs the policy in the place of the one with its name.
    pub(super) async fn install(
        &self,
        client: &impl GenericClient,
    ) -> std::result::Result<(), tokio_postgres::Error> {
        client
            .batch_execute(&format!(
                "DROP POLICY IF EXISTS {} ON registry_data.{};\n{};",
                crate::generated_ddl::quote_identifier(&self.name),
                quote_compiled_identifier(&self.table),
                self.sql,
            ))
            .await
    }
}

/// Every compiled Record table policy.
pub(super) fn record_policies(
    registry: &CompiledRegistry,
    owner_role: &SqlIdentifier,
    runtime_role: &SqlIdentifier,
) -> Result<Vec<RecordPolicy>> {
    let policy_roles = super::roles::required_policy_roles(registry, runtime_role);
    let bbox_role = spatial_bbox_role(runtime_role);
    let requires_spatial_bbox = registry.ddl().requires_spatial_bbox();
    let mut policies = Vec::new();
    for table in &registry.ddl().tables {
        let table_name = quote_compiled_identifier(&table.physical_name);
        for policy in &table.policies {
            let role_names: Vec<&str> = match &policy.applies_to {
                DdlPolicyRole::Public => Vec::new(),
                DdlPolicyRole::Runtime => vec![runtime_role.as_str()],
                DdlPolicyRole::Owner => vec![owner_role.as_str()],
                DdlPolicyRole::SpatialBbox if requires_spatial_bbox => vec![bbox_role.as_str()],
                DdlPolicyRole::SpatialBbox => {
                    return Err(PostgresKernelError::Configuration(
                        "spatial bbox role membership is incomplete or invalid",
                    ));
                }
                DdlPolicyRole::PolicyRoles(keys) => {
                    let mut names: Vec<&str> =
                        keys.iter().map(|key| policy_roles[key].as_str()).collect();
                    names.sort_unstable();
                    names.dedup();
                    names
                }
            };
            let definition = policy_definition_sql_for_roles(&table_name, policy, &role_names);
            policies.push(RecordPolicy {
                table: table.physical_name.clone(),
                name: policy.name.clone(),
                sql: policy_sql_for_roles(&table_name, policy, &role_names),
                marker: policy_marker(&definition),
                roles: role_names.into_iter().map(str::to_owned).collect(),
            });
        }
    }
    Ok(policies)
}

/// The compiled Record table policies that are missing, apply to other roles,
/// or carry another definition marker than the one this release computes.
/// Only catalog relations every role may read are used, so the runtime role
/// compares what the migration role installed.
pub(crate) async fn outdated_policies(
    client: &impl GenericClient,
    registry: &CompiledRegistry,
    owner_role: &SqlIdentifier,
    runtime_role: &SqlIdentifier,
) -> Result<Vec<RecordPolicy>> {
    let installed = client
        .query(
            "SELECT c.relname::text, p.polname::text,
                    pg_catalog.obj_description(p.oid, 'pg_policy'),
                    CASE
                        WHEN p.polroles = ARRAY[0::oid] THEN ARRAY[]::text[]
                        ELSE ARRAY(
                            SELECT r.rolname::text
                              FROM pg_catalog.unnest(p.polroles) AS role_oid
                              JOIN pg_catalog.pg_roles r ON r.oid = role_oid
                             ORDER BY r.rolname
                        )
                    END
               FROM pg_catalog.pg_policy p
               JOIN pg_catalog.pg_class c ON c.oid = p.polrelid
               JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
              WHERE n.nspname = 'registry_data'",
            &[],
        )
        .await?
        .into_iter()
        .map(|row| {
            let marker: Option<String> = row.get(2);
            let roles: Vec<String> = row.get(3);
            ((row.get(0), row.get(1)), (marker, roles))
        })
        .collect::<BTreeMap<(String, String), _>>();
    let mut policies = record_policies(registry, owner_role, runtime_role)?;
    policies.retain(|policy| {
        !installed
            .get(&(policy.table.clone(), policy.name.clone()))
            .is_some_and(|(marker, roles)| {
                marker.as_deref() == Some(policy.marker.as_str()) && *roles == policy.roles
            })
    });
    Ok(policies)
}

pub(crate) async fn reconcile_compiled_runtime_acl(
    client: &impl GenericClient,
    registry: &CompiledRegistry,
    runtime_role: &SqlIdentifier,
) -> Result<()> {
    reconcile_action_result_target_index(client, !registry.actions().actions.is_empty()).await?;
    let candidate_bbox_role = spatial_bbox_role(runtime_role);
    let requires_spatial_bbox = registry.ddl().requires_spatial_bbox();
    let bbox_role = if requires_spatial_bbox || role_exists(client, &candidate_bbox_role).await? {
        Some(candidate_bbox_role)
    } else {
        None
    };
    let bbox_revoke = bbox_role
        .as_ref()
        .map(|role| format!(", {}", role.quoted()))
        .unwrap_or_default();
    let required_policy_roles = super::roles::required_policy_roles(registry, runtime_role);
    let keep_policy_roles: std::collections::BTreeSet<String> = required_policy_roles
        .values()
        .map(|role| role.as_str().to_owned())
        .collect();
    super::roles::revoke_retired_policy_roles(
        client,
        runtime_role,
        &keep_policy_roles,
        super::catalog::MANAGED_SCHEMAS,
    )
    .await?;
    let policy_role_revoke = required_policy_roles
        .values()
        .map(|role| format!(", {}", role.quoted()))
        .collect::<String>();
    let policy_grants = super::catalog::policy_role_grants(registry);
    let owner_role = current_role_identifier(client).await?;
    let revoke_grantees = RuntimeRevoke::detect(client, runtime_role)
        .await?
        .with_public();
    client
        .batch_execute(&format!(
            "REVOKE ALL ON SCHEMA registry_data, registry_source, registry_derived, registry_context FROM {revoke_grantees}{bbox_revoke}{policy_role_revoke};
             GRANT USAGE ON SCHEMA registry_data, registry_source, registry_derived, registry_context TO {};",
            runtime_role.quoted(),
        ))
        .await?;
    if let Some(role) = bbox_role.as_ref().filter(|_| requires_spatial_bbox) {
        client
            .batch_execute(&format!(
                "GRANT USAGE ON SCHEMA registry_data, registry_context TO {};",
                role.quoted(),
            ))
            .await?;
    }
    if !policy_role_revoke.is_empty() {
        let revoke = policy_role_revoke.trim_start_matches(", ");
        client
            .batch_execute(&format!(
                "REVOKE ALL ON SCHEMA registry_internal FROM {revoke};
                 REVOKE ALL ON ALL TABLES IN SCHEMA registry_internal FROM {revoke};
                 REVOKE ALL ON ALL SEQUENCES IN SCHEMA registry_internal FROM {revoke};
                 REVOKE ALL ON ALL ROUTINES IN SCHEMA registry_internal FROM {revoke};"
            ))
            .await?;
    }
    for (schema, roles) in &policy_grants.schemas {
        let schema_ident = quote_compiled_identifier(schema);
        for key in roles {
            let role = &required_policy_roles[key];
            client
                .batch_execute(&format!(
                    "GRANT USAGE ON SCHEMA {schema_ident} TO {};",
                    role.quoted(),
                ))
                .await?;
        }
    }

    for table in &registry.ddl().tables {
        let table_name = quote_compiled_identifier(&table.physical_name);
        client
            .batch_execute(&format!(
                "REVOKE ALL ON TABLE registry_data.{table_name} FROM {revoke_grantees}{bbox_revoke}{policy_role_revoke}; REVOKE UPDATE (record_id) ON TABLE registry_data.{table_name} FROM {revoke_grantees}{bbox_revoke}{policy_role_revoke};",
            ))
            .await?;
        if !table.runtime_privileges.is_empty() {
            let privileges = table
                .runtime_privileges
                .iter()
                .map(|privilege| privilege.as_sql())
                .collect::<Vec<_>>()
                .join(", ");
            client
                .batch_execute(&format!(
                    "GRANT {privileges} ON TABLE registry_data.{table_name} TO {};",
                    runtime_role.quoted(),
                ))
                .await?;
        }
        if table.runtime_lock_column {
            client
                .batch_execute(&format!(
                    "GRANT UPDATE (record_id) ON TABLE registry_data.{table_name} TO {};",
                    runtime_role.quoted(),
                ))
                .await?;
        }
        if let Some(role) = &bbox_role {
            if !table.spatial_bbox_privileges.is_empty() {
                let privileges = table
                    .spatial_bbox_privileges
                    .iter()
                    .map(|privilege| privilege.as_sql())
                    .collect::<Vec<_>>()
                    .join(", ");
                client
                    .batch_execute(&format!(
                        "GRANT {privileges} ON TABLE registry_data.{table_name} TO {};",
                        role.quoted(),
                    ))
                    .await?;
            }
        }
        let candidate_policy_names: std::collections::BTreeSet<&str> = table
            .policies
            .iter()
            .map(|policy| policy.name.as_str())
            .collect();
        if let Some(entity) = registry.entities().get(table.entity_id.as_str()) {
            for legacy_policy in
                crate::generated_ddl::legacy_proposal_policies(entity, registry.actions())
            {
                if !candidate_policy_names.contains(legacy_policy.name.as_str()) {
                    client
                        .batch_execute(&format!(
                            "DROP POLICY IF EXISTS {} ON registry_data.{table_name};",
                            crate::generated_ddl::quote_identifier(&legacy_policy.name),
                        ))
                        .await?;
                }
            }
        }
    }
    for policy in outdated_policies(client, registry, &owner_role, runtime_role).await? {
        policy.install(client).await?;
    }
    // Closure tables carry no row policy, so the grants alone decide who
    // reads them. Revoke before the policy-role grants below.
    for derived in &registry.ddl().derived_tables {
        let schema = quote_compiled_identifier(&derived.schema);
        let table_name = quote_compiled_identifier(&derived.name);
        client
            .batch_execute(&format!(
                "REVOKE ALL ON TABLE {schema}.{table_name} FROM {revoke_grantees}{bbox_revoke}{policy_role_revoke};",
            ))
            .await?;
        if !derived.runtime_privileges.is_empty() {
            let privileges = derived
                .runtime_privileges
                .iter()
                .map(|privilege| privilege.as_sql())
                .collect::<Vec<_>>()
                .join(", ");
            client
                .batch_execute(&format!(
                    "GRANT {privileges} ON TABLE {schema}.{table_name} TO {};",
                    runtime_role.quoted(),
                ))
                .await?;
        }
    }
    // Grant minimal policy-role table and column privileges (including
    // SELECT-only registry_internal grants for Proposal Apply, Timer,
    // Statistics, and External View roles).
    for (qualified_table, role_privs) in &policy_grants.tables {
        let Some((schema, table)) = qualified_table.split_once('.') else {
            continue;
        };
        let target = format!(
            "{}.{}",
            quote_compiled_identifier(schema),
            quote_compiled_identifier(table)
        );
        for (key, privileges) in role_privs {
            let role = &required_policy_roles[key];
            let priv_list = privileges
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            client
                .batch_execute(&format!(
                    "GRANT {priv_list} ON TABLE {target} TO {};",
                    role.quoted(),
                ))
                .await?;
        }
    }
    for (qualified_table, columns) in &policy_grants.columns {
        let Some((schema, table)) = qualified_table.split_once('.') else {
            continue;
        };
        let target = format!(
            "{}.{}",
            quote_compiled_identifier(schema),
            quote_compiled_identifier(table)
        );
        for (column, role_privs) in columns {
            let col = quote_compiled_identifier(column);
            for (key, privileges) in role_privs {
                let role = &required_policy_roles[key];
                let priv_list = privileges
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(", ");
                client
                    .batch_execute(&format!(
                        "GRANT {priv_list} ({col}) ON TABLE {target} TO {};",
                        role.quoted(),
                    ))
                    .await?;
            }
        }
    }
    for view in &registry.ddl().views {
        let schema = quote_compiled_identifier(&view.schema);
        let view_name = quote_compiled_identifier(&view.name);
        let qualified = format!("{}.{}", view.schema, view.name);
        if view.owner == DdlObjectOwner::SpatialBbox {
            let Some(role) = &bbox_role else {
                return Err(PostgresKernelError::Configuration(
                    "spatial bbox role membership is incomplete or invalid",
                ));
            };
            reconcile_spatial_candidate_view_acl(
                client,
                &format!("{schema}.{view_name}"),
                role,
                runtime_role,
                view.runtime_privileges
                    .iter()
                    .map(|privilege| privilege.as_sql())
                    .collect::<Vec<_>>(),
            )
            .await?;
            if let Some(role_privs) = policy_grants.views.get(&qualified) {
                let mut grants = String::new();
                for (key, privileges) in role_privs {
                    let policy_role = &required_policy_roles[key];
                    let priv_list = privileges
                        .iter()
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                        .join(", ");
                    grants.push_str(&format!(
                        "GRANT {priv_list} ON TABLE {schema}.{view_name} TO {};\n",
                        policy_role.quoted(),
                    ));
                }
                if !grants.is_empty() {
                    client
                        .batch_execute(&format!(
                            "SET LOCAL ROLE {};\n{grants}RESET ROLE;",
                            role.quoted(),
                        ))
                        .await?;
                }
            }
            continue;
        }
        client
            .batch_execute(&format!(
                "REVOKE ALL ON TABLE {schema}.{view_name} FROM {revoke_grantees}{bbox_revoke}{policy_role_revoke};",
            ))
            .await?;
        if !view.runtime_privileges.is_empty() {
            let privileges = view
                .runtime_privileges
                .iter()
                .map(|privilege| privilege.as_sql())
                .collect::<Vec<_>>()
                .join(", ");
            client
                .batch_execute(&format!(
                    "GRANT {privileges} ON TABLE {schema}.{view_name} TO {};",
                    runtime_role.quoted(),
                ))
                .await?;
        }
        if let Some(role_privs) = policy_grants.views.get(&qualified) {
            for (key, privileges) in role_privs {
                let policy_role = &required_policy_roles[key];
                let priv_list = privileges
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(", ");
                client
                    .batch_execute(&format!(
                        "GRANT {priv_list} ON TABLE {schema}.{view_name} TO {};",
                        policy_role.quoted(),
                    ))
                    .await?;
            }
        }
    }
    for function in &registry.ddl().functions {
        let schema = quote_compiled_identifier(&function.schema);
        let name = quote_compiled_identifier(&function.name);
        let sig = format!(
            "{}.{}({})",
            function.schema, function.name, function.arguments
        );
        client
            .batch_execute(&format!(
                "REVOKE ALL ON FUNCTION {schema}.{name}({}) FROM {revoke_grantees}{bbox_revoke}{policy_role_revoke};",
                function.arguments,
            ))
            .await?;
        if function.runtime_execute {
            client
                .batch_execute(&format!(
                    "GRANT EXECUTE ON FUNCTION {schema}.{name}({}) TO {};",
                    function.arguments,
                    runtime_role.quoted(),
                ))
                .await?;
        }
        if function.spatial_bbox_execute {
            let Some(role) = &bbox_role else {
                return Err(PostgresKernelError::Configuration(
                    "spatial bbox role membership is incomplete or invalid",
                ));
            };
            client
                .batch_execute(&format!(
                    "GRANT EXECUTE ON FUNCTION {schema}.{name}({}) TO {};",
                    function.arguments,
                    role.quoted(),
                ))
                .await?;
        }
        if let Some(roles) = policy_grants.functions.get(&sig) {
            for key in roles {
                let policy_role = &required_policy_roles[key];
                client
                    .batch_execute(&format!(
                        "GRANT EXECUTE ON FUNCTION {schema}.{name}({}) TO {};",
                        function.arguments,
                        policy_role.quoted(),
                    ))
                    .await?;
            }
        }
    }
    Ok(())
}

/// Test-only boundary for measuring a successor fingerprint with the same
/// policy and privilege reconciliation used by package activation.
#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub async fn reconcile_compiled_runtime_acl_for_test(
    client: &impl GenericClient,
    registry: &CompiledRegistry,
    runtime_role: &SqlIdentifier,
) -> Result<()> {
    reconcile_compiled_runtime_acl(client, registry, runtime_role).await
}

#[cfg(any(feature = "tooling", feature = "postgres-test"))]
pub(crate) async fn install_empty_history_baseline_for_compiled_registry(
    client: &impl GenericClient,
    registry: &CompiledRegistry,
    package_revision: &str,
) -> Result<()> {
    for table in &registry.ddl().tables {
        let table_name = quote_compiled_identifier(&table.physical_name);
        let row = client
            .query_one(
                &format!("SELECT count(*)::bigint FROM registry_data.{table_name}"),
                &[],
            )
            .await?;
        if row.get::<_, i64>(0) != 0 {
            return Err(PostgresKernelError::CatalogInvariant(
                "empty history baseline requires empty live data tables",
            ));
        }
    }
    let revision_count: i64 = client
        .query_one(
            "SELECT count(*)::bigint FROM registry_internal.registry_revisions",
            &[],
        )
        .await?
        .get(0);
    if revision_count != 0 {
        return Err(PostgresKernelError::CatalogInvariant(
            "empty history baseline requires empty revision journal",
        ));
    }
    let existing_head = client
        .query_opt(
            "SELECT 1 FROM registry_internal.registry_commit_head WHERE singleton",
            &[],
        )
        .await?;
    if existing_head.is_some() {
        return Err(PostgresKernelError::CatalogInvariant(
            "empty history baseline requires absent history head",
        ));
    }
    retain_descriptor(client, registry, package_revision)
        .await
        .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
    install_empty_history_baseline(client, package_revision)
        .await
        .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
    Ok(())
}

pub(crate) async fn execute_compiled_ddl_statement(
    client: &impl GenericClient,
    sql: &str,
    kind: DdlStatementKind,
    pattern_field: Option<(&str, &str)>,
    membership_source: Option<&str>,
    runtime_role: &SqlIdentifier,
) -> Result<()> {
    if kind == DdlStatementKind::View && is_spatial_candidate_view_sql(sql) {
        execute_spatial_candidate_view_ddl(client, sql, runtime_role).await
    } else {
        client.batch_execute(sql).await.map_err(|error| {
            map_membership_index_error(&error, membership_source)
                .unwrap_or_else(|| map_pattern_database_error(error, pattern_field))
        })?;
        Ok(())
    }
}

/// The membership source whose generated live-row uniqueness statement
/// `statement_id` builds.
pub(crate) fn compiled_membership_source<'a>(
    registry: &'a CompiledRegistry,
    statement_id: &str,
) -> Option<&'a str> {
    registry
        .entities()
        .values()
        .filter(|entity| entity.membership.is_some())
        .find(|entity| {
            statement_id == format!("entity.{}.membership.key-index", entity.id)
                || statement_id == format!("entity.{}.membership.validity-exclusion", entity.id)
                || statement_id == format!("entity.{}.membership.validity-order", entity.id)
        })
        .map(|entity| entity.id.as_str())
}

/// Existing active rows that repeat a key and principal (or overlap in window)
/// stop the live-row index or exclusion constraint from building, and existing
/// active rows with `from >= until` stop the validity-order check constraint.
/// Name the source, never the values.
pub(crate) fn map_membership_index_error(
    error: &tokio_postgres::Error,
    membership_source: Option<&str>,
) -> Option<PostgresKernelError> {
    let entity_id = membership_source?;
    match error.code() {
        Some(code)
            if code == &tokio_postgres::error::SqlState::UNIQUE_VIOLATION
                || code == &tokio_postgres::error::SqlState::EXCLUSION_VIOLATION =>
        {
            Some(PostgresKernelError::MembershipDuplicateLiveRows {
                entity_id: entity_id.to_owned(),
            })
        }
        Some(code) if code == &tokio_postgres::error::SqlState::CHECK_VIOLATION => {
            Some(PostgresKernelError::MembershipInvalidValidityWindow {
                entity_id: entity_id.to_owned(),
            })
        }
        _ => None,
    }
}

pub(crate) fn compiled_pattern_field<'a>(
    registry: &'a CompiledRegistry,
    statement_id: &str,
) -> Option<(&'a str, &'a str)> {
    registry
        .physical_names()
        .entities
        .iter()
        .find_map(|(entity, names)| {
            names.constraints.keys().find_map(|member| {
                let field = member.strip_prefix("pattern:")?;
                (statement_id == format!("entity.{entity}.field.{field}.pattern"))
                    .then_some((entity.as_str(), field))
            })
        })
}

pub(crate) fn pattern_field_for_constraint<'a>(
    registry: &'a CompiledRegistry,
    constraint: &str,
) -> Option<(&'a str, &'a str)> {
    registry
        .physical_names()
        .entities
        .iter()
        .find_map(|(entity, names)| {
            names.constraints.iter().find_map(|(member, physical)| {
                if physical != constraint {
                    return None;
                }
                member
                    .strip_prefix("pattern:")
                    .map(|field| (entity.as_str(), field))
            })
        })
}

/// A pattern failure keeps only the compiler-resolved field address. Any other
/// server refusal keeps only its SQLSTATE and the object names the server
/// reported. Expressions, messages, and row values never enter the returned
/// error.
pub(crate) fn map_pattern_database_error(
    error: tokio_postgres::Error,
    pattern_field: Option<(&str, &str)>,
) -> PostgresKernelError {
    use tokio_postgres::error::SqlState;
    match (error.code(), pattern_field) {
        (Some(&SqlState::INVALID_REGULAR_EXPRESSION), Some((entity, field))) => {
            PostgresKernelError::FieldPatternSyntax {
                entity_id: entity.to_owned(),
                field_id: field.to_owned(),
            }
        }
        (Some(&SqlState::CHECK_VIOLATION), Some((entity, field))) => {
            PostgresKernelError::FieldPatternExistingRows {
                entity_id: entity.to_owned(),
                field_id: field.to_owned(),
            }
        }
        _ => PostgresKernelError::from_statement_error(&error),
    }
}

async fn execute_spatial_candidate_view_ddl(
    client: &impl GenericClient,
    sql: &str,
    runtime_role: &SqlIdentifier,
) -> Result<()> {
    if is_spatial_candidate_view_create_sql(sql) {
        execute_spatial_candidate_view_create(client, sql, runtime_role).await
    } else {
        execute_spatial_candidate_view_as_bbox(client, sql, runtime_role).await
    }
}

async fn execute_spatial_candidate_view_create(
    client: &impl GenericClient,
    sql: &str,
    runtime_role: &SqlIdentifier,
) -> Result<()> {
    let bbox_role = spatial_bbox_role(runtime_role);
    let view = spatial_candidate_view_qualified_name(sql)?;
    client
        .batch_execute(&format!(
            "{sql};
             GRANT CREATE ON SCHEMA registry_context TO {};
             ALTER VIEW {view} OWNER TO {};
             REVOKE CREATE ON SCHEMA registry_context FROM {};",
            bbox_role.quoted(),
            bbox_role.quoted(),
            bbox_role.quoted(),
        ))
        .await
        .map_err(|error| PostgresKernelError::from_statement_error(&error))
}

async fn execute_spatial_candidate_view_as_bbox(
    client: &impl GenericClient,
    sql: &str,
    runtime_role: &SqlIdentifier,
) -> Result<()> {
    let bbox_role = spatial_bbox_role(runtime_role);
    let create_grant = if is_spatial_candidate_view_replace_sql(sql) {
        format!(
            "GRANT CREATE ON SCHEMA registry_context TO {};",
            bbox_role.quoted()
        )
    } else {
        String::new()
    };
    let create_revoke = if is_spatial_candidate_view_replace_sql(sql) {
        format!(
            "REVOKE CREATE ON SCHEMA registry_context FROM {};",
            bbox_role.quoted()
        )
    } else {
        String::new()
    };
    client
        .batch_execute(&format!(
            "{create_grant}
             SET LOCAL ROLE {};
             {sql};
             RESET ROLE;
             {create_revoke}",
            bbox_role.quoted(),
        ))
        .await
        .map_err(|error| PostgresKernelError::from_statement_error(&error))
}

/// Moves each spatial candidate view the compiled registry declares from the
/// bbox role of the runtime role an activation retires to the bbox role of
/// the runtime role it serves with.
///
/// Threat: a candidate view left owned by the retired bbox role keeps
/// answering with that role's row-security policies and grants, and blocks
/// the serving bbox role from reconciling its ACL.
/// Enforcement: the migration role holds each bbox role with SET but not
/// INHERIT, so it cannot hand a view from one bbox role to another; the view
/// is dropped as the retired bbox role and created again from its compiled
/// statement for the serving one, inside the role-change activation's
/// transaction, before that transaction reconciles the runtime ACL.
pub(crate) async fn transfer_spatial_candidate_views(
    client: &impl GenericClient,
    registry: &CompiledRegistry,
    retired_runtime_role: &SqlIdentifier,
    runtime_role: &SqlIdentifier,
) -> Result<()> {
    let retired_bbox_role = spatial_bbox_role(retired_runtime_role);
    if retired_bbox_role == spatial_bbox_role(runtime_role) {
        return Ok(());
    }
    for statement in &registry.ddl().statements {
        if !is_spatial_candidate_view_create_sql(&statement.sql) {
            continue;
        }
        let view = spatial_candidate_view_qualified_name(&statement.sql)?;
        client
            .batch_execute(&format!(
                "SET LOCAL ROLE {};
                 DROP VIEW IF EXISTS {view};
                 RESET ROLE;",
                retired_bbox_role.quoted(),
            ))
            .await?;
        execute_spatial_candidate_view_create(client, &statement.sql, runtime_role).await?;
    }
    Ok(())
}

/// Revokes every privilege the bbox role of a retired runtime role holds on
/// the managed schemas and their tables, sequences, and functions. A bbox
/// role that does not exist holds nothing to revoke.
pub(crate) async fn retire_spatial_bbox_role(
    client: &impl GenericClient,
    retired_runtime_role: &SqlIdentifier,
    managed_schemas: &[&str],
) -> Result<()> {
    let retired_bbox_role = spatial_bbox_role(retired_runtime_role);
    if !role_exists(client, &retired_bbox_role).await? {
        return Ok(());
    }
    super::roles::revoke_every_privilege(client, &retired_bbox_role, managed_schemas).await
}

async fn reconcile_spatial_candidate_view_acl(
    client: &impl GenericClient,
    view: &str,
    bbox_role: &SqlIdentifier,
    runtime_role: &SqlIdentifier,
    runtime_privileges: Vec<&str>,
) -> Result<()> {
    let runtime_grant = if runtime_privileges.is_empty() {
        String::new()
    } else {
        format!(
            "GRANT {} ON TABLE {view} TO {};",
            runtime_privileges.join(", "),
            runtime_role.quoted()
        )
    };
    client
        .batch_execute(&format!(
            "SET LOCAL ROLE {};
             REVOKE ALL ON TABLE {view} FROM PUBLIC, {};
             {runtime_grant}
             RESET ROLE;",
            bbox_role.quoted(),
            runtime_role.quoted(),
        ))
        .await?;
    Ok(())
}

pub(crate) fn is_spatial_candidate_view_sql(sql: &str) -> bool {
    is_spatial_candidate_view_create_sql(sql)
        || is_spatial_candidate_view_replace_sql(sql)
        || is_spatial_candidate_view_drop_sql(sql)
}

fn is_spatial_candidate_view_create_sql(sql: &str) -> bool {
    sql.starts_with("CREATE VIEW registry_context.\"breg_spcand_")
}

fn is_spatial_candidate_view_replace_sql(sql: &str) -> bool {
    sql.starts_with("CREATE OR REPLACE VIEW registry_context.\"breg_spcand_")
}

pub(crate) fn is_spatial_candidate_view_drop_sql(sql: &str) -> bool {
    sql.starts_with("DROP VIEW IF EXISTS registry_context.\"breg_spcand_")
}

fn spatial_candidate_view_qualified_name(sql: &str) -> Result<String> {
    for prefix in [
        "CREATE VIEW ",
        "CREATE OR REPLACE VIEW ",
        "DROP VIEW IF EXISTS ",
    ] {
        if let Some(rest) = sql.strip_prefix(prefix) {
            let name = rest
                .split_whitespace()
                .next()
                .ok_or(PostgresKernelError::RegistryUnavailable)?;
            if name.starts_with("registry_context.\"breg_spcand_") && name.ends_with('"') {
                return Ok(name.to_owned());
            }
        }
    }
    Err(PostgresKernelError::RegistryUnavailable)
}

/// Lowest accepted `server_version_num`. The closed-catalog check in
/// `catalog.rs` expects every managed table to grant the MAINTAIN owner
/// privilege, which PostgreSQL introduced in version 17; an older server
/// would pass this gate and then fail the catalog check with a confusing
/// invariant error instead of a clear version message.
const MIN_POSTGRES_VERSION_NUM: u32 = 170_000;

fn postgres_version_num_is_supported(version_num: u32) -> bool {
    version_num >= MIN_POSTGRES_VERSION_NUM
}

fn check_postgres_version_num(version_num: &str) -> Result<()> {
    if version_num
        .parse::<u32>()
        .is_ok_and(postgres_version_num_is_supported)
    {
        Ok(())
    } else {
        Err(PostgresKernelError::Configuration(
            "PostgreSQL 17 or newer is required",
        ))
    }
}

/// Refuse a server older than PostgreSQL 17. Role provisioning needs only
/// this; schema migration and startup also need a UTF8 database and call
/// [`verify_postgres_17_or_newer`].
pub(crate) async fn verify_postgres_version(client: &impl GenericClient) -> Result<()> {
    let version_num: String = client
        .query_one("SELECT current_setting('server_version_num')", &[])
        .await?
        .get(0);
    check_postgres_version_num(&version_num)
}

/// The major version of the PostgreSQL server.
#[cfg(feature = "runtime")]
pub(crate) async fn postgres_major(client: &impl GenericClient) -> Result<u16> {
    let version: i32 = client
        .query_one(
            "SELECT current_setting('server_version_num')::integer / 10000",
            &[],
        )
        .await?
        .get(0);
    u16::try_from(version).map_err(|_| {
        PostgresKernelError::Configuration("the PostgreSQL major version is out of range")
    })
}

/// Refuse a server older than PostgreSQL 17 or a database whose
/// `server_encoding` is not UTF8.
pub(crate) async fn verify_postgres_17_or_newer(client: &impl GenericClient) -> Result<()> {
    let server = client
        .query_one(
            "SELECT current_setting('server_version_num'), current_setting('server_encoding')",
            &[],
        )
        .await?;
    check_postgres_version_num(&server.get::<_, String>(0))?;
    check_server_encoding(&server.get::<_, String>(1))
}

/// Refuse a `server_encoding` other than UTF8, naming the command that
/// creates a fresh UTF8 database.
fn check_server_encoding(server_encoding: &str) -> Result<()> {
    if server_encoding != "UTF8" {
        return Err(PostgresKernelError::Configuration(
            "the PostgreSQL database server_encoding must be UTF8; create a fresh UTF8 database with `CREATE DATABASE <name> ENCODING 'UTF8' TEMPLATE template0` and apply the package",
        ));
    }
    Ok(())
}

async fn role_exists(client: &impl GenericClient, role: &SqlIdentifier) -> Result<bool> {
    Ok(client
        .query_opt(
            "SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = $1",
            &[&role.as_str()],
        )
        .await?
        .is_some())
}

async fn current_role_identifier(client: &impl GenericClient) -> Result<SqlIdentifier> {
    let role: String = client.query_one("SELECT current_user", &[]).await?.get(0);
    SqlIdentifier::parse(&role)
}

/// Candidate identity installed into a clean schema-test database.
#[cfg(all(feature = "runtime", feature = "tooling"))]
pub struct SchemaTestDatabaseIdentity<'a> {
    pub database_id: &'a str,
    pub package_digest: &'a str,
}

/// Opaque capability for the production pre-sign schema-test executor.
///
/// It is intentionally not a prepared server: callers cannot obtain a pool,
/// client, router, listener, or response from it. The fixture executor consumes
/// it inside the crate and dispatches only validated journey requests.
#[cfg(all(feature = "runtime", feature = "tooling"))]
pub struct PreparedSchemaTestDatabase {
    pool: RuntimePool,
    migration_connection: ConnectionConfig,
    expected: ExpectedRegistryIdentity,
    expected_catalog: ExpectedManagedCatalog,
    migration_role: SqlIdentifier,
    runtime_role: SqlIdentifier,
    lock_key: RegistryLockKey,
}

#[cfg(all(feature = "runtime", feature = "tooling"))]
#[derive(Clone)]
pub(crate) struct PreparedSchemaTestCatalogVerifier {
    migration_connection: ConnectionConfig,
    expected: ExpectedRegistryIdentity,
    expected_catalog: ExpectedManagedCatalog,
    migration_role: SqlIdentifier,
    runtime_role: SqlIdentifier,
    lock_key: RegistryLockKey,
}

#[cfg(all(feature = "runtime", feature = "tooling"))]
impl PreparedSchemaTestDatabase {
    pub(crate) fn pool(&self) -> RuntimePool {
        self.pool.clone()
    }

    pub(crate) fn expected(&self) -> &ExpectedRegistryIdentity {
        &self.expected
    }

    pub(crate) fn lock_key(&self) -> RegistryLockKey {
        self.lock_key
    }

    pub(crate) fn catalog_verifier(&self) -> PreparedSchemaTestCatalogVerifier {
        PreparedSchemaTestCatalogVerifier {
            migration_connection: self.migration_connection.clone(),
            expected: self.expected.clone(),
            expected_catalog: self.expected_catalog.clone(),
            migration_role: self.migration_role.clone(),
            runtime_role: self.runtime_role.clone(),
            lock_key: self.lock_key,
        }
    }

    pub(crate) fn import_authority_service(
        &self,
        audit: crate::audit::RegistryAudit,
        registry: std::sync::Arc<CompiledRegistry>,
    ) -> crate::import_authority::ImportAuthorityOperatorService {
        crate::import_authority::ImportAuthorityOperatorService::new_for_schema_test(
            self.expected.clone(),
            self.expected_catalog.clone(),
            self.lock_key,
            self.migration_connection.clone(),
            self.migration_role.clone(),
            self.runtime_role.clone(),
            audit,
            registry,
        )
    }
}

#[cfg(all(feature = "runtime", feature = "tooling"))]
impl PreparedSchemaTestCatalogVerifier {
    pub(crate) async fn verify(&self) -> Result<()> {
        let (mut client, connection_task) = connect_schema_test(&self.migration_connection).await?;
        verify_migration_role(&client, &self.migration_role).await?;
        let transaction = client.transaction().await?;
        transaction
            .batch_execute("SET LOCAL lock_timeout = '5s'")
            .await?;
        transaction
            .execute(
                "SELECT pg_advisory_xact_lock_shared($1)",
                &[&self.lock_key.get()],
            )
            .await
            .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
        verify_catalog_identity_for_catalog(
            &transaction,
            &self.expected,
            &self.expected_catalog,
            &self.migration_role,
            &self.runtime_role,
        )
        .await?;
        transaction.commit().await?;
        connection_task.abort();
        Ok(())
    }
}

/// Prepare a clean, pre-provisioned PostgreSQL target for a pre-sign schema
/// test. The caller supplies the explicit migration and runtime connection
/// configurations resolved from trusted runtime configuration.
#[cfg(all(feature = "runtime", feature = "tooling"))]
pub async fn prepare_schema_test_database_with_connections(
    migration_connection: &ConnectionConfig,
    runtime_connection: &ConnectionConfig,
    migration_role: &SqlIdentifier,
    runtime_role: &SqlIdentifier,
    registry: &CompiledRegistry,
    identity: SchemaTestDatabaseIdentity<'_>,
) -> Result<PreparedSchemaTestDatabase> {
    let (mut migration, migration_task) = connect_schema_test(migration_connection).await?;
    verify_migration_role(&migration, migration_role).await?;
    // The runtime connection's identity and role attributes need no managed
    // schema, so a misconfigured runtime role is refused before anything is
    // written.
    let (runtime_precheck, runtime_precheck_task) = connect_schema_test(runtime_connection).await?;
    let precheck =
        verify_schema_test_runtime_identity(&runtime_precheck, migration_role, runtime_role).await;
    runtime_precheck_task.abort();
    precheck?;
    // The scratch database is its own activation of the candidate, so its
    // scope values never collide with a deployed activation's.
    let activation_id = uuid::Uuid::new_v4().hyphenated().to_string();
    let transaction = migration.transaction().await?;
    refuse_existing_managed_objects(&transaction).await?;
    install_compiled_schema(&transaction, registry, runtime_role).await?;
    retain_descriptor(&transaction, registry, &activation_id)
        .await
        .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
    install_empty_history_baseline_for_compiled_registry(&transaction, registry, &activation_id)
        .await?;
    super::timer::initialize_record_timer_bindings(&transaction, registry, &activation_id).await?;

    let expected_catalog = ExpectedManagedCatalog::compiled(registry);
    let schema_fingerprint =
        managed_schema_fingerprint(&transaction, runtime_role, &expected_catalog).await?;
    let expected = ExpectedRegistryIdentity {
        package_id: registry.registry_id().to_owned(),
        database_id: identity.database_id.to_owned(),
        package_digest: identity.package_digest.to_owned(),
        activation_id,
        schema_fingerprint,
    };
    expected.validate()?;
    super::catalog::ensure_activation_policy_layout_columns(&transaction).await?;
    let inserted = transaction
        .execute(
            "INSERT INTO registry_internal.registry_state (
                 singleton, package_id, database_id, active_package_digest,
                 active_activation_id, schema_fingerprint, maintenance_status, policy_layout
             ) VALUES (true, $1, $2, $3, $4, $5, 'ready', 'role-scoped')",
            &[
                &expected.package_id,
                &expected.database_id,
                &expected.package_digest,
                &expected.activation_uuid()?,
                &expected.schema_fingerprint,
            ],
        )
        .await?;
    if inserted != 1 {
        return Err(PostgresKernelError::CatalogInvariant(
            "schema-test registry state was not installed exactly once",
        ));
    }
    verify_catalog_identity_for_catalog(
        &transaction,
        &expected,
        &expected_catalog,
        migration_role,
        runtime_role,
    )
    .await?;
    transaction.commit().await?;
    migration_task.abort();

    let pool = runtime_connection.build_pool()?;
    let (runtime, runtime_task) = connect_schema_test(runtime_connection).await?;
    verify_schema_test_runtime_role(&runtime, migration_role, runtime_role).await?;
    verify_catalog_identity_for_catalog(
        &runtime,
        &expected,
        &expected_catalog,
        migration_role,
        runtime_role,
    )
    .await?;
    runtime_task.abort();

    let lock_key = RegistryLockKey::derive(&expected.package_id)?;
    Ok(PreparedSchemaTestDatabase {
        pool,
        migration_connection: migration_connection.clone(),
        expected,
        expected_catalog,
        migration_role: migration_role.clone(),
        runtime_role: runtime_role.clone(),
        lock_key,
    })
}

/// What a fresh install of one compiled Registry measures on a disposable
/// database: the managed schema fingerprint and the server's PostgreSQL major
/// version.
#[cfg(all(feature = "runtime", feature = "tooling"))]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SchemaMeasurement {
    pub fingerprint: String,
    pub postgres_major: u16,
}

/// Install one compiled Registry into an empty disposable database transaction,
/// verify the exact managed catalog, roll the transaction back, and return only
/// its schema fingerprint and the server's PostgreSQL major version. This is a
/// measurement path only: it never writes active package identity and it never
/// returns a pool, client, database id, role, URL, or SQL.
#[cfg(all(feature = "runtime", feature = "tooling"))]
pub(crate) async fn rehearse_schema_fingerprint_with_connection(
    migration_connection: &ConnectionConfig,
    migration_role: &SqlIdentifier,
    runtime_role: &SqlIdentifier,
    registry: &CompiledRegistry,
) -> std::result::Result<SchemaMeasurement, SchemaRehearsalError> {
    let (mut migration, migration_task) = connect_schema_test_with_cause(migration_connection)
        .await
        .map_err(SchemaRehearsalError::Connection)?;
    let migration_result: Result<SchemaMeasurement> = async {
        verify_migration_role(&migration, migration_role).await?;
        let transaction = migration.transaction().await?;
        transaction
            .batch_execute("SET LOCAL lock_timeout = '5s'")
            .await?;
        refuse_existing_managed_objects(&transaction).await?;
        install_compiled_schema(&transaction, registry, runtime_role).await?;
        let expected_catalog = ExpectedManagedCatalog::compiled(registry);
        let fingerprint =
            managed_schema_fingerprint(&transaction, runtime_role, &expected_catalog).await?;
        let postgres_major = postgres_major(&transaction).await?;
        transaction.rollback().await?;
        Ok(SchemaMeasurement {
            fingerprint,
            postgres_major,
        })
    }
    .await;
    migration_task.abort();
    migration_result.map_err(SchemaRehearsalError::Kernel)
}

/// One schema rehearsal refusal, retaining a closed connection class only for
/// the initial connect and the existing value-free kernel error thereafter.
#[cfg(all(feature = "runtime", feature = "tooling"))]
pub(crate) enum SchemaRehearsalError {
    Connection(DatabaseConnectionCause),
    Kernel(PostgresKernelError),
}

#[cfg(all(feature = "runtime", feature = "tooling"))]
pub(super) async fn connect_schema_test(
    config: &ConnectionConfig,
) -> Result<(Client, tokio::task::JoinHandle<()>)> {
    connect_schema_test_with_cause(config)
        .await
        .map_err(|_| PostgresKernelError::Connection)
}

#[cfg(all(feature = "runtime", feature = "tooling"))]
async fn connect_schema_test_with_cause(
    config: &ConnectionConfig,
) -> std::result::Result<(Client, tokio::task::JoinHandle<()>), DatabaseConnectionCause> {
    match config.tls_connector() {
        ConnectionTls::Rustls(connector) => {
            let (client, connection) = config
                .postgres()
                .connect(connector)
                .await
                .map_err(|error| config.connection_cause(&error))?;
            let task = tokio::spawn(async move {
                let _ = connection.await;
            });
            Ok((client, task))
        }
        ConnectionTls::Plaintext => {
            let (client, connection) = config
                .postgres()
                .connect(NoTls)
                .await
                .map_err(|error| config.connection_cause(&error))?;
            let task = tokio::spawn(async move {
                let _ = connection.await;
            });
            Ok((client, task))
        }
    }
}

#[cfg(all(feature = "runtime", feature = "tooling"))]
pub(super) async fn refuse_existing_managed_objects(client: &impl GenericClient) -> Result<()> {
    client
        .batch_execute("SAVEPOINT registry_empty_schema_probe")
        .await?;
    let empty = client
        .batch_execute(
            "DROP SCHEMA registry_internal RESTRICT;
             DROP SCHEMA registry_data RESTRICT;
             DROP SCHEMA registry_source RESTRICT;
             DROP SCHEMA registry_derived RESTRICT;
             DROP SCHEMA registry_context RESTRICT",
        )
        .await
        .is_ok();
    client
        .batch_execute(
            "ROLLBACK TO SAVEPOINT registry_empty_schema_probe;
             RELEASE SAVEPOINT registry_empty_schema_probe",
        )
        .await?;
    if !empty {
        return Err(PostgresKernelError::CatalogInvariant(
            "schema-test database is not clean",
        ));
    }
    Ok(())
}

/// Checks the runtime connection's identity and role attributes, which need
/// none of the managed schemas.
#[cfg(all(feature = "runtime", feature = "tooling"))]
async fn verify_schema_test_runtime_identity(
    client: &impl GenericClient,
    migration_role: &SqlIdentifier,
    runtime_role: &SqlIdentifier,
) -> Result<()> {
    let row = client
        .query_one(
            "SELECT current_user,
                    rolsuper,
                    rolbypassrls,
                    rolcreatedb,
                    rolcreaterole,
                    current_user = $1,
                    pg_has_role(current_user, $1, 'MEMBER'),
                    has_database_privilege(current_user, current_database(), 'CREATE')
               FROM pg_catalog.pg_roles
              WHERE rolname = current_user",
            &[&migration_role.as_str()],
        )
        .await?;
    if row.get::<_, String>(0) != runtime_role.as_str()
        || (1..=7).any(|index| row.get::<_, bool>(index))
    {
        return Err(PostgresKernelError::RoleInvariant(
            "schema-test runtime connection uses unexpected authority",
        ));
    }
    Ok(())
}

/// Checks that the runtime connection holds no CREATE on, and owns nothing in,
/// the managed schemas, which exist only once the install has committed.
#[cfg(all(feature = "runtime", feature = "tooling"))]
async fn verify_schema_test_runtime_role(
    client: &impl GenericClient,
    migration_role: &SqlIdentifier,
    runtime_role: &SqlIdentifier,
) -> Result<()> {
    verify_schema_test_runtime_identity(client, migration_role, runtime_role).await?;
    let row = client
        .query_one(
            "SELECT has_schema_privilege(current_user, 'registry_internal', 'CREATE'),
                    has_schema_privilege(current_user, 'registry_data', 'CREATE'),
                    has_schema_privilege(current_user, 'registry_source', 'CREATE'),
                    has_schema_privilege(current_user, 'registry_derived', 'CREATE'),
                    has_schema_privilege(current_user, 'registry_context', 'CREATE'),
                    EXISTS (
                        SELECT 1
                          FROM pg_catalog.pg_class c
                          JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                         WHERE n.nspname IN (
                             'registry_internal',
                             'registry_data',
                             'registry_source',
                             'registry_derived',
                             'registry_context'
                         )
                           AND c.relowner = (
                               SELECT oid
                                 FROM pg_catalog.pg_roles
                                WHERE rolname = current_user
                           )
                    )",
            &[],
        )
        .await?;
    if (0..=5).any(|index| row.get::<_, bool>(index)) {
        return Err(PostgresKernelError::RoleInvariant(
            "schema-test runtime connection uses unexpected authority",
        ));
    }
    Ok(())
}

fn quote_compiled_identifier(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

#[cfg(test)]
mod tests {
    use super::{
        check_postgres_version_num, check_server_encoding, postgres_version_num_is_supported,
    };

    #[test]
    fn postgres_version_gate_refuses_16_and_accepts_17() {
        assert!(!postgres_version_num_is_supported(160_000));
        assert!(postgres_version_num_is_supported(170_000));
        assert!(check_postgres_version_num("180000").is_ok());
        for refused in ["169999", "not-a-version"] {
            let refusal = check_postgres_version_num(refused).expect_err("an unsupported server");
            assert_eq!(
                refusal.to_string(),
                "invalid PostgreSQL configuration: PostgreSQL 17 or newer is required"
            );
        }
    }

    #[test]
    fn a_non_utf8_database_is_refused_with_the_create_database_command() {
        assert!(check_server_encoding("UTF8").is_ok());
        for refused in ["SQL_ASCII", "LATIN1"] {
            let refusal = check_server_encoding(refused).expect_err("a non-UTF8 database");
            assert_eq!(
                refusal.to_string(),
                "invalid PostgreSQL configuration: the PostgreSQL database server_encoding must be UTF8; create a fresh UTF8 database with `CREATE DATABASE <name> ENCODING 'UTF8' TEMPLATE template0` and apply the package"
            );
        }
    }
}
