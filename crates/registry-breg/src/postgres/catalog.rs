// SPDX-License-Identifier: Apache-2.0

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
};

use sha2::{Digest, Sha256};
use tokio_postgres::GenericClient;

use registry_platform_crypto::field_encryption::FIELD_ENCRYPTION_ALGORITHM;

use crate::action_continuation::ACTION_CONTINUATIONS_TABLE;
use crate::generated_ddl::{
    DdlObjectOwner, DdlPolicyRole, DdlStatementKind, PolicyCommand, PolicyRoleKey, PolicyRoleKind,
    TablePrivilege,
};
use crate::idempotency::sha256_reference;
use crate::membership::MembershipLocks;
use crate::model::CompiledRegistry;

#[cfg(feature = "postgres-test")]
use super::schema::install_empty_history_baseline_for_compiled_registry;
use super::{
    migration_ledger::install_migration_ledger, prepared_indexes::UnfinishedIndexes,
    roles::policy_role_name, spatial_bbox_role, PostgresKernelError, Result, RuntimeRevoke,
    SqlIdentifier,
};

/// The schemas a package creates its tables, functions and policies in. The
/// migration role owns them.
pub const MANAGED_SCHEMAS: &[&str] = &[
    "registry_internal",
    "registry_data",
    "registry_source",
    "registry_derived",
    "registry_context",
];
const TABLE_OWNER_PRIVILEGES: &[&str] = &[
    "DELETE",
    "INSERT",
    "MAINTAIN",
    "REFERENCES",
    "SELECT",
    "TRIGGER",
    "TRUNCATE",
    "UPDATE",
];
const SEQUENCE_OWNER_PRIVILEGES: &[&str] = &["SELECT", "UPDATE", "USAGE"];
const FUNCTION_OWNER_PRIVILEGES: &[&str] = &["EXECUTE"];
// The delivery objects belong to the platform delivery schema, so their
// names come from there. A unit test below holds this list against the
// library's own, and the runtime privileges on each stay Base Registry
// Engine's decision.
const DELIVERY_TABLE_PRIVILEGES: &[(&str, &[&str])] = &[
    ("registry_internal.registry_outbox", &["INSERT", "SELECT"]),
    (
        "registry_internal.registry_webhook_deliveries",
        &["INSERT", "SELECT"],
    ),
    (
        "registry_internal.registry_webhook_delivery_state",
        &["INSERT", "SELECT", "UPDATE"],
    ),
];
const DELIVERY_SEQUENCE: &str = "registry_internal.registry_outbox_outbox_id_seq";

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum ManagedObjectKind {
    Schema,
    Table,
    View,
    Sequence,
    Function,
}

impl ManagedObjectKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Schema => "schema",
            Self::Table => "table",
            Self::View => "view",
            Self::Sequence => "sequence",
            Self::Function => "function",
        }
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct ManagedObject {
    kind: ManagedObjectKind,
    name: String,
    owner: DdlObjectOwner,
    runtime_privileges: BTreeSet<String>,
    spatial_bbox_privileges: BTreeSet<String>,
    policy_role_privileges: BTreeMap<PolicyRoleKey, BTreeSet<String>>,
    row_security: Option<(bool, bool)>,
}

/// Minimal privilege plan granted to derived per-profile PostgreSQL roles.
///
/// Shared by ACL reconciliation (`schema.rs`) and closed-catalog verification
/// (`catalog.rs`) so both enforce the exact same least-privilege set.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(super) struct PolicyRoleGrantPlan {
    pub(super) schemas: BTreeMap<String, BTreeSet<PolicyRoleKey>>,
    pub(super) tables: BTreeMap<String, BTreeMap<PolicyRoleKey, BTreeSet<String>>>,
    pub(super) columns:
        BTreeMap<String, BTreeMap<String, BTreeMap<PolicyRoleKey, BTreeSet<String>>>>,
    pub(super) views: BTreeMap<String, BTreeMap<PolicyRoleKey, BTreeSet<String>>>,
    pub(super) functions: BTreeMap<String, BTreeSet<PolicyRoleKey>>,
}

impl PolicyRoleGrantPlan {
    pub(super) fn grant_schema(&mut self, schema: &str, role: PolicyRoleKey) {
        self.schemas
            .entry(schema.to_owned())
            .or_default()
            .insert(role);
    }

    pub(super) fn grant_table(
        &mut self,
        schema: &str,
        table: &str,
        role: PolicyRoleKey,
        priv_sql: &str,
    ) {
        self.grant_schema(schema, role.clone());
        self.tables
            .entry(format!("{schema}.{table}"))
            .or_default()
            .entry(role)
            .or_default()
            .insert(priv_sql.to_owned());
    }

    pub(super) fn grant_column(
        &mut self,
        schema: &str,
        table: &str,
        column: &str,
        role: PolicyRoleKey,
        priv_sql: &str,
    ) {
        self.grant_schema(schema, role.clone());
        self.columns
            .entry(format!("{schema}.{table}"))
            .or_default()
            .entry(column.to_owned())
            .or_default()
            .entry(role)
            .or_default()
            .insert(priv_sql.to_owned());
    }

    pub(super) fn grant_view(
        &mut self,
        schema: &str,
        view: &str,
        role: PolicyRoleKey,
        priv_sql: &str,
    ) {
        self.grant_schema(schema, role.clone());
        self.views
            .entry(format!("{schema}.{view}"))
            .or_default()
            .entry(role)
            .or_default()
            .insert(priv_sql.to_owned());
    }

    pub(super) fn grant_function(&mut self, signature: &str, schema: &str, role: PolicyRoleKey) {
        self.grant_schema(schema, role.clone());
        self.functions
            .entry(signature.to_owned())
            .or_default()
            .insert(role);
    }

    pub(super) fn roles(&self) -> BTreeSet<PolicyRoleKey> {
        let mut roles = BTreeSet::new();
        for set in self.schemas.values() {
            roles.extend(set.iter().cloned());
        }
        for map in self.tables.values() {
            roles.extend(map.keys().cloned());
        }
        for cols in self.columns.values() {
            for map in cols.values() {
                roles.extend(map.keys().cloned());
            }
        }
        for map in self.views.values() {
            roles.extend(map.keys().cloned());
        }
        for set in self.functions.values() {
            roles.extend(set.iter().cloned());
        }
        roles
    }
}

const PROPOSAL_INTERNAL_SELECT_TABLES: &[&str] = &[
    "registry_proposal_state",
    "registry_proposal_submissions",
    "registry_proposal_targets",
    "registry_proposal_activation_compatibility",
    "registry_state",
];
const TIMER_INTERNAL_SELECT_TABLES: &[&str] = &[
    "registry_record_timer_generations",
    "registry_record_timer_current",
    "registry_record_timer_bindings",
    "registry_record_timer_control",
    "registry_state",
];
const STATISTICAL_INTERNAL_SELECT_TABLES: &[&str] =
    &["registry_commit_head", "registry_revision_commits"];
const HISTORY_PROBE_INTERNAL_SELECT_TABLES: &[&str] = &[
    "registry_revisions",
    "registry_revision_commit_members",
    "registry_revision_commits",
];
const EXTERNAL_VIEW_INTERNAL_SELECT_TABLES: &[&str] = &[
    "registry_external_projection_scopes",
    "registry_external_projection_snapshots",
    "registry_external_projection_values",
];

pub(super) fn policy_role_grants(registry: &CompiledRegistry) -> PolicyRoleGrantPlan {
    use crate::contract::Operation;

    let mut plan = PolicyRoleGrantPlan::default();
    let ddl = registry.ddl();
    let entities = registry.entities();
    let mut proposal_apply_roles = BTreeSet::new();

    // 1. Table privileges driven directly by generated role-scoped policies.
    for table in &ddl.tables {
        for policy in &table.policies {
            let DdlPolicyRole::PolicyRoles(keys) = &policy.applies_to else {
                continue;
            };
            let references_proposal_state = policy
                .using_expression
                .as_deref()
                .is_some_and(|expr| expr.contains("registry_internal.registry_proposal_state"))
                || policy
                    .check_expression
                    .as_deref()
                    .is_some_and(|expr| expr.contains("registry_internal.registry_proposal_state"));
            for key in keys {
                plan.grant_table("registry_data", &table.physical_name, key.clone(), "SELECT");
                match policy.command {
                    PolicyCommand::Insert => {
                        plan.grant_table(
                            "registry_data",
                            &table.physical_name,
                            key.clone(),
                            "INSERT",
                        );
                    }
                    PolicyCommand::Update => {
                        if policy.check_expression.as_deref() == Some("false") {
                            plan.grant_column(
                                "registry_data",
                                &table.physical_name,
                                "record_id",
                                key.clone(),
                                "UPDATE",
                            );
                        } else {
                            plan.grant_table(
                                "registry_data",
                                &table.physical_name,
                                key.clone(),
                                "UPDATE",
                            );
                        }
                    }
                    PolicyCommand::Select | PolicyCommand::All => {}
                }
                if references_proposal_state {
                    proposal_apply_roles.insert(key.clone());
                }
            }
        }
    }

    // Remove redundant UPDATE (record_id) column grants where full table UPDATE is held.
    for (table_name, role_privs) in &plan.tables {
        if let Some(cols) = plan.columns.get_mut(table_name) {
            if let Some(col_roles) = cols.get_mut("record_id") {
                for (role, privs) in role_privs {
                    if privs.contains("UPDATE") {
                        col_roles.remove(role);
                    }
                }
                if col_roles.is_empty() {
                    cols.remove("record_id");
                }
            }
            if cols.is_empty() {
                plan.columns.remove(table_name);
            }
        }
    }

    // 2. Minimal SELECT-only registry_internal grants for Proposal Apply roles.
    for role in proposal_apply_roles {
        for table in PROPOSAL_INTERNAL_SELECT_TABLES {
            plan.grant_table("registry_internal", table, role.clone(), "SELECT");
        }
    }

    // 3. Record role view, read-path, derived-relation, probe, and internal SELECT grants.
    let statistical_entities: BTreeSet<&str> = registry
        .statistical_datasets()
        .values()
        .map(|dataset| dataset.unit_entity_id.as_str())
        .collect();
    for entity in entities.values() {
        for profile in entity.access_profiles.values() {
            let role = PolicyRoleKey::record(&profile.id);
            plan.grant_view(
                "registry_source",
                &entity.source_relation.sql_name,
                role.clone(),
                "SELECT",
            );
            plan.grant_table(
                "registry_data",
                &entity.physical_table,
                role.clone(),
                "SELECT",
            );
            if profile
                .operations
                .iter()
                .any(|op| matches!(op, Operation::Create | Operation::Batch))
            {
                plan.grant_table(
                    "registry_data",
                    &entity.physical_table,
                    role.clone(),
                    "INSERT",
                );
            }
            if profile
                .operations
                .iter()
                .any(|op| matches!(op, Operation::Patch | Operation::Tombstone))
            {
                plan.grant_table(
                    "registry_data",
                    &entity.physical_table,
                    role.clone(),
                    "UPDATE",
                );
            }
            for relation in entity.derived_relations.values() {
                let derived_view = crate::generated_ddl::derived_view_name(
                    &entity.source_relation.sql_name,
                    &relation.id,
                );
                plan.grant_view("registry_derived", &derived_view, role.clone(), "SELECT");
                for src_id in &relation.source_entities {
                    if let Some(src) = entities.get(src_id) {
                        plan.grant_view(
                            "registry_source",
                            &src.source_relation.sql_name,
                            role.clone(),
                            "SELECT",
                        );
                        plan.grant_table(
                            "registry_data",
                            &src.physical_table,
                            role.clone(),
                            "SELECT",
                        );
                    }
                }
                if relation.uses_evaluation_date {
                    plan.grant_function(
                        "registry_context.evaluation_date()",
                        "registry_context",
                        role.clone(),
                    );
                }
            }
            if profile.operations.contains(&Operation::List)
                && profile
                    .spatial_queries
                    .as_ref()
                    .and_then(|s| s.bbox.as_ref())
                    .is_some()
            {
                let view_name = crate::physical_names::spatial_candidate_view_name(&entity.id);
                plan.grant_view("registry_context", &view_name, role.clone(), "SELECT");
                plan.grant_function(
                    &format!(
                        "registry_context.{}()",
                        crate::generated_ddl::SPATIAL_BBOX_FUNCTION_NAME
                    ),
                    "registry_context",
                    role.clone(),
                );
            }
            if statistical_entities.contains(entity.id.as_str()) {
                for table in STATISTICAL_INTERNAL_SELECT_TABLES {
                    plan.grant_table("registry_internal", table, role.clone(), "SELECT");
                }
            }
            if profile
                .operations
                .iter()
                .any(|op| matches!(op, Operation::Snapshot | Operation::Revisions))
                && !crate::membership::row_probes(entity, &profile.id).is_empty()
            {
                for table in HISTORY_PROBE_INTERNAL_SELECT_TABLES {
                    plan.grant_table("registry_internal", table, role.clone(), "SELECT");
                }
            }
            for grant in &profile.read_paths {
                let Some(path) = entity.read_paths.get(&grant.path) else {
                    continue;
                };
                if let Some(through) = entities.get(&path.through) {
                    plan.grant_view(
                        "registry_source",
                        &through.source_relation.sql_name,
                        role.clone(),
                        "SELECT",
                    );
                    plan.grant_table(
                        "registry_data",
                        &through.physical_table,
                        role.clone(),
                        "SELECT",
                    );
                }
                if let Some(target) = entities.get(&path.to) {
                    plan.grant_view(
                        "registry_source",
                        &target.source_relation.sql_name,
                        role.clone(),
                        "SELECT",
                    );
                    plan.grant_table(
                        "registry_data",
                        &target.physical_table,
                        role.clone(),
                        "SELECT",
                    );
                    for relation in target.derived_relations.values() {
                        let derived_view = crate::generated_ddl::derived_view_name(
                            &target.source_relation.sql_name,
                            &relation.id,
                        );
                        plan.grant_view("registry_derived", &derived_view, role.clone(), "SELECT");
                        for src_id in &relation.source_entities {
                            if let Some(src) = entities.get(src_id) {
                                plan.grant_view(
                                    "registry_source",
                                    &src.source_relation.sql_name,
                                    role.clone(),
                                    "SELECT",
                                );
                                plan.grant_table(
                                    "registry_data",
                                    &src.physical_table,
                                    role.clone(),
                                    "SELECT",
                                );
                            }
                        }
                        if relation.uses_evaluation_date {
                            plan.grant_function(
                                "registry_context.evaluation_date()",
                                "registry_context",
                                role.clone(),
                            );
                        }
                    }
                }
            }
            for index in 0..entity
                .consent_requirements
                .get(&profile.id)
                .map_or(0, Vec::len)
            {
                let name = crate::consent::function_name(&entity.id, &profile.id, index);
                plan.grant_function(
                    &format!("registry_context.{name}()"),
                    "registry_context",
                    role.clone(),
                );
            }
        }
        if let Some(declaration) = entity.membership.as_ref() {
            if !declaration.profiles.is_empty()
                && crate::membership::parties_source_predicate(entity, "membership").is_some()
            {
                let name = crate::membership::parties_function_name(&entity.id);
                let id = format!("registry_context.{name}");
                let sig = format!("{id}()");
                if ddl.functions.iter().any(|f| f.id == id) {
                    for profile in &declaration.profiles {
                        plan.grant_function(
                            &sig,
                            "registry_context",
                            PolicyRoleKey::record(profile),
                        );
                    }
                }
            }
        }
        let mandate_profiles: BTreeSet<&str> = registry
            .access()
            .mandate_checks
            .iter()
            .filter(|grant| grant.sources.contains(&entity.id))
            .map(|grant| grant.profile.id.as_str())
            .collect();
        if !mandate_profiles.is_empty() {
            let name = crate::membership::mandate_function_name(&entity.id);
            for profile in mandate_profiles {
                plan.grant_function(
                    &format!("registry_context.{name}(text, uuid)"),
                    "registry_context",
                    PolicyRoleKey::record(profile),
                );
            }
        }
    }

    // 4. External-view internal SELECT grants (both read-grant and refresh profiles).
    for profile_id in registry
        .external_views()
        .grants
        .keys()
        .chain(registry.external_views().refresh.keys())
    {
        let role = PolicyRoleKey::record(profile_id);
        for table in EXTERNAL_VIEW_INTERNAL_SELECT_TABLES {
            plan.grant_table("registry_internal", table, role.clone(), "SELECT");
        }
    }

    // 5. Membership probe EXECUTE grants matched to the exact invoking roles.
    for probe in crate::membership::probes(entities, registry.actions(), MembershipLocks::Current) {
        let boundary = probe.boundary;
        let arguments = if boundary.is_within() && !probe.locks {
            ""
        } else {
            "uuid"
        };
        let sig = format!("registry_context.{}({arguments})", probe.name);
        for role in probe.roles {
            // The reach and lock helpers of a `within` boundary run as their
            // caller and walk the hierarchy's closure table.
            if let Some(closure) = boundary.closure_table.as_deref() {
                plan.grant_table("registry_derived", closure, role.clone(), "SELECT");
            }
            plan.grant_function(&sig, "registry_context", role);
        }
    }

    // A caller's `within` list filter reads the closure table of the hierarchy
    // the filtered reference names, under the Record role of the read.
    for operation in &registry.queries().operations {
        let Some(entity) = entities.get(&operation.entity_id) else {
            continue;
        };
        for filter in &operation.filter_fields {
            if !filter
                .operators
                .contains(&crate::model::CompiledQueryFilterOperator::Within)
            {
                continue;
            }
            let Some(crate::contract::FieldTypeSource::Reference { target, .. }) = entity
                .fields
                .get(&filter.field)
                .map(|field| &field.field_type)
            else {
                continue;
            };
            plan.grant_table(
                "registry_derived",
                &crate::hierarchy::closure_table_name(target),
                PolicyRoleKey::record(&operation.profile_id),
                "SELECT",
            );
        }
    }

    // 6. Timer system role grants.
    if registry.timers().next().is_some() {
        let timer_role = PolicyRoleKey::system(crate::mutation::TIMER_ACCESS_PROFILE);
        for descriptor in super::timer::timer_policy_descriptors(registry) {
            let table = descriptor
                .table
                .strip_prefix("registry_data.")
                .unwrap_or(&descriptor.table);
            plan.grant_table("registry_data", table, timer_role.clone(), "SELECT");
            match descriptor.command {
                "a" => plan.grant_table("registry_data", table, timer_role.clone(), "INSERT"),
                "w" if descriptor.name.ends_with("_update") => {
                    plan.grant_table("registry_data", table, timer_role.clone(), "UPDATE");
                }
                "w" if descriptor.name.ends_with("_lock") => {
                    plan.grant_column(
                        "registry_data",
                        table,
                        "record_id",
                        timer_role.clone(),
                        "UPDATE",
                    );
                }
                _ => {}
            }
        }
        // Remove redundant UPDATE (record_id) on timer tables with full UPDATE.
        for (table_name, role_privs) in &plan.tables {
            if role_privs
                .get(&timer_role)
                .is_some_and(|privs| privs.contains("UPDATE"))
            {
                if let Some(cols) = plan.columns.get_mut(table_name) {
                    if let Some(col_roles) = cols.get_mut("record_id") {
                        col_roles.remove(&timer_role);
                        if col_roles.is_empty() {
                            cols.remove("record_id");
                        }
                    }
                    if cols.is_empty() {
                        plan.columns.remove(table_name);
                    }
                }
            }
        }
        for table in TIMER_INTERNAL_SELECT_TABLES {
            plan.grant_table("registry_internal", table, timer_role.clone(), "SELECT");
        }
    }

    // 7. Derived roles writing tables with CRS84 polygon CHECK constraints need
    // EXECUTE on the SECURITY INVOKER validator function.
    if let Some(polygon_fn) = ddl.functions.iter().find(|function| {
        function.name == crate::generated_ddl::SPATIAL_POLYGON_CONTRACT_FUNCTION_NAME
    }) {
        let sig = format!(
            "{}.{}({})",
            polygon_fn.schema, polygon_fn.name, polygon_fn.arguments
        );
        let polygon_roles: BTreeSet<PolicyRoleKey> = entities
            .values()
            .filter(|entity| {
                entity.fields.values().any(|field| {
                    matches!(
                        field.field_type,
                        crate::contract::FieldTypeSource::Crs84Polygon { .. }
                    )
                })
            })
            .flat_map(|entity| {
                plan.tables
                    .get(&format!("registry_data.{}", entity.physical_table))
                    .into_iter()
                    .flat_map(|role_privs| role_privs.iter())
                    .filter(|(_, privs)| privs.contains("INSERT") || privs.contains("UPDATE"))
                    .map(|(role, _)| role.clone())
            })
            .collect();
        for role in polygon_roles {
            plan.grant_function(&sig, &polygon_fn.schema, role);
        }
    }

    plan
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct ManagedColumnPrivilege {
    table: String,
    column: String,
    grantee: String,
    privilege: String,
    grantable: bool,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct ManagedPolicy {
    table: String,
    name: String,
    command: String,
    permissive: bool,
    role: ManagedPolicyRole,
    has_using: bool,
    has_check: bool,
}

/// The active package's PostgreSQL row-policy layout.
///
/// Legacy databases omit role-scoped policies and join `registry_source` views
/// back to `registry_data` for `record_revision`. Role-scoped databases bind
/// every non-restrictive policy to derived per-profile roles and expose
/// `record_revision` on the source view. Unknown values are refused.
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub enum PolicyLayout {
    #[default]
    Legacy,
    RoleScoped,
}

impl PolicyLayout {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Legacy => "legacy",
            Self::RoleScoped => "role-scoped",
        }
    }

    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "legacy" => Ok(Self::Legacy),
            "role-scoped" => Ok(Self::RoleScoped),
            _ => Err(PostgresKernelError::CatalogInvariant(
                "the activation policy layout is unrecognized",
            )),
        }
    }
}

#[derive(Clone, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
enum ManagedPolicyRole {
    #[default]
    Public,
    Runtime,
    SpatialBbox,
    Owner,
    PolicyRoles(BTreeSet<crate::generated_ddl::PolicyRoleKey>),
}

/// Subject access-log table and expiry function, created by every apply.
const SUBJECT_ACCESS_LOG_TABLE: &str = "registry_internal.registry_subject_access_log";
const SUBJECT_ACCESS_LOG_EXPIRY: &str = "registry_internal.expire_subject_access_log()";

/// Exact managed PostgreSQL inventory accepted by catalog verification.
///
/// Construction is deliberately closed to one compiler-produced Registry and
/// an explicit product-owned inventory. There is no ambient-catalog mode.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct ManagedTrigger {
    table: String,
    name: String,
    function: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExpectedManagedCatalog {
    objects: BTreeSet<ManagedObject>,
    column_privileges: BTreeSet<ManagedColumnPrivilege>,
    policies: BTreeSet<ManagedPolicy>,
    triggers: BTreeSet<ManagedTrigger>,
    membership_locks: MembershipLocks,
    /// Qualified names of the indexes the package declares, to tell a
    /// declared index from a stray one when naming a repair. The schema
    /// fingerprint, not this list, closes the index inventory.
    declared_indexes: BTreeSet<String>,
    policy_layout: PolicyLayout,
    policy_roles: BTreeSet<PolicyRoleKey>,
    /// Whether the package was sealed without the table of continued Action
    /// revisions. Its activation then leaves the table out.
    pub(super) sealed_without_continuations: bool,
}

const MAX_DIAGNOSTIC_CATALOG_OBJECTS: usize = 64;
pub(crate) const MANAGED_OWNERSHIP_FINDING: &str =
    "managed object ownership differs from the closed catalog";

/// Names managed catalog objects whose shape differs from the compiled
/// package. This inventory carries identifiers only and never reads table
/// values, connection settings, role names, or credentials.
pub async fn catalog_drift_objects(
    client: &impl GenericClient,
    registry: &CompiledRegistry,
    expected_catalog: &ExpectedManagedCatalog,
) -> Result<Vec<String>> {
    let installed = installed_inventory(client, expected_catalog).await?;
    let expected_catalog = &*installed;
    let mut differences = BTreeSet::new();
    let rows = client
        .query(
            "SELECT 'schema', n.nspname::text
         FROM pg_catalog.pg_namespace n
         WHERE n.nspname = ANY($1::text[])
         UNION ALL
         SELECT CASE c.relkind WHEN 'r' THEN 'table' WHEN 'v' THEN 'view' ELSE 'sequence' END,
                n.nspname || '.' || c.relname
         FROM pg_catalog.pg_class c
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = ANY($1::text[]) AND c.relkind IN ('r', 'v', 'S')
         UNION ALL
         SELECT 'function', n.nspname || '.' || p.proname || '(' ||
                pg_catalog.pg_get_function_identity_arguments(p.oid) || ')'
         FROM pg_catalog.pg_proc p
         JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
         WHERE n.nspname = ANY($1::text[])",
            &[&MANAGED_SCHEMAS],
        )
        .await?;
    let actual_objects: BTreeSet<(String, String)> = rows
        .into_iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect();
    let expected_objects: BTreeSet<(String, String)> = expected_catalog
        .objects
        .iter()
        .map(|object| (object.kind.as_str().to_owned(), object.name.clone()))
        .collect();
    for (_, name) in actual_objects.symmetric_difference(&expected_objects) {
        differences.insert(name.clone());
    }

    let expected_indexes = &expected_catalog.declared_indexes;
    let accepted_prepared = super::prepared_indexes::verified_prepared_index_names(
        client,
        UnfinishedIndexes::AcceptRecorded,
    )
    .await?;
    let index_rows = client
        .query(
            "SELECT n.nspname || '.' || i.relname
         FROM pg_catalog.pg_index x
         JOIN pg_catalog.pg_class t ON t.oid = x.indrelid
         JOIN pg_catalog.pg_class i ON i.oid = x.indexrelid
         JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace
         LEFT JOIN pg_catalog.pg_constraint c ON c.conindid = i.oid
         WHERE n.nspname = ANY($1::text[]) AND c.oid IS NULL",
            &[&MANAGED_SCHEMAS],
        )
        .await?;
    let actual_indexes: BTreeSet<String> = index_rows
        .into_iter()
        .map(|row| row.get::<_, String>(0))
        .filter(|name| !accepted_prepared.contains(name))
        .collect();
    for name in actual_indexes.symmetric_difference(expected_indexes) {
        differences.insert(name.clone());
    }

    let constraint_rows = client
        .query(
            "SELECT n.nspname || '.' || t.relname, c.conname
         FROM pg_catalog.pg_constraint c
         JOIN pg_catalog.pg_class t ON t.oid = c.conrelid
         JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace
         WHERE n.nspname = ANY($1::text[])",
            &[&MANAGED_SCHEMAS],
        )
        .await?;
    let actual_constraints: BTreeSet<(String, String)> = constraint_rows
        .into_iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect();
    for statement in registry.ddl().statements.iter().filter(|statement| {
        statement.kind == DdlStatementKind::Constraint && statement.sql.contains(" UNIQUE ")
    }) {
        if let (Some(table), Some(name)) = (
            qualified_table_after(&statement.sql, "ALTER TABLE "),
            sql_identifier_after(&statement.sql, "ADD CONSTRAINT "),
        ) {
            if !actual_constraints.contains(&(table.clone(), name.clone())) {
                differences.insert(format!("{table}.{name}"));
            }
        }
    }

    let column_rows = client
        .query(
            "SELECT n.nspname || '.' || c.relname, a.attname, a.attnotnull
         FROM pg_catalog.pg_attribute a
         JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = 'registry_data' AND c.relkind = 'r'
           AND a.attnum > 0 AND NOT a.attisdropped",
            &[],
        )
        .await?;
    let actual_columns: BTreeMap<(String, String), bool> = column_rows
        .into_iter()
        .map(|row| ((row.get(0), row.get(1)), row.get(2)))
        .collect();
    for entity in registry.entities().values() {
        let table = format!("registry_data.{}", entity.physical_table);
        // A deleted table is already named above; its columns are not named
        // again, so they do not crowd the bounded inventory.
        if !actual_objects.contains(&("table".to_owned(), table.clone())) {
            continue;
        }
        for field in entity.fields.values().filter(|field| field.required) {
            // A deleted column is drift by the same name as a nullable one.
            if !matches!(
                actual_columns.get(&(table.clone(), field.physical_name.clone())),
                Some(true)
            ) {
                differences.insert(format!("{table}.{}", field.physical_name));
            }
        }
    }

    // A deleted schema is named once; the objects it held are not named
    // again, so they do not crowd the bounded inventory.
    let deleted_schemas: Vec<String> = MANAGED_SCHEMAS
        .iter()
        .filter(|schema| !actual_objects.contains(&("schema".to_owned(), (**schema).to_owned())))
        .map(|schema| format!("{schema}."))
        .collect();
    differences.retain(|name| {
        !deleted_schemas
            .iter()
            .any(|prefix| name.starts_with(prefix.as_str()))
    });

    // The inventory accepts a database without this table, which the schema
    // fingerprint of the package then refuses. Nothing else names it.
    if differences.is_empty()
        && !expected_catalog.sealed_without_continuations
        && !crate::action_continuation::table_exists(client).await?
    {
        differences.insert(ACTION_CONTINUATIONS_TABLE.to_owned());
    }

    Ok(differences
        .into_iter()
        .take(MAX_DIAGNOSTIC_CATALOG_OBJECTS)
        .collect())
}

fn sql_identifier_after(sql: &str, marker: &str) -> Option<String> {
    let rest = sql.split_once(marker)?.1.trim_start();
    if let Some(quoted) = rest.strip_prefix('"') {
        return quoted
            .split_once('"')
            .map(|(identifier, _)| identifier.to_owned());
    }
    rest.split_whitespace().next().map(str::to_owned)
}

fn qualified_table_after(sql: &str, marker: &str) -> Option<String> {
    Some(
        sql.split_once(marker)?
            .1
            .split_whitespace()
            .next()?
            .replace('"', ""),
    )
}

impl ExpectedManagedCatalog {
    fn add_statistical_release_store(&mut self) {
        for (table, privileges) in crate::statistics_store::STATISTICS_TABLES {
            self.table(
                &format!("registry_internal.{table}"),
                privileges.iter().copied(),
                std::iter::empty::<&str>(),
                Some((false, false)),
            );
        }
        self.function(
            crate::statistics_store::WITHDRAWAL_FUNCTION,
            Some("EXECUTE"),
            None,
        );
    }

    pub(crate) fn declared_indexes(&self) -> &BTreeSet<String> {
        &self.declared_indexes
    }

    /// Include private upgrade candidates only in the isolated installation test.
    #[cfg(all(test, feature = "postgres-test"))]
    pub(crate) fn with_test_indexes(
        mut self,
        indexes: &[super::prepared_indexes::StaticInternalIndexSpec],
    ) -> Self {
        self.declared_indexes.extend(
            indexes
                .iter()
                .map(|index| format!("{}.{}", index.schema, index.name)),
        );
        self
    }

    /// Exact product inventory for one compiled Registry.
    #[must_use]
    pub fn compiled(registry: &CompiledRegistry) -> Self {
        Self::from_ddl(registry, registry.ddl(), MembershipLocks::Current)
    }

    /// The inventory of a sealed package, whose release decides what its
    /// schema fingerprint covers.
    pub(crate) fn of_package(package: &crate::package::VerifiedPackage) -> Self {
        Self {
            sealed_without_continuations: package.predates_action_continuations(),
            ..Self::compiled(package.registry())
        }
    }

    fn from_ddl(
        registry: &CompiledRegistry,
        ddl: &crate::generated_ddl::DdlInventory,
        membership_locks: MembershipLocks,
    ) -> Self {
        let mut catalog = Self::base(membership_locks);
        catalog.declared_indexes = super::prepared_indexes::declared_index_names(registry);
        catalog.table(
            SUBJECT_ACCESS_LOG_TABLE,
            ["SELECT", "INSERT"],
            std::iter::empty::<&str>(),
            Some((false, false)),
        );
        catalog.function(SUBJECT_ACCESS_LOG_EXPIRY, Some("EXECUTE"), None);
        catalog.function(
            crate::action_evidence_retention::EXPIRY_FUNCTION,
            Some("EXECUTE"),
            None,
        );
        catalog.function(
            super::timer_retention::TIMER_RETENTION_FUNCTION,
            Some("EXECUTE"),
            None,
        );
        catalog.function(
            super::hook_retention::HOOK_RETENTION_FUNCTION,
            Some("EXECUTE"),
            None,
        );
        if ddl.requires_spatial_bbox() {
            catalog.grant_schema_spatial_bbox("registry_data");
            catalog.grant_schema_spatial_bbox("registry_context");
        }
        for (name, privileges) in DELIVERY_TABLE_PRIVILEGES.iter().copied().chain([
            (
                "registry_internal.registry_revisions",
                &["INSERT", "SELECT"][..],
            ),
            (
                "registry_internal.registry_idempotency",
                &["INSERT", "SELECT"][..],
            ),
            (
                "registry_internal.registry_action_evidence_uses",
                &["INSERT"][..],
            ),
            (
                "registry_internal.registry_immediate_action_applications",
                &["INSERT", "SELECT"][..],
            ),
            (
                "registry_internal.registry_immediate_action_results",
                &["INSERT", "SELECT"][..],
            ),
            (
                "registry_internal.registry_revision_commits",
                &["INSERT", "SELECT"][..],
            ),
            (
                "registry_internal.registry_revision_commit_members",
                &["INSERT", "SELECT"][..],
            ),
            (
                "registry_internal.registry_history_schemas",
                &["SELECT"][..],
            ),
        ]) {
            catalog.table(
                name,
                privileges.iter().copied(),
                std::iter::empty::<&str>(),
                Some((false, false)),
            );
        }
        catalog.table(
            super::timer::TIMER_CONTROL_TABLE,
            ["SELECT"],
            std::iter::empty::<&str>(),
            Some((false, false)),
        );
        for column in ["control_state", "control_epoch", "updated_at"] {
            catalog.column_privilege(
                super::timer::TIMER_CONTROL_TABLE,
                column,
                "runtime",
                "UPDATE",
            );
        }
        catalog.table(
            super::timer::TIMER_BINDINGS_TABLE,
            ["SELECT"],
            std::iter::empty::<&str>(),
            Some((false, false)),
        );
        catalog.table(
            super::timer::TIMER_GENERATIONS_TABLE,
            ["INSERT", "SELECT", "UPDATE"],
            std::iter::empty::<&str>(),
            Some((false, false)),
        );
        for table in [
            super::timer::TIMER_CURRENT_TABLE,
            super::timer::TIMER_ATTEMPTS_TABLE,
        ] {
            catalog.table(
                table,
                ["INSERT", "SELECT", "UPDATE"],
                std::iter::empty::<&str>(),
                Some((false, false)),
            );
        }
        let timer_role = if membership_locks == MembershipLocks::Current {
            ManagedPolicyRole::PolicyRoles(BTreeSet::from([PolicyRoleKey::system(
                crate::mutation::TIMER_ACCESS_PROFILE,
            )]))
        } else {
            ManagedPolicyRole::Runtime
        };
        for policy in super::timer::timer_policy_descriptors(registry) {
            catalog.policies.insert(ManagedPolicy {
                table: policy.table,
                name: policy.name,
                command: policy.command.to_owned(),
                permissive: true,
                role: timer_role.clone(),
                has_using: policy.has_using,
                has_check: policy.has_check,
            });
        }
        catalog.table(
            "registry_internal.registry_commit_head",
            ["SELECT"],
            std::iter::empty::<&str>(),
            Some((false, false)),
        );
        // History maintenance facts. Only the migration authority reads or
        // writes them, in the commit of the maintenance step they record.
        for name in [
            "registry_internal.registry_history_erasure_coverage",
            "registry_internal.registry_field_encryption_lifecycle_progress",
        ] {
            catalog.table(
                name,
                std::iter::empty::<&str>(),
                std::iter::empty::<&str>(),
                Some((false, false)),
            );
        }
        // Runtime workers scrub retained hook payload bytes after delivery
        // or expiry without widening update access to outbox identity columns.
        catalog.column_privilege(
            "registry_internal.registry_outbox",
            "payload",
            "runtime",
            "UPDATE",
        );
        catalog.column_privilege(
            "registry_internal.registry_commit_head",
            "latest_position",
            "runtime",
            "UPDATE",
        );
        catalog.column_privilege(
            "registry_internal.registry_commit_head",
            "updated_at",
            "runtime",
            "UPDATE",
        );
        catalog.sequence(DELIVERY_SEQUENCE, ["SELECT", "USAGE"]);
        for (table, privileges) in crate::proposal_store::PROPOSAL_TABLES {
            // File-reference tables are registered with their attachment RLS
            // policies below, even when Proposal ownership supplies the grants.
            if crate::attachment_store::ATTACHMENT_TABLES
                .iter()
                .any(|(attachment, _)| attachment == table)
            {
                continue;
            }
            catalog.table(
                &format!("registry_internal.{table}"),
                privileges.iter().copied(),
                std::iter::empty::<&str>(),
                Some((false, false)),
            );
        }
        if crate::generated_identifiers::registry_uses_generated_identifiers(registry) {
            for (table, privileges) in crate::generated_identifiers::GENERATED_IDENTIFIER_TABLES {
                catalog.table(
                    &format!("registry_internal.{table}"),
                    privileges.iter().copied(),
                    std::iter::empty::<&str>(),
                    Some((false, false)),
                );
            }
            catalog.function(
                crate::generated_identifiers::GENERATED_IDENTIFIER_SEQUENCE_FUNCTION,
                Some("EXECUTE"),
                None,
            );
            catalog.function(
                crate::generated_identifiers::GENERATED_IDENTIFIER_RESERVATION_FUNCTION,
                Some("EXECUTE"),
                None,
            );
        }
        for (table, privileges) in crate::review_store::REVIEW_TABLES {
            catalog.table(
                &format!("registry_internal.{table}"),
                privileges.iter().copied(),
                std::iter::empty::<&str>(),
                Some((false, false)),
            );
        }
        for (table, privileges) in crate::ingestion_store::INGESTION_TABLES {
            catalog.table(
                &format!("registry_internal.{table}"),
                privileges.iter().copied(),
                std::iter::empty::<&str>(),
                Some((false, false)),
            );
        }
        catalog.add_statistical_release_store();
        if super::external_projection::enabled(registry) {
            for table in super::external_projection::BACKUP_EXCLUDED_TABLES {
                catalog.table(
                    table,
                    ["SELECT"],
                    std::iter::empty::<&str>(),
                    Some((false, false)),
                );
            }
            for (identity, _, _, _, runtime_execute) in
                super::external_projection::MANAGED_FUNCTIONS
            {
                catalog.function(identity, runtime_execute.then_some("EXECUTE"), None);
            }
            for (table, privileges) in super::external_refresh_queue::TABLE_PRIVILEGES {
                catalog.table(
                    table,
                    privileges.iter().copied(),
                    std::iter::empty::<&str>(),
                    Some((false, false)),
                );
            }
            catalog.sequence(
                super::external_refresh_queue::WORK_SEQUENCE,
                ["SELECT", "USAGE"],
            );
            for (identity, _, _, _, runtime_execute) in
                super::external_refresh_queue::MANAGED_FUNCTIONS
            {
                catalog.function(identity, runtime_execute.then_some("EXECUTE"), None);
            }
        }
        for (table, privileges) in crate::import_authority::IMPORT_AUTHORITY_TABLES {
            let name = format!("registry_internal.{table}");
            catalog.table(
                &name,
                privileges.iter().copied(),
                std::iter::empty::<&str>(),
                Some((true, false)),
            );
            for column in crate::import_authority::RUNTIME_UPDATE_COLUMNS {
                catalog.column_privilege(&name, column, "runtime", "UPDATE");
            }
            for (policy, command, has_check) in [
                (crate::import_authority::READ_POLICY, "r", false),
                (crate::import_authority::ADVANCE_POLICY, "w", true),
            ] {
                catalog.policies.insert(ManagedPolicy {
                    table: name.clone(),
                    name: policy.to_owned(),
                    command: command.to_owned(),
                    permissive: true,
                    role: ManagedPolicyRole::Runtime,
                    has_using: true,
                    has_check,
                });
            }
        }
        // The verification job table carries no row-level security: it
        // holds only dispatch state keyed by a verdict row's identifier.
        let (table, privileges) = crate::attachment_store::VERIFICATION_JOB_TABLE;
        catalog.table(
            &format!("registry_internal.{table}"),
            privileges.iter().copied(),
            std::iter::empty::<&str>(),
            Some((false, false)),
        );
        for (table, privileges) in crate::attachment_store::ATTACHMENT_TABLES {
            catalog.table(
                &format!("registry_internal.{table}"),
                privileges.iter().copied(),
                std::iter::empty::<&str>(),
                Some((true, true)),
            );
            for (name, role) in [
                ("attachment_runtime", ManagedPolicyRole::Runtime),
                ("attachment_operator", ManagedPolicyRole::Public),
            ] {
                catalog.policies.insert(ManagedPolicy {
                    table: format!("registry_internal.{table}"),
                    name: name.to_owned(),
                    command: "*".to_owned(),
                    permissive: true,
                    role,
                    has_using: true,
                    has_check: true,
                });
            }
        }

        for table in &ddl.tables {
            let name = format!("registry_data.{}", table.physical_name);
            catalog.table(
                &name,
                table
                    .runtime_privileges
                    .iter()
                    .copied()
                    .map(TablePrivilege::as_sql),
                table
                    .spatial_bbox_privileges
                    .iter()
                    .copied()
                    .map(TablePrivilege::as_sql),
                Some((true, true)),
            );
            if table.runtime_lock_column {
                catalog.column_privilege(&name, "record_id", "runtime", "UPDATE");
            }
            for policy in &table.policies {
                catalog.policies.insert(ManagedPolicy {
                    table: name.clone(),
                    name: policy.name.clone(),
                    command: policy_command_code(policy.command).to_owned(),
                    permissive: policy.permissive,
                    role: managed_policy_role(policy.applies_to.clone()),
                    has_using: policy.using_expression.is_some(),
                    has_check: policy.check_expression.is_some(),
                });
            }
        }
        for table in &ddl.derived_tables {
            catalog.table(
                &format!("{}.{}", table.schema, table.name),
                table
                    .runtime_privileges
                    .iter()
                    .copied()
                    .map(TablePrivilege::as_sql),
                std::iter::empty::<&str>(),
                Some((false, false)),
            );
        }
        for trigger in &ddl.triggers {
            catalog.triggers.insert(ManagedTrigger {
                table: trigger.table.clone(),
                name: trigger.name.clone(),
                function: trigger.function.clone(),
            });
        }
        for view in &ddl.views {
            catalog.view(
                &format!("{}.{}", view.schema, view.name),
                view.owner,
                view.runtime_privileges
                    .iter()
                    .copied()
                    .map(TablePrivilege::as_sql),
                std::iter::empty::<&str>(),
            );
        }
        for function in &ddl.functions {
            catalog.function(
                &format!(
                    "{}.{}({})",
                    function.schema, function.name, function.arguments
                ),
                function.runtime_execute.then_some("EXECUTE"),
                function.spatial_bbox_execute.then_some("EXECUTE"),
            );
        }
        if membership_locks == MembershipLocks::Current {
            let grants = policy_role_grants(registry);
            catalog.apply_policy_role_grants(&grants);
        }
        catalog
    }

    fn apply_policy_role_grants(&mut self, grants: &PolicyRoleGrantPlan) {
        self.policy_layout = PolicyLayout::RoleScoped;
        self.policy_roles.extend(grants.roles());
        for policy in &self.policies {
            if let ManagedPolicyRole::PolicyRoles(keys) = &policy.role {
                self.policy_roles.extend(keys.iter().cloned());
            }
        }
        let objects: Vec<ManagedObject> = self.objects.iter().cloned().collect();
        self.objects.clear();
        for mut object in objects {
            match object.kind {
                ManagedObjectKind::Schema => {
                    if let Some(roles) = grants.schemas.get(&object.name) {
                        for role in roles {
                            object
                                .policy_role_privileges
                                .entry(role.clone())
                                .or_default()
                                .insert("USAGE".to_owned());
                        }
                    }
                }
                ManagedObjectKind::Table => {
                    if let Some(role_privs) = grants.tables.get(&object.name) {
                        for (role, privs) in role_privs {
                            object
                                .policy_role_privileges
                                .entry(role.clone())
                                .or_default()
                                .extend(privs.iter().cloned());
                        }
                    }
                }
                ManagedObjectKind::View => {
                    if let Some(role_privs) = grants.views.get(&object.name) {
                        for (role, privs) in role_privs {
                            object
                                .policy_role_privileges
                                .entry(role.clone())
                                .or_default()
                                .extend(privs.iter().cloned());
                        }
                    }
                }
                ManagedObjectKind::Function => {
                    if let Some(roles) = grants.functions.get(&object.name) {
                        for role in roles {
                            object
                                .policy_role_privileges
                                .entry(role.clone())
                                .or_default()
                                .insert("EXECUTE".to_owned());
                        }
                    }
                }
                ManagedObjectKind::Sequence => {}
            }
            self.objects.insert(object);
        }
        for (table, cols) in &grants.columns {
            for (column, role_privs) in cols {
                for (role, privs) in role_privs {
                    for privilege in privs {
                        self.column_privileges.insert(ManagedColumnPrivilege {
                            table: table.clone(),
                            column: column.clone(),
                            grantee: role.canonical_label(),
                            privilege: privilege.clone(),
                            grantable: false,
                        });
                    }
                }
            }
        }
    }

    fn legacy_policy_layout(mut self, registry: &CompiledRegistry) -> Self {
        let bbox_tables: BTreeSet<String> = registry
            .ddl()
            .tables
            .iter()
            .filter(|table| !table.spatial_bbox_privileges.is_empty())
            .map(|table| format!("registry_data.{}", table.physical_name))
            .collect();
        self.policy_layout = PolicyLayout::Legacy;
        self.policy_roles.clear();
        let objects: Vec<ManagedObject> = self.objects.iter().cloned().collect();
        self.objects.clear();
        for mut object in objects {
            object.policy_role_privileges.clear();
            // The runtime login itself read the spatial candidates.
            if object.kind == ManagedObjectKind::View && object.owner == DdlObjectOwner::SpatialBbox
            {
                object.runtime_privileges.insert("SELECT".to_owned());
            }
            self.objects.insert(object);
        }
        self.column_privileges
            .retain(|priv_| !priv_.grantee.contains(':'));
        self.policies
            .retain(|policy| !policy.name.starts_with("registry_proposal_"));
        let policies: Vec<ManagedPolicy> = self.policies.iter().cloned().collect();
        self.policies.clear();
        for mut policy in policies {
            if matches!(policy.role, ManagedPolicyRole::PolicyRoles(_)) {
                policy.role = if policy.name.starts_with("registry_membership_")
                    || policy.name.starts_with("registry_consent_")
                    || policy.name.starts_with("record_timer_")
                    || (!policy.name.starts_with("registry_path_rls_")
                        && bbox_tables.contains(&policy.table))
                {
                    ManagedPolicyRole::Runtime
                } else {
                    ManagedPolicyRole::Public
                };
            }
            self.policies.insert(policy);
        }
        for entity in registry.entities().values() {
            let table = format!("registry_data.{}", entity.physical_table);
            for policy in crate::generated_ddl::legacy_proposal_policies(entity, registry.actions())
            {
                self.policies.insert(ManagedPolicy {
                    table: table.clone(),
                    name: policy.name,
                    command: policy_command_code(policy.command).to_owned(),
                    permissive: policy.permissive,
                    role: managed_policy_role(policy.applies_to),
                    has_using: policy.using_expression.is_some(),
                    has_check: policy.check_expression.is_some(),
                });
            }
        }
        self
    }

    /// The seal dates the compiler. A current engine can also install a
    /// reproduced older package. Both inventories use the archived model.
    pub(crate) fn for_predecessor(
        target: &CompiledRegistry,
        archive: &crate::package::VerifiedPredecessorPackage,
    ) -> (Self, Option<Self>) {
        let registry = target.with_migration_baseline_schema(archive.migration_baseline());
        let compiled = Self::compiled(&registry);
        if archive.predates_hook_retention_function() {
            let historical = match archive.membership_locks() {
                MembershipLocks::V058 => {
                    let ddl = crate::generated_ddl::generate_ddl_with_locks(
                        registry.entities(),
                        registry.physical_names(),
                        registry.actions(),
                        &registry.access().mandate_checks,
                        MembershipLocks::V058,
                    );
                    Self::from_ddl(&registry, &ddl, MembershipLocks::V058)
                }
                MembershipLocks::Current => compiled.clone().legacy_policy_layout(&registry),
            };
            (historical.v059_predecessor(), Some(compiled))
        } else if archive.predates_prepared_indexes() {
            // v0.60 is the last release with one runtime role for every row
            // policy.
            (
                compiled
                    .clone()
                    .legacy_policy_layout(&registry)
                    .v060_predecessor(),
                Some(compiled),
            )
        } else {
            (compiled, None)
        }
    }

    /// The v0.51 engine inventory paired with the same archived Registry
    /// model. The predecessor package's exact fingerprint checks the older
    /// columns, constraints, and indexes.
    pub(crate) fn v051_predecessor(mut self) -> Self {
        self.objects.retain(|object| {
            !(object.kind == ManagedObjectKind::Table
                && matches!(
                    object.name.as_str(),
                    "registry_internal.registry_proposal_messages"
                        | "registry_internal.registry_proposal_form_entries"
                        | "registry_internal.registry_proposal_review_ask_form_entries"
                        | "registry_internal.registry_prepared_indexes"
                ))
        });
        self
    }

    /// The v0.60 engine inventory paired with the same archived Registry
    /// model: omits the prepared-indexes ledger.
    pub(crate) fn v060_predecessor(mut self) -> Self {
        self.objects.retain(|object| {
            !(object.kind == ManagedObjectKind::Table
                && object.name == super::prepared_indexes::PREPARED_INDEXES_TABLE)
        });
        self
    }

    /// The v0.59 engine inventory paired with the same archived Registry
    /// model: omits the hook-retention function as well as what v0.60 omits,
    /// and restores runtime `DELETE` on the three delivery tables.
    pub(crate) fn v059_predecessor(self) -> Self {
        let mut predecessor = self.v060_predecessor();
        predecessor.objects.retain(|object| {
            !(object.kind == ManagedObjectKind::Function
                && object.name == super::hook_retention::HOOK_RETENTION_FUNCTION)
        });
        for (name, _) in DELIVERY_TABLE_PRIVILEGES {
            let Some(existing) = predecessor
                .objects
                .iter()
                .find(|object| object.kind == ManagedObjectKind::Table && object.name == *name)
                .cloned()
            else {
                continue;
            };
            let mut object = predecessor
                .objects
                .take(&existing)
                .expect("delivery table object from exact catalog is removable");
            object.runtime_privileges.insert("DELETE".to_owned());
            predecessor.objects.insert(object);
        }
        predecessor
    }

    fn base(membership_locks: MembershipLocks) -> Self {
        let policy_layout = if membership_locks == MembershipLocks::Current {
            PolicyLayout::RoleScoped
        } else {
            PolicyLayout::Legacy
        };
        let mut catalog = Self {
            objects: BTreeSet::new(),
            column_privileges: BTreeSet::new(),
            policies: BTreeSet::new(),
            triggers: BTreeSet::new(),
            membership_locks,
            declared_indexes: BTreeSet::new(),
            policy_layout,
            policy_roles: BTreeSet::new(),
            sealed_without_continuations: false,
        };
        for schema in MANAGED_SCHEMAS {
            catalog.schema(schema);
        }
        catalog.table(
            "registry_internal.registry_state",
            ["SELECT"],
            std::iter::empty::<&str>(),
            Some((false, false)),
        );
        catalog.table(
            "registry_internal.registry_migrations",
            std::iter::empty::<&str>(),
            std::iter::empty::<&str>(),
            Some((false, false)),
        );
        catalog.table(
            "registry_internal.registry_migration_steps",
            std::iter::empty::<&str>(),
            std::iter::empty::<&str>(),
            Some((false, false)),
        );
        catalog.table(
            super::prepared_indexes::PREPARED_INDEXES_TABLE,
            ["SELECT"],
            std::iter::empty::<&str>(),
            Some((false, false)),
        );
        catalog.table(
            ACTION_CONTINUATIONS_TABLE,
            ["SELECT"],
            std::iter::empty::<&str>(),
            Some((false, false)),
        );
        catalog.table(
            "registry_internal.registry_field_encryption_keys",
            ["SELECT"],
            std::iter::empty::<&str>(),
            Some((false, false)),
        );
        catalog.table(
            "registry_internal.registry_field_encryption_flips",
            ["SELECT"],
            std::iter::empty::<&str>(),
            Some((false, false)),
        );
        catalog
    }

    fn schema(&mut self, name: &str) {
        self.objects.insert(ManagedObject {
            kind: ManagedObjectKind::Schema,
            name: name.to_owned(),
            owner: DdlObjectOwner::Migration,
            runtime_privileges: BTreeSet::from(["USAGE".to_owned()]),
            spatial_bbox_privileges: BTreeSet::new(),
            policy_role_privileges: BTreeMap::new(),
            row_security: None,
        });
    }

    fn grant_schema_spatial_bbox(&mut self, name: &str) {
        let Some(existing) = self
            .objects
            .iter()
            .find(|object| object.kind == ManagedObjectKind::Schema && object.name == name)
            .cloned()
        else {
            return;
        };
        let mut object = self
            .objects
            .take(&existing)
            .expect("schema object from exact catalog is removable");
        object.spatial_bbox_privileges.insert("USAGE".to_owned());
        self.objects.insert(object);
    }

    fn table(
        &mut self,
        name: &str,
        runtime_privileges: impl IntoIterator<Item = impl Into<String>>,
        spatial_bbox_privileges: impl IntoIterator<Item = impl Into<String>>,
        row_security: Option<(bool, bool)>,
    ) {
        self.objects.insert(ManagedObject {
            kind: ManagedObjectKind::Table,
            name: name.to_owned(),
            owner: DdlObjectOwner::Migration,
            runtime_privileges: runtime_privileges.into_iter().map(Into::into).collect(),
            spatial_bbox_privileges: spatial_bbox_privileges
                .into_iter()
                .map(Into::into)
                .collect(),
            policy_role_privileges: BTreeMap::new(),
            row_security,
        });
    }

    fn sequence(
        &mut self,
        name: &str,
        runtime_privileges: impl IntoIterator<Item = impl Into<String>>,
    ) {
        self.objects.insert(ManagedObject {
            kind: ManagedObjectKind::Sequence,
            name: name.to_owned(),
            owner: DdlObjectOwner::Migration,
            runtime_privileges: runtime_privileges.into_iter().map(Into::into).collect(),
            spatial_bbox_privileges: BTreeSet::new(),
            policy_role_privileges: BTreeMap::new(),
            row_security: None,
        });
    }

    fn view(
        &mut self,
        name: &str,
        owner: DdlObjectOwner,
        runtime_privileges: impl IntoIterator<Item = impl Into<String>>,
        spatial_bbox_privileges: impl IntoIterator<Item = impl Into<String>>,
    ) {
        self.objects.insert(ManagedObject {
            kind: ManagedObjectKind::View,
            name: name.to_owned(),
            owner,
            runtime_privileges: runtime_privileges.into_iter().map(Into::into).collect(),
            spatial_bbox_privileges: spatial_bbox_privileges
                .into_iter()
                .map(Into::into)
                .collect(),
            policy_role_privileges: BTreeMap::new(),
            row_security: None,
        });
    }

    fn function(
        &mut self,
        name: &str,
        runtime_privilege: Option<&str>,
        spatial_bbox_privilege: Option<&str>,
    ) {
        self.objects.insert(ManagedObject {
            kind: ManagedObjectKind::Function,
            name: name.to_owned(),
            owner: DdlObjectOwner::Migration,
            runtime_privileges: runtime_privilege.into_iter().map(str::to_owned).collect(),
            spatial_bbox_privileges: spatial_bbox_privilege
                .into_iter()
                .map(str::to_owned)
                .collect(),
            policy_role_privileges: BTreeMap::new(),
            row_security: None,
        });
    }

    fn column_privilege(
        &mut self,
        table: &str,
        column: &str,
        grantee: &'static str,
        privilege: &'static str,
    ) {
        self.column_privileges.insert(ManagedColumnPrivilege {
            table: table.to_owned(),
            column: column.to_owned(),
            grantee: grantee.to_owned(),
            privilege: privilege.to_owned(),
            grantable: false,
        });
    }
}
fn policy_command_code(command: PolicyCommand) -> &'static str {
    match command {
        PolicyCommand::Select => "r",
        PolicyCommand::Insert => "a",
        PolicyCommand::Update => "w",
        PolicyCommand::All => "*",
    }
}

fn managed_policy_role(role: DdlPolicyRole) -> ManagedPolicyRole {
    match role {
        DdlPolicyRole::Public => ManagedPolicyRole::Public,
        DdlPolicyRole::Runtime => ManagedPolicyRole::Runtime,
        DdlPolicyRole::SpatialBbox => ManagedPolicyRole::SpatialBbox,
        DdlPolicyRole::Owner => ManagedPolicyRole::Owner,
        DdlPolicyRole::PolicyRoles(keys) => ManagedPolicyRole::PolicyRoles(keys),
    }
}

/// Package and schema identity expected by one loaded runtime: the registry
/// package id, the database the runtime identity names, the active package
/// digest, the activation that made it active, and its schema fingerprint.
///
/// The activation id is the scope value every revision, history descriptor,
/// cursor, and keyed audit hash of the active package is bound to. It is a
/// canonical lowercase UUID string, so it is written to settings and rows as
/// it stands.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExpectedRegistryIdentity {
    pub package_id: String,
    pub database_id: String,
    pub package_digest: String,
    pub activation_id: String,
    pub schema_fingerprint: String,
}

impl ExpectedRegistryIdentity {
    pub fn validate(&self) -> Result<()> {
        if self.package_id.is_empty()
            || self.database_id.is_empty()
            || self.package_digest.is_empty()
            || self.schema_fingerprint.is_empty()
            || canonical_activation_id(&self.activation_id).is_none()
        {
            return Err(PostgresKernelError::Configuration(
                "Registry identity fields must be non-empty and the activation id a canonical UUID",
            ));
        }
        Ok(())
    }

    /// The activation id as a UUID, for binding to its `uuid` columns.
    pub fn activation_uuid(&self) -> Result<uuid::Uuid> {
        canonical_activation_id(&self.activation_id).ok_or(PostgresKernelError::Configuration(
            "Registry activation id must be a canonical UUID",
        ))
    }
}

/// The UUID a canonical, lowercase, hyphenated, non-nil activation id names.
fn canonical_activation_id(value: &str) -> Option<uuid::Uuid> {
    let parsed = uuid::Uuid::parse_str(value).ok()?;
    (!parsed.is_nil() && parsed.hyphenated().to_string() == value).then_some(parsed)
}

/// Verified identity read from the managed PostgreSQL catalog.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CatalogIdentity {
    pub package_id: String,
    pub database_id: String,
    pub package_digest: String,
    pub activation_id: String,
    pub schema_fingerprint: String,
}

impl CatalogIdentity {
    pub fn validate(&self) -> Result<()> {
        if self.package_id.is_empty()
            || self.database_id.is_empty()
            || self.package_digest.is_empty()
            || self.schema_fingerprint.is_empty()
            || canonical_activation_id(&self.activation_id).is_none()
        {
            return Err(PostgresKernelError::RegistryUnavailable);
        }
        Ok(())
    }
}

/// A Registry state identity a test fixture installs directly. The label
/// derives both the package digest and the activation id, so one label names
/// one reproducible activation.
#[cfg(feature = "postgres-test")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[doc(hidden)]
pub struct RegistryStateTestIdentity<'a> {
    pub package_id: &'a str,
    pub database_id: &'a str,
    pub label: &'a str,
}

#[cfg(feature = "postgres-test")]
impl RegistryStateTestIdentity<'_> {
    fn validate(&self) -> Result<()> {
        if self.package_id.is_empty() || self.database_id.is_empty() || self.label.is_empty() {
            return Err(PostgresKernelError::Configuration(
                "initial Registry identity is incomplete",
            ));
        }
        Ok(())
    }

    /// The package digest the label names: the label itself when it is
    /// already a `sha256:` digest, otherwise the digest of its bytes.
    #[must_use]
    pub fn package_digest(&self) -> String {
        test_package_digest(self.label)
    }

    /// The activation id the label names.
    #[must_use]
    pub fn activation_id(&self) -> String {
        test_activation_id(self.label)
    }
}

/// The package digest a test label names: the label itself when it is already
/// a `sha256:` digest, otherwise the digest of its bytes.
#[cfg(feature = "postgres-test")]
#[doc(hidden)]
#[must_use]
pub fn test_package_digest(label: &str) -> String {
    let is_digest = label.len() == 71
        && label.starts_with("sha256:")
        && label[7..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    if is_digest {
        return label.to_owned();
    }
    let mut digest = String::from("sha256:");
    for byte in Sha256::digest(label.as_bytes()) {
        write!(&mut digest, "{byte:02x}").expect("writing to a String cannot fail");
    }
    digest
}

/// The reproducible activation id a test label names.
#[cfg(feature = "postgres-test")]
#[doc(hidden)]
#[must_use]
pub fn test_activation_id(label: &str) -> String {
    let digest = Sha256::digest(label.as_bytes());
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    uuid::Builder::from_random_bytes(bytes)
        .into_uuid()
        .hyphenated()
        .to_string()
}

/// The kernel state a database holds, read from the system catalogs alone so
/// a role without privileges on the managed schemas can still tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RegistryStateShape {
    /// No registry state table: no package was ever applied.
    Absent,
    /// A state table this release does not recognise: it records no
    /// activation id, as the one a release before the activation ledger
    /// created does.
    Unrecognized,
    /// The state table the activation ledger keeps.
    Ledger,
}

pub(crate) async fn registry_state_shape(
    client: &impl GenericClient,
) -> std::result::Result<RegistryStateShape, tokio_postgres::Error> {
    let row = client
        .query_one(
            "SELECT state.oid IS NOT NULL,
                    EXISTS (
                        SELECT 1 FROM pg_catalog.pg_attribute attribute
                         WHERE attribute.attrelid = state.oid
                           AND attribute.attname = 'active_activation_id'
                           AND NOT attribute.attisdropped
                    )
               FROM (SELECT NULL) AS one
               LEFT JOIN pg_catalog.pg_class state
                 ON state.relname = 'registry_state'
                AND state.relnamespace = (
                        SELECT oid FROM pg_catalog.pg_namespace
                         WHERE nspname = 'registry_internal'
                    )",
            &[],
        )
        .await?;
    Ok(
        match (row.try_get::<_, bool>(0)?, row.try_get::<_, bool>(1)?) {
            (false, _) => RegistryStateShape::Absent,
            (true, false) => RegistryStateShape::Unrecognized,
            (true, true) => RegistryStateShape::Ledger,
        },
    )
}

/// Whether the database carries the attachment verification shape a pre-1.0
/// release installed: the verdict table still holds its own `lease_id`
/// column, or it exists without the verification job table. Installing from
/// code never revisits an existing table, so this shape is refused by name
/// rather than reported as catalog drift a backup would carry too.
pub(crate) async fn pre_1_0_attachment_verification_present(
    client: &impl GenericClient,
) -> std::result::Result<bool, tokio_postgres::Error> {
    let row = client
        .query_one(
            "WITH internal AS (
                 SELECT oid FROM pg_catalog.pg_namespace WHERE nspname = 'registry_internal'
             )
             SELECT verdict.oid IS NOT NULL
                    AND (
                        EXISTS (
                            SELECT 1 FROM pg_catalog.pg_attribute attribute
                             WHERE attribute.attrelid = verdict.oid
                               AND attribute.attname = 'lease_id'
                               AND NOT attribute.attisdropped
                        )
                        OR NOT EXISTS (
                            SELECT 1 FROM pg_catalog.pg_class jobs
                             WHERE jobs.relname = 'registry_attachment_verification_jobs'
                               AND jobs.relnamespace = (SELECT oid FROM internal)
                        )
                    )
               FROM (SELECT NULL) AS one
               LEFT JOIN pg_catalog.pg_class verdict
                 ON verdict.relname = 'registry_attachment_verification'
                AND verdict.relnamespace = (SELECT oid FROM internal)",
            &[],
        )
        .await?;
    row.try_get(0)
}

pub(crate) async fn install_registry_state_schema(
    migration: &impl GenericClient,
    runtime_role: &SqlIdentifier,
) -> Result<()> {
    migration
        .batch_execute(
            "CREATE TABLE IF NOT EXISTS registry_internal.registry_state (
                 singleton boolean PRIMARY KEY DEFAULT true
                     CONSTRAINT registry_state_singleton_true CHECK (singleton),
                 package_id text NOT NULL
                     CONSTRAINT registry_state_package_id_nonempty CHECK (package_id <> ''),
                 database_id text NOT NULL
                     CONSTRAINT registry_state_database_id_nonempty CHECK (database_id <> ''),
                 active_package_digest text NOT NULL
                     CONSTRAINT registry_state_package_digest_nonempty CHECK (active_package_digest <> ''),
                 active_activation_id uuid NOT NULL,
                 posture text NOT NULL DEFAULT 'production'
                     CONSTRAINT registry_state_posture_closed
                     CHECK (posture IN ('development', 'production')),
                 policy_layout text NOT NULL DEFAULT 'legacy'
                     CONSTRAINT registry_state_policy_layout_closed
                     CHECK (policy_layout IN ('legacy', 'role-scoped')),
                 schema_fingerprint text NOT NULL
                     CONSTRAINT registry_state_schema_fingerprint_nonempty CHECK (schema_fingerprint <> ''),
                 maintenance_status text NOT NULL
                     CONSTRAINT registry_state_maintenance_status_closed
                     CHECK (maintenance_status IN ('ready', 'applying', 'failed')),
                 maintenance_target_package_digest text,
                 system_identifier bigint,
                 database_oid oid,
                 epoch bigint NOT NULL DEFAULT 0
                     CONSTRAINT registry_state_epoch_nonnegative CHECK (epoch >= 0),
                 claimed_at timestamptz,
                 CONSTRAINT registry_state_maintenance_target_consistent CHECK (
                     (maintenance_status = 'ready' AND maintenance_target_package_digest IS NULL)
                     OR (maintenance_status IN ('applying', 'failed')
                         AND maintenance_target_package_digest IS NOT NULL)
                 ),
                 CONSTRAINT registry_state_claim_consistent CHECK (
                     (database_oid IS NULL AND system_identifier IS NULL
                         AND claimed_at IS NULL AND epoch = 0)
                     OR (database_oid IS NOT NULL AND claimed_at IS NOT NULL AND epoch >= 1)
                 ),
                 updated_at timestamptz NOT NULL DEFAULT transaction_timestamp()
             );
             REVOKE ALL ON TABLE registry_internal.registry_state FROM PUBLIC;",
        )
        .await?;
    migration
        .batch_execute(&format!(
            "CREATE TABLE IF NOT EXISTS registry_internal.registry_field_encryption_keys (
                 key_version integer PRIMARY KEY
                     CONSTRAINT registry_field_encryption_key_version_one
                     CHECK (key_version = 1),
                 provider_kind text NOT NULL
                     CONSTRAINT registry_field_encryption_provider_kind_closed
                     CHECK (provider_kind IN ('transit_datakey', 'local_datakey_file')),
                 algorithm text NOT NULL
                     CONSTRAINT registry_field_encryption_algorithm_closed
                     CHECK (algorithm = '{FIELD_ENCRYPTION_ALGORITHM}'),
                 key_identifier text NOT NULL
                     CONSTRAINT registry_field_encryption_identifier_sha256
                     CHECK (key_identifier ~ '^sha256:[0-9a-f]{{64}}$'),
                 wrapped_dek text,
                 transit_key_version integer,
                 activated_package_revision text NOT NULL
                     CONSTRAINT registry_field_encryption_revision_nonempty
                     CHECK (activated_package_revision <> ''),
                 created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
                 CONSTRAINT registry_field_encryption_provider_shape CHECK (
                     (provider_kind = 'transit_datakey'
                      AND wrapped_dek IS NOT NULL AND wrapped_dek <> ''
                      AND transit_key_version IS NOT NULL AND transit_key_version > 0)
                     OR
                     (provider_kind = 'local_datakey_file'
                      AND wrapped_dek IS NULL AND transit_key_version IS NULL)
                 )
             );
             REVOKE ALL ON TABLE registry_internal.registry_field_encryption_keys FROM PUBLIC;
             CREATE TABLE IF NOT EXISTS registry_internal.registry_field_encryption_flips (
                 entity_id text NOT NULL
                     CONSTRAINT registry_field_encryption_flip_entity_nonempty
                     CHECK (entity_id <> ''),
                 field_id text NOT NULL
                     CONSTRAINT registry_field_encryption_flip_field_nonempty
                     CHECK (field_id <> ''),
                 boundary_package_revision text NOT NULL
                     CONSTRAINT registry_field_encryption_flip_boundary_nonempty
                     CHECK (boundary_package_revision <> ''),
                 history_choice text NOT NULL
                     CONSTRAINT registry_field_encryption_flip_choice_closed
                     CHECK (history_choice IN ('erase-and-rebaseline', 'retain-plaintext-history')),
                 history_commit_position bigint NOT NULL
                     CONSTRAINT registry_field_encryption_flip_history_position_positive
                     CHECK (history_commit_position IS NULL OR history_commit_position > 0),
                 sealed_row_count bigint NOT NULL
                     CONSTRAINT registry_field_encryption_flip_sealed_rows_nonnegative
                     CHECK (sealed_row_count >= 0),
                 sealed_journal_row_count bigint NOT NULL
                     CONSTRAINT registry_field_encryption_flip_sealed_journal_nonnegative
                     CHECK (sealed_journal_row_count >= 0),
                 accepted_plaintext_journal_row_count bigint NOT NULL
                     CONSTRAINT registry_field_encryption_flip_accepted_journal_nonnegative
                     CHECK (accepted_plaintext_journal_row_count >= 0),
                 accepted_proposal_target_row_count bigint NOT NULL
                     CONSTRAINT registry_field_encryption_flip_accepted_targets_nonnegative
                     CHECK (accepted_proposal_target_row_count >= 0),
                 accepted_proposal_submission_row_count bigint NOT NULL
                     CONSTRAINT registry_field_encryption_flip_accepted_proposals_nonnegative
                     CHECK (accepted_proposal_submission_row_count >= 0),
                 accepted_idempotency_row_count bigint NOT NULL
                     CONSTRAINT registry_field_encryption_flip_accepted_idempotency_nonnegative
                     CHECK (accepted_idempotency_row_count >= 0),
                 accepted_outbox_row_count bigint NOT NULL
                     CONSTRAINT registry_field_encryption_flip_accepted_outbox_nonnegative
                     CHECK (accepted_outbox_row_count >= 0),
                 created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
                 PRIMARY KEY (entity_id, field_id)
             );
             REVOKE ALL ON TABLE registry_internal.registry_field_encryption_flips FROM PUBLIC;",
        ))
        .await?;
    install_migration_ledger(migration, runtime_role).await?;
    let revoke = RuntimeRevoke::detect(migration, runtime_role).await?;
    migration
        .batch_execute(&format!(
            "REVOKE ALL ON SCHEMA registry_internal, registry_data, registry_source, registry_derived, registry_context FROM {};\n\
             GRANT USAGE ON SCHEMA registry_internal, registry_data, registry_source, registry_derived, registry_context TO {};\n\
             {}\n\
             GRANT SELECT ON TABLE registry_internal.registry_state TO {};\n\
             {}\n\
             GRANT SELECT ON TABLE registry_internal.registry_field_encryption_keys TO {};\n\
             {}\n\
             GRANT SELECT ON TABLE registry_internal.registry_field_encryption_flips TO {};",
            revoke.with_public(),
            runtime_role.quoted(),
            revoke.revoke_all_on("TABLE registry_internal.registry_state"),
            runtime_role.quoted(),
            revoke.revoke_all_on("TABLE registry_internal.registry_field_encryption_keys"),
            runtime_role.quoted(),
            revoke.revoke_all_on("TABLE registry_internal.registry_field_encryption_flips"),
            runtime_role.quoted(),
        ))
        .await?;
    Ok(())
}

/// What the runtime role holds on each engine table that only the begin or the
/// initial DDL creates. A table installed there with a grant to the runtime role
/// belongs in this list. One that `install_mutation_schema` creates does not: it
/// gets its grants there, and may not exist yet when these are reissued.
const ENGINE_STATE_GRANTS: &[(&str, &str)] = &[
    ("registry_internal.registry_state", "SELECT"),
    ("registry_internal.registry_field_encryption_keys", "SELECT"),
    (
        "registry_internal.registry_field_encryption_flips",
        "SELECT",
    ),
    ("registry_internal.registry_history_schemas", "SELECT"),
];

/// Reissues the runtime role's access to `registry_internal` and its
/// [`ENGINE_STATE_GRANTS`]. It creates no table: a missing one fails the
/// activation instead of coming back empty.
pub(super) async fn reissue_engine_state_grants(
    migration: &impl GenericClient,
    runtime_role: &SqlIdentifier,
) -> Result<()> {
    let role = runtime_role.quoted();
    let revoke = RuntimeRevoke::detect(migration, runtime_role).await?;
    let mut statements = format!(
        "REVOKE ALL ON SCHEMA registry_internal FROM {};\n\
         GRANT USAGE ON SCHEMA registry_internal TO {role};\n",
        revoke.with_public(),
    );
    for (table, privileges) in ENGINE_STATE_GRANTS {
        statements.push_str(&format!(
            "REVOKE ALL ON TABLE {table} FROM {};\n\
             GRANT {privileges} ON TABLE {table} TO {role};\n",
            revoke.with_public(),
        ));
    }
    migration.batch_execute(&statements).await?;
    Ok(())
}

/// Whether the runtime role lacks `USAGE` on `registry_internal` or one of its
/// [`ENGINE_STATE_GRANTS`]. Every release that built a package this one applies
/// gives these alike, so they are compared without the catalog of a package. A
/// missing table is no lost grant.
pub(crate) async fn engine_state_grants_missing(
    client: &impl GenericClient,
    runtime_role: &SqlIdentifier,
) -> Result<bool> {
    let held: BTreeSet<(String, String, String)> =
        query_categorized_acl(client, runtime_role, &BTreeSet::new())
            .await?
            .into_iter()
            .filter(|row| row.get::<_, &str>(2) == "runtime")
            .map(|row| (row.get(0), row.get(1), row.get(3)))
            .collect();
    let missing_tables = missing_engine_state_tables(client).await?;
    let schema = std::iter::once(("schema", "registry_internal", "USAGE"));
    let tables = ENGINE_STATE_GRANTS
        .iter()
        .filter(|(table, _)| !missing_tables.contains(*table))
        .map(|(table, privilege)| ("table", *table, *privilege));
    Ok(schema.chain(tables).any(|(kind, name, privilege)| {
        !held.contains(&(kind.to_owned(), name.to_owned(), privilege.to_owned()))
    }))
}

/// The tables of [`ENGINE_STATE_GRANTS`] that are not in the database, read
/// from the system catalogs, so a role without `USAGE` on the schema can tell.
async fn missing_engine_state_tables(client: &impl GenericClient) -> Result<BTreeSet<String>> {
    let tables: Vec<&str> = ENGINE_STATE_GRANTS
        .iter()
        .map(|(table, _)| *table)
        .collect();
    Ok(client
        .query(
            "SELECT expected.name
               FROM unnest($1::text[]) AS expected(name)
              WHERE NOT EXISTS (
                        SELECT 1
                          FROM pg_catalog.pg_class c
                          JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                         WHERE c.relkind = 'r'
                           AND n.nspname || '.' || c.relname = expected.name
                    )",
            &[&tables],
        )
        .await?
        .into_iter()
        .map(|row| row.get(0))
        .collect())
}

/// Refuses a database without one of the tables of [`ENGINE_STATE_GRANTS`],
/// before [`install_registry_state_schema`] or
/// [`crate::history_store::install_history_schema_store`] creates it again.
pub(super) async fn refuse_missing_engine_state_tables(client: &impl GenericClient) -> Result<()> {
    if missing_engine_state_tables(client).await?.is_empty() {
        return Ok(());
    }
    Err(PostgresKernelError::CatalogInvariant(
        MANAGED_OWNERSHIP_FINDING,
    ))
}

/// Read only the two posture values the activation tables permit.
pub(crate) fn recorded_posture(value: &str) -> Result<registry_platform_config::Posture> {
    registry_platform_config::Posture::parse(value).ok_or(PostgresKernelError::CatalogInvariant(
        "the activation posture is invalid",
    ))
}

/// An activation adds both columns in the same transaction as its ledger
/// write. Legacy rows acquire the production default.
pub(crate) async fn ensure_activation_posture_columns(client: &impl GenericClient) -> Result<()> {
    let columns = client
        .query(
            "SELECT table_name FROM information_schema.columns
             WHERE table_schema = 'registry_internal' AND column_name = 'posture'
             AND table_name IN ('registry_state', 'registry_migrations')",
            &[],
        )
        .await?;
    for (table, upgrade) in [
        (
            "registry_state",
            "ALTER TABLE registry_internal.registry_state
             ADD COLUMN IF NOT EXISTS posture text NOT NULL DEFAULT 'production'
                 CONSTRAINT registry_state_posture_closed
                 CHECK (posture IN ('development', 'production'))",
        ),
        (
            "registry_migrations",
            "ALTER TABLE registry_internal.registry_migrations
             ADD COLUMN IF NOT EXISTS posture text NOT NULL DEFAULT 'production'
                 CONSTRAINT registry_migrations_posture_closed
                 CHECK (posture IN ('development', 'production'))",
        ),
    ] {
        if !columns
            .iter()
            .any(|column| column.get::<_, &str>(0) == table)
        {
            client.batch_execute(upgrade).await?;
        }
    }
    Ok(())
}

/// An activation adds both policy_layout columns in the same transaction as
/// its ledger write. Legacy rows acquire the legacy default.
pub(crate) async fn ensure_activation_policy_layout_columns(
    client: &impl GenericClient,
) -> Result<()> {
    let columns = client
        .query(
            "SELECT table_name FROM information_schema.columns
             WHERE table_schema = 'registry_internal' AND column_name = 'policy_layout'
             AND table_name IN ('registry_state', 'registry_migrations')",
            &[],
        )
        .await?;
    for (table, upgrade) in [
        (
            "registry_state",
            "ALTER TABLE registry_internal.registry_state
             ADD COLUMN IF NOT EXISTS policy_layout text NOT NULL DEFAULT 'legacy'
                 CONSTRAINT registry_state_policy_layout_closed
                 CHECK (policy_layout IN ('legacy', 'role-scoped'))",
        ),
        (
            "registry_migrations",
            "ALTER TABLE registry_internal.registry_migrations
             ADD COLUMN IF NOT EXISTS policy_layout text NOT NULL DEFAULT 'legacy'
                 CONSTRAINT registry_migrations_policy_layout_closed
                 CHECK (policy_layout IN ('legacy', 'role-scoped'))",
        ),
    ] {
        if !columns
            .iter()
            .any(|column| column.get::<_, &str>(0) == table)
        {
            client.batch_execute(upgrade).await?;
        }
    }
    Ok(())
}

/// Takes the policy_layout columns out when an activation is abandoned on a
/// registry that never used policy roles. An earlier release refuses to start
/// on columns it does not know, and a missing column means the legacy layout.
pub(crate) async fn drop_unused_policy_layout_columns(client: &impl GenericClient) -> Result<()> {
    let in_use = client
        .query_one(
            "SELECT EXISTS (
                 SELECT 1 FROM registry_internal.registry_state
                 WHERE to_jsonb(registry_state) ->> 'policy_layout' <> 'legacy'
             )",
            &[],
        )
        .await?
        .try_get::<_, bool>(0)?;
    if !in_use {
        client
            .batch_execute(
                "ALTER TABLE registry_internal.registry_state DROP COLUMN IF EXISTS policy_layout;
                 ALTER TABLE registry_internal.registry_migrations DROP COLUMN IF EXISTS policy_layout",
            )
            .await?;
    }
    Ok(())
}

/// Initializes a Registry state row against an explicit closed catalog,
/// records the applied initial activation in the ledger the way an initial
/// apply would, and records the physical claim of the database it runs in.
#[cfg(feature = "postgres-test")]
async fn initialize_registry_state_for_catalog(
    migration: &impl GenericClient,
    runtime_role: &SqlIdentifier,
    expected_catalog: &ExpectedManagedCatalog,
    initial: &RegistryStateTestIdentity<'_>,
    posture: registry_platform_config::Posture,
) -> Result<ExpectedRegistryIdentity> {
    initial.validate()?;
    ensure_activation_posture_columns(migration).await?;
    ensure_activation_policy_layout_columns(migration).await?;
    let schema_fingerprint =
        managed_schema_fingerprint(migration, runtime_role, expected_catalog).await?;
    let expected = ExpectedRegistryIdentity {
        package_id: initial.package_id.to_owned(),
        database_id: initial.database_id.to_owned(),
        package_digest: initial.package_digest(),
        activation_id: initial.activation_id(),
        schema_fingerprint,
    };
    let changed = migration
        .execute(
            "INSERT INTO registry_internal.registry_state (
                 singleton, package_id, database_id, active_package_digest,
                 active_activation_id, schema_fingerprint, maintenance_status, posture,
                 policy_layout
             ) VALUES (true, $1, $2, $3, $4, $5, 'ready', $6, $7)
             ON CONFLICT (singleton) DO NOTHING",
            &[
                &expected.package_id,
                &expected.database_id,
                &expected.package_digest,
                &expected.activation_uuid()?,
                &expected.schema_fingerprint,
                &posture.as_str(),
                &expected_catalog.policy_layout.as_str(),
            ],
        )
        .await?;
    if changed != 1 {
        return Err(PostgresKernelError::CatalogInvariant(
            "Registry state is already initialized",
        ));
    }
    migration
        .execute(
            "INSERT INTO registry_internal.registry_migrations (
                 activation_id, apply_order, package_digest, predecessor_package_digest,
                 registry_revision, plan_kind, migration_kind, statement_checksums,
                 artifact_paths, artifact_checksums, outcome, completed_at, applied_at,
                 role_mode, runtime_role, posture, policy_layout
             ) VALUES (
                 $1, 1, $2, NULL, $3, 'initial', 'compiled-additive', ARRAY[$2]::text[],
                 ARRAY[]::text[], ARRAY[]::text[], 'applied', transaction_timestamp(),
                 transaction_timestamp(),
                 CASE WHEN $4 = current_user THEN 'single' ELSE 'split' END, $4, $5, $6
             )",
            &[
                &expected.activation_uuid()?,
                &expected.package_digest,
                &initial.label,
                &runtime_role.as_str(),
                &posture.as_str(),
                &expected_catalog.policy_layout.as_str(),
            ],
        )
        .await?;
    crate::instance_claim::record_if_unclaimed(migration).await?;
    Ok(expected)
}

/// Test-only helper for integration fixtures that install a compiled catalog
/// directly instead of loading a verified initial package.
#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub async fn initialize_registry_state_for_catalog_test(
    migration: &impl GenericClient,
    runtime_role: &SqlIdentifier,
    expected_catalog: &ExpectedManagedCatalog,
    identity: RegistryStateTestIdentity<'_>,
) -> Result<ExpectedRegistryIdentity> {
    initialize_registry_state_for_catalog(
        migration,
        runtime_role,
        expected_catalog,
        &identity,
        registry_platform_config::Posture::Production,
    )
    .await
}

/// Test-only helper for integration fixtures that install a compiled Registry
/// directly and need the same empty history boundary a verified initial package
/// would create. It refuses if any compiled live table or revision journal is
/// already nonempty. Fixtures seed and index current revisions after this
/// empty boundary has been installed.
#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub async fn initialize_compiled_registry_state_for_test(
    migration: &impl GenericClient,
    runtime_role: &SqlIdentifier,
    registry: &CompiledRegistry,
    identity: RegistryStateTestIdentity<'_>,
) -> Result<ExpectedRegistryIdentity> {
    initialize_compiled_registry_state_with_posture_for_test(
        migration,
        runtime_role,
        registry,
        identity,
        registry_platform_config::Posture::Production,
    )
    .await
}

#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub async fn initialize_compiled_registry_state_with_posture_for_test(
    migration: &impl GenericClient,
    runtime_role: &SqlIdentifier,
    registry: &CompiledRegistry,
    identity: RegistryStateTestIdentity<'_>,
    posture: registry_platform_config::Posture,
) -> Result<ExpectedRegistryIdentity> {
    let expected = initialize_registry_state_for_catalog(
        migration,
        runtime_role,
        &ExpectedManagedCatalog::compiled(registry),
        &identity,
        posture,
    )
    .await?;
    install_empty_history_baseline_for_compiled_registry(
        migration,
        registry,
        &expected.activation_id,
    )
    .await?;
    super::timer::initialize_record_timer_bindings(migration, registry, &expected.activation_id)
        .await?;
    Ok(expected)
}

pub async fn verify_catalog_identity_for_catalog(
    client: &impl GenericClient,
    expected: &ExpectedRegistryIdentity,
    expected_catalog: &ExpectedManagedCatalog,
    migration_role: &SqlIdentifier,
    runtime_role: &SqlIdentifier,
) -> Result<CatalogIdentity> {
    expected.validate()?;
    let row = client
        .query_opt(
            "SELECT package_id, database_id, active_package_digest,
                    active_activation_id::text, schema_fingerprint
             FROM registry_internal.registry_state
             WHERE singleton",
            &[],
        )
        .await?
        .ok_or(PostgresKernelError::RegistryUnavailable)?;
    let actual = CatalogIdentity {
        package_id: row.get(0),
        database_id: row.get(1),
        package_digest: row.get(2),
        activation_id: row.get(3),
        schema_fingerprint: row.get(4),
    };
    actual.validate()?;
    if actual.package_id != expected.package_id
        || actual.database_id != expected.database_id
        || actual.package_digest != expected.package_digest
        || actual.activation_id != expected.activation_id
        || actual.schema_fingerprint != expected.schema_fingerprint
    {
        return Err(PostgresKernelError::RegistryUnavailable);
    }
    verify_serving_catalog(
        client,
        expected,
        expected_catalog,
        migration_role,
        runtime_role,
    )
    .await?;
    Ok(actual)
}

/// Only an ownership inventory mismatch can be explained by the additional
/// hook function. Preserve the historical finding unless the entire current
/// installation verifies, including its grants and the active fingerprint.
pub(super) async fn verify_active_catalog<'a>(
    client: &impl GenericClient,
    expected: &ExpectedRegistryIdentity,
    catalog: &'a ExpectedManagedCatalog,
    current_installation: Option<&'a ExpectedManagedCatalog>,
    migration_role: &SqlIdentifier,
    runtime_role: &SqlIdentifier,
) -> Result<&'a ExpectedManagedCatalog> {
    use PostgresKernelError::{CatalogInvariant, SchemaFingerprintMismatch};

    let verify = |inventory| {
        verify_serving_catalog(client, expected, inventory, migration_role, runtime_role)
    };
    let Err(original) = verify(catalog).await else {
        return Ok(catalog);
    };
    let Some(current) = current_installation else {
        return Err(original);
    };
    let may_try_current = matches!(&original, CatalogInvariant(MANAGED_OWNERSHIP_FINDING))
        || (catalog.policy_layout == PolicyLayout::Legacy
            && current.policy_layout == PolicyLayout::RoleScoped
            && matches!(
                &original,
                CatalogInvariant(
                    "managed object privileges differ from the closed catalog"
                        | "managed column privileges differ from the closed catalog"
                        | "managed policy role differs from the closed catalog"
                        | "managed policy inventory differs from the closed catalog"
                )
            ));
    if !may_try_current {
        return Err(original);
    }
    let current_role_names: Vec<String> = current
        .policy_roles
        .iter()
        .map(|key| {
            policy_role_name(runtime_role, key.kind, &key.profile_id)
                .as_str()
                .to_owned()
        })
        .collect();
    let db_uses_role_scoped = !matches!(&original, CatalogInvariant(MANAGED_OWNERSHIP_FINDING))
        && !current_role_names.is_empty()
        && client
            .query_one(
                "SELECT EXISTS (
                     SELECT 1
                       FROM pg_catalog.pg_policy p
                       JOIN pg_catalog.pg_class c ON c.oid = p.polrelid
                       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                      WHERE n.nspname = 'registry_data'
                        AND EXISTS (
                            SELECT 1
                              FROM pg_catalog.unnest(p.polroles) AS role_oid
                              JOIN pg_catalog.pg_roles r ON r.oid = role_oid
                             WHERE r.rolname = ANY($1::text[])
                        )
                 )",
                &[&current_role_names],
            )
            .await?
            .get::<_, bool>(0);
    match verify(current).await {
        Ok(()) => Ok(current),
        Err(error @ SchemaFingerprintMismatch { .. })
            if !matches!(&original, CatalogInvariant(MANAGED_OWNERSHIP_FINDING)) =>
        {
            Err(error)
        }
        Err(error @ CatalogInvariant(_)) if db_uses_role_scoped => Err(error),
        Err(SchemaFingerprintMismatch { .. } | CatalogInvariant(_)) => Err(original),
        Err(error) => Err(error),
    }
}

/// Verifies the catalog a package activates into: exactly its own, with no
/// index build or drop left unfinished.
pub(crate) async fn verify_managed_catalog(
    client: &impl GenericClient,
    expected: &ExpectedRegistryIdentity,
    expected_catalog: &ExpectedManagedCatalog,
    migration_role: &SqlIdentifier,
    runtime_role: &SqlIdentifier,
) -> Result<()> {
    verify_catalog(
        client,
        expected,
        expected_catalog,
        migration_role,
        runtime_role,
        UnfinishedIndexes::Refuse,
    )
    .await
}

/// The part of `expected_catalog` this database must hold. The table of
/// continued Action revisions appears with the first package a release that
/// has it activates, so this release also serves a database without it.
/// Leaving the table out here admits no other difference: the fingerprint
/// recorded at each activation covers the table once it is there, so a
/// register whose database lost it is still not served.
async fn installed_inventory<'a>(
    client: &impl GenericClient,
    expected_catalog: &'a ExpectedManagedCatalog,
) -> Result<Cow<'a, ExpectedManagedCatalog>> {
    if crate::action_continuation::table_exists(client).await? {
        return Ok(Cow::Borrowed(expected_catalog));
    }
    let mut installed = expected_catalog.clone();
    installed.objects.retain(|object| {
        !(object.kind == ManagedObjectKind::Table && object.name == ACTION_CONTINUATIONS_TABLE)
    });
    Ok(Cow::Owned(installed))
}

/// Verifies the catalog of the package that is active now, beside which a
/// successor's indexes may still be building.
async fn verify_serving_catalog(
    client: &impl GenericClient,
    expected: &ExpectedRegistryIdentity,
    expected_catalog: &ExpectedManagedCatalog,
    migration_role: &SqlIdentifier,
    runtime_role: &SqlIdentifier,
) -> Result<()> {
    verify_catalog(
        client,
        expected,
        expected_catalog,
        migration_role,
        runtime_role,
        UnfinishedIndexes::AcceptRecorded,
    )
    .await
}

async fn verify_catalog(
    client: &impl GenericClient,
    expected: &ExpectedRegistryIdentity,
    expected_catalog: &ExpectedManagedCatalog,
    migration_role: &SqlIdentifier,
    runtime_role: &SqlIdentifier,
    unfinished: UnfinishedIndexes,
) -> Result<()> {
    let installed = installed_inventory(client, expected_catalog).await?;
    let expected_catalog = &*installed;
    // Ownership comes first: the migration role cannot read the index ledger
    // of a schema it does not own.
    verify_managed_owners_for_catalog(client, migration_role, runtime_role, expected_catalog)
        .await?;
    super::prepared_indexes::verify_managed_indexes_valid(
        client,
        &expected_catalog.declared_indexes,
        unfinished,
    )
    .await?;
    verify_closed_ambient_catalog(client, expected_catalog).await?;
    verify_exact_acl(
        client,
        runtime_role,
        migration_role == runtime_role,
        expected_catalog,
    )
    .await?;
    verify_row_security(client, expected_catalog).await?;
    verify_policies(client, expected_catalog, runtime_role).await?;
    let mut accepted =
        super::prepared_indexes::verified_prepared_index_names(client, unfinished).await?;
    loop {
        let measured =
            fingerprint_catalog(client, runtime_role, expected_catalog, &accepted).await?;
        if measured == expected.schema_fingerprint {
            return Ok(());
        }
        // A preparation records an index before it creates it, so an index
        // that appeared after the ledger was read is named by reading it
        // again. An unchanged ledger leaves the difference unexplained.
        let mut again = accepted.clone();
        again.extend(
            super::prepared_indexes::verified_prepared_index_names(client, unfinished).await?,
        );
        if again == accepted {
            return Err(PostgresKernelError::SchemaFingerprintMismatch {
                declared: expected.schema_fingerprint.clone(),
                measured,
            });
        }
        accepted = again;
    }
}

async fn verify_closed_ambient_catalog(
    client: &impl GenericClient,
    expected_catalog: &ExpectedManagedCatalog,
) -> Result<()> {
    let mut projection_identities = Vec::<String>::new();
    let mut projection_returns = Vec::<String>::new();
    let mut projection_sets = Vec::<bool>::new();
    let mut projection_definers = Vec::<bool>::new();
    for (identity, result, returns_set, security_definer, _) in
        super::external_projection::MANAGED_FUNCTIONS
            .iter()
            .chain(super::external_refresh_queue::MANAGED_FUNCTIONS.iter())
    {
        if expected_catalog
            .objects
            .iter()
            .any(|object| object.kind == ManagedObjectKind::Function && object.name == *identity)
        {
            projection_identities.push((*identity).to_owned());
            projection_returns.push((*result).to_owned());
            projection_sets.push(*returns_set);
            projection_definers.push(*security_definer);
        }
    }
    let membership_identities: Vec<_> = expected_catalog
        .objects
        .iter()
        .filter(|object| {
            object.kind == ManagedObjectKind::Function
                && (object.name.starts_with("registry_context.membership_")
                    || object.name.starts_with("registry_context.within_"))
        })
        .map(|object| object.name.as_str())
        .collect();
    let hierarchy_fn_identities: Vec<_> = expected_catalog
        .objects
        .iter()
        .filter(|object| {
            object.kind == ManagedObjectKind::Function
                && (object.name.starts_with("registry_internal.breg_h_")
                    || object
                        .name
                        .starts_with("registry_internal.breg_within_upd_"))
        })
        .map(|object| object.name.as_str())
        .collect();
    let trigger_tables: Vec<&str> = expected_catalog
        .triggers
        .iter()
        .map(|t| t.table.as_str())
        .collect();
    let trigger_names: Vec<&str> = expected_catalog
        .triggers
        .iter()
        .map(|t| t.name.as_str())
        .collect();
    let lock_returns_rows = expected_catalog.membership_locks == MembershipLocks::Current;
    let row = client
        .query_one(
            "SELECT
                 EXISTS (
                     SELECT 1
                     FROM pg_catalog.pg_class c
                     JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                     WHERE n.nspname = ANY($1::text[])
                       AND c.relkind NOT IN ('r', 'S', 'i', 'v')
                 ),
                 EXISTS (
                     SELECT 1
                     FROM pg_catalog.pg_trigger t
                     JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
                     JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                     WHERE n.nspname = ANY($1::text[])
                       AND NOT t.tgisinternal
                       AND NOT EXISTS (
                           SELECT 1
                           FROM unnest($9::text[], $10::text[]) AS allowed(tbl, trig)
                           WHERE allowed.tbl = (n.nspname || '.' || c.relname)
                             AND allowed.trig = t.tgname
                       )
                 ),
                 EXISTS (
                     SELECT 1
                     FROM pg_catalog.pg_rewrite w
                     JOIN pg_catalog.pg_class c ON c.oid = w.ev_class
                     JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                     WHERE n.nspname = ANY($1::text[])
                       AND c.relkind = 'r'
                 ),
                 EXISTS (
                     SELECT 1
                     FROM pg_catalog.pg_proc p
                     JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
                     WHERE n.nspname = ANY($1::text[])
                       AND NOT (
                           (n.nspname = 'registry_context'
                           AND ((p.proname IN ('evaluation_date', 'spatial_bbox_geometry')
                                 AND pg_catalog.pg_get_function_identity_arguments(p.oid) = '')
                                OR (p.proname = 'valid_crs84_polygon'
                                    AND pg_catalog.pg_get_function_identity_arguments(p.oid) = 'jsonb, integer, numeric, numeric, numeric, numeric, integer'
                                    AND p.prorettype = 'boolean'::regtype
                                    AND NOT p.proretset
                                    AND NOT p.prosecdef
                                    AND p.proisstrict
                                    AND p.provolatile = 'i'
                                    AND p.proconfig = ARRAY['search_path=pg_catalog'])
                                OR (p.proname ~ '^membership_(target_)?[0-9a-f]{24}$'
                                    AND ('registry_context.' || p.proname || '(uuid)') = ANY($6::text[])
                                    AND pg_catalog.pg_get_function_identity_arguments(p.oid) = 'uuid'
                                    AND p.prorettype = 'boolean'::regtype
                                    AND NOT p.proretset
                                    AND NOT p.prosecdef
                                    AND p.provolatile = 's'
                                    AND p.prokind = 'f'
                                    AND p.proisstrict AND NOT p.proleakproof
                                    AND p.prolang = (SELECT oid FROM pg_catalog.pg_language WHERE lanname = 'plpgsql')
                                    AND p.proconfig = ARRAY['search_path=pg_catalog'])
                                OR (p.proname ~ '^(membership|within)_lock_[0-9a-f]{24}$'
                                    AND ('registry_context.' || p.proname || '(uuid)') = ANY($6::text[])
                                    AND pg_catalog.pg_get_function_identity_arguments(p.oid) = 'uuid'
                                    AND p.prorettype = CASE WHEN $7::boolean THEN 'record'::regtype ELSE 'boolean'::regtype END
                                    AND p.proretset = $7::boolean
                                    AND NOT p.prosecdef
                                    AND p.provolatile = 'v'
                                    AND p.prokind = 'f'
                                    AND p.proisstrict AND NOT p.proleakproof
                                    AND p.prolang = (SELECT oid FROM pg_catalog.pg_language WHERE lanname = 'plpgsql')
                                    AND p.proconfig = ARRAY['search_path=pg_catalog'])
                                OR (p.proname ~ '^membership_parties_[0-9a-f]{24}$'
                                    AND ('registry_context.' || p.proname || '()') = ANY($6::text[])
                                    AND pg_catalog.pg_get_function_identity_arguments(p.oid) = ''
                                    AND p.prorettype = 'record'::regtype
                                    AND p.proretset
                                    AND NOT p.prosecdef
                                    AND p.provolatile = 's'
                                    AND p.prokind = 'f'
                                    AND NOT p.proleakproof
                                    AND p.prolang = (SELECT oid FROM pg_catalog.pg_language WHERE lanname = 'plpgsql')
                                    AND p.proconfig = ARRAY['search_path=pg_catalog'])
                                OR (p.proname ~ '^membership_mandate_[0-9a-f]{24}$'
                                    AND ('registry_context.' || p.proname || '(text, uuid)') = ANY($6::text[])
                                    AND pg_catalog.pg_get_function_identity_arguments(p.oid) = 'text, uuid'
                                    AND p.pronargdefaults = 0
                                    AND p.prorettype = 'record'::regtype
                                    AND p.proretset
                                    AND pg_catalog.pg_get_function_result(p.oid) = 'TABLE(record_id uuid, record_revision bigint, valid_until timestamp with time zone)'
                                    AND NOT p.prosecdef
                                    AND p.provolatile = 's'
                                    AND p.prokind = 'f'
                                    AND p.proisstrict AND NOT p.proleakproof
                                    AND p.prolang = (SELECT oid FROM pg_catalog.pg_language WHERE lanname = 'plpgsql')
                                    AND p.proconfig IS NOT DISTINCT FROM ARRAY['search_path=pg_catalog'])
                                OR (p.proname ~ '^within_(target_)?[0-9a-f]{24}$'
                                    AND ('registry_context.' || p.proname || '()') = ANY($6::text[])
                                    AND pg_catalog.pg_get_function_identity_arguments(p.oid) = ''
                                    AND p.prorettype = 'uuid'::regtype
                                    AND p.proretset
                                    AND NOT p.prosecdef
                                    AND p.provolatile = 's'
                                    AND p.prokind = 'f'
                                    AND NOT p.proleakproof
                                    AND p.prolang = (SELECT oid FROM pg_catalog.pg_language WHERE lanname = 'plpgsql')
                                    AND p.proconfig = ARRAY['search_path=pg_catalog'])
                                OR (p.proname ~ '^consent_[0-9a-f]{24}$'
                                    AND pg_catalog.pg_get_function_identity_arguments(p.oid) = ''
                                    AND p.prorettype = 'uuid'::regtype
                                    AND p.proretset
                                    AND NOT p.prosecdef
                                    AND p.provolatile = 's')))
                           OR (n.nspname = 'registry_internal'
                               AND p.proname IN ('expire_subject_access_log', 'expire_action_evidence_uses')
                               AND pg_catalog.pg_get_function_identity_arguments(p.oid) = ''
                               AND p.prorettype = 'bigint'::regtype
                               AND NOT p.proretset AND p.prosecdef
                               AND p.provolatile = 'v'
                               AND p.prolang = (SELECT oid FROM pg_catalog.pg_language WHERE lanname = 'sql')
                               AND p.proconfig = ARRAY['search_path=pg_catalog, registry_internal'])
                           OR (n.nspname = 'registry_internal'
                               AND p.proname = 'prune_record_timer_retention'
                               AND pg_catalog.pg_get_function_identity_arguments(p.oid) = 'integer'
                               AND p.prorettype = 'record'::regtype
                               AND p.proretset AND p.prosecdef
                               AND p.provolatile = 'v'
                               AND p.prolang = (SELECT oid FROM pg_catalog.pg_language WHERE lanname = 'plpgsql')
                               AND p.proconfig = ARRAY['search_path=pg_catalog, registry_internal'])
                           OR (n.nspname = 'registry_internal'
                               AND p.proname = 'prune_terminal_hook_deliveries'
                               AND pg_catalog.pg_get_function_identity_arguments(p.oid) = 'integer, integer'
                               AND p.prorettype = 'bigint'::regtype
                               AND NOT p.proretset AND p.prosecdef
                               AND p.provolatile = 'v'
                               AND p.prokind = 'f'
                               AND NOT p.proisstrict AND NOT p.proleakproof
                               AND p.prolang = (SELECT oid FROM pg_catalog.pg_language WHERE lanname = 'plpgsql')
                               AND p.proconfig = ARRAY['search_path=pg_catalog, registry_internal'])
                           OR (n.nspname = 'registry_internal'
                               AND p.proname = 'withdraw_statistical_release'
                               AND pg_catalog.pg_get_function_identity_arguments(p.oid) = 'text, text, bigint, text'
                               AND p.prorettype = 'boolean'::regtype
                               AND NOT p.proretset AND p.prosecdef
                               AND p.provolatile = 'v'
                               AND p.prolang = (SELECT oid FROM pg_catalog.pg_language WHERE lanname = 'sql')
                               AND p.proconfig = ARRAY['search_path=pg_catalog, registry_internal'])
                           OR (n.nspname = 'registry_internal'
                               AND p.proname = 'allocate_generated_identifier_sequence'
                               AND pg_catalog.pg_get_function_identity_arguments(p.oid) = 'text, text, jsonb'
                               AND p.prorettype = 'bigint'::regtype
                               AND NOT p.proretset AND p.prosecdef
                               AND p.provolatile = 'v'
                               AND p.prolang = (SELECT oid FROM pg_catalog.pg_language WHERE lanname = 'sql')
                               AND p.proconfig = ARRAY['search_path=pg_catalog, registry_internal'])
                           OR (n.nspname = 'registry_internal'
                               AND p.prokind = 'f' AND p.provolatile = 'v'
                               AND NOT p.proisstrict AND NOT p.proleakproof
                               AND p.prolang = (SELECT oid FROM pg_catalog.pg_language WHERE lanname = 'plpgsql')
                               AND p.proconfig = ARRAY['search_path=pg_catalog, registry_internal']
                               AND EXISTS (SELECT 1 FROM unnest($2::text[],$3::text[],$4::boolean[],$5::boolean[])
                                   AS allowed(identity,result_type,returns_set,security_definer)
                                   WHERE allowed.identity=n.nspname || '.' || p.proname || '(' || pg_catalog.pg_get_function_identity_arguments(p.oid) || ')'
                                     AND p.prorettype=allowed.result_type::regtype
                                     AND p.proretset=allowed.returns_set AND p.prosecdef=allowed.security_definer))
                           OR (n.nspname = 'registry_internal'
                               AND p.proname = 'reserve_generated_identifier'
                               AND pg_catalog.pg_get_function_identity_arguments(p.oid) = 'text, text, jsonb, text'
                               AND p.prorettype = 'boolean'::regtype
                               AND NOT p.proretset AND p.prosecdef
                               AND p.provolatile = 'v'
                               AND p.prolang = (SELECT oid FROM pg_catalog.pg_language WHERE lanname = 'sql')
                               AND p.proconfig = ARRAY['search_path=pg_catalog, registry_internal'])
                           OR (n.nspname = 'registry_internal'
                               AND p.proname ~ '^breg_h_(ins|upd)_[0-9a-f]{16}$'
                               AND ('registry_internal.' || p.proname || '()') = ANY($8::text[])
                               AND pg_catalog.pg_get_function_identity_arguments(p.oid) = ''
                               AND p.prorettype = 'trigger'::regtype
                               AND NOT p.proretset AND p.prosecdef
                               AND p.provolatile = 'v'
                               AND p.prolang = (SELECT oid FROM pg_catalog.pg_language WHERE lanname = 'plpgsql')
                               AND p.proconfig = ARRAY['search_path=pg_catalog'])
                           OR (n.nspname = 'registry_internal'
                               AND p.proname ~ '^breg_within_upd_[0-9a-f]{16}$'
                               AND ('registry_internal.' || p.proname || '()') = ANY($8::text[])
                               AND pg_catalog.pg_get_function_identity_arguments(p.oid) = ''
                               AND p.prorettype = 'trigger'::regtype
                               AND NOT p.proretset AND NOT p.prosecdef
                               AND p.provolatile = 'v'
                               AND p.prolang = (SELECT oid FROM pg_catalog.pg_language WHERE lanname = 'plpgsql')
                               AND p.proconfig = ARRAY['search_path=pg_catalog'])
                           OR (n.nspname = 'registry_internal'
                               AND p.proname ~ '^breg_h_cnt_[0-9a-f]{16}$'
                               AND ('registry_internal.' || p.proname || '(uuid)') = ANY($8::text[])
                               AND pg_catalog.pg_get_function_identity_arguments(p.oid) = 'uuid'
                               AND p.prorettype = 'bigint'::regtype
                               AND NOT p.proretset AND p.prosecdef
                               AND p.provolatile = 'v'
                               AND p.prolang = (SELECT oid FROM pg_catalog.pg_language WHERE lanname = 'plpgsql')
                               AND p.proconfig = ARRAY['search_path=pg_catalog'])
                       )
                 ),
                 EXISTS (
                     SELECT 1
                     FROM pg_catalog.pg_publication_rel pr
                     JOIN pg_catalog.pg_class c ON c.oid = pr.prrelid
                     JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                     WHERE n.nspname = ANY($1::text[])
                 ) OR EXISTS (
                     SELECT 1
                     FROM pg_catalog.pg_publication_namespace pn
                     JOIN pg_catalog.pg_namespace n ON n.oid = pn.pnnspid
                     WHERE n.nspname = ANY($1::text[])
                 ) OR EXISTS (
                     SELECT 1 FROM pg_catalog.pg_publication WHERE puballtables
                 )",
            &[
                &MANAGED_SCHEMAS,
                &projection_identities,
                &projection_returns,
                &projection_sets,
                &projection_definers,
                &membership_identities,
                &lock_returns_rows,
                &hierarchy_fn_identities,
                &trigger_tables,
                &trigger_names,
            ],
        )
        .await?;
    if (0..5).any(|index| row.get::<_, bool>(index)) {
        return Err(PostgresKernelError::CatalogInvariant(
            "managed catalog contains unsupported executable objects",
        ));
    }
    Ok(())
}

async fn verify_managed_owners_for_catalog(
    client: &impl GenericClient,
    migration_role: &SqlIdentifier,
    runtime_role: &SqlIdentifier,
    expected_catalog: &ExpectedManagedCatalog,
) -> Result<()> {
    // PostgreSQL otherwise resolves this UNION column to the 63-byte `name`
    // type and truncates schema-qualified identifiers that are valid as text.
    let rows = client
        .query(
            "SELECT 'schema', n.nspname::text, r.rolname
             FROM pg_catalog.pg_namespace n
             JOIN pg_catalog.pg_roles r ON r.oid = n.nspowner
             WHERE n.nspname = ANY($1::text[])
             UNION ALL
             SELECT CASE c.relkind WHEN 'r' THEN 'table' WHEN 'v' THEN 'view' ELSE 'sequence' END,
                    n.nspname || '.' || c.relname,
                    r.rolname
             FROM pg_catalog.pg_class c
             JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
             JOIN pg_catalog.pg_roles r ON r.oid = c.relowner
             WHERE n.nspname = ANY($1::text[])
               AND c.relkind IN ('r', 'v', 'S')
             UNION ALL
             SELECT 'function',
                    n.nspname || '.' || p.proname || '(' || pg_catalog.pg_get_function_identity_arguments(p.oid) || ')',
                    r.rolname
             FROM pg_catalog.pg_proc p
             JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
             JOIN pg_catalog.pg_roles r ON r.oid = p.proowner
             WHERE n.nspname = ANY($1::text[])",
            &[&MANAGED_SCHEMAS],
        )
        .await?;
    let actual: BTreeSet<(String, String, String)> = rows
        .into_iter()
        .map(|row| (row.get(0), row.get(1), row.get(2)))
        .collect();
    let migration_owner = migration_role.as_str().to_owned();
    let spatial_bbox_owner = spatial_bbox_role(runtime_role).as_str().to_owned();
    let expected = expected_catalog
        .objects
        .iter()
        .map(|object| {
            let owner = match object.owner {
                DdlObjectOwner::Migration => &migration_owner,
                DdlObjectOwner::SpatialBbox => &spatial_bbox_owner,
            };
            (
                object.kind.as_str().to_owned(),
                object.name.clone(),
                owner.clone(),
            )
        })
        .collect();
    if actual != expected {
        return Err(PostgresKernelError::CatalogInvariant(
            MANAGED_OWNERSHIP_FINDING,
        ));
    }
    Ok(())
}

async fn verify_row_security(
    client: &impl GenericClient,
    expected_catalog: &ExpectedManagedCatalog,
) -> Result<()> {
    let rows = client
        .query(
            "SELECT n.nspname || '.' || c.relname, c.relrowsecurity, c.relforcerowsecurity
             FROM pg_catalog.pg_class c
             JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = ANY($1::text[]) AND c.relkind = 'r'",
            &[&MANAGED_SCHEMAS],
        )
        .await?;
    let actual: BTreeSet<(String, bool, bool)> = rows
        .into_iter()
        .map(|row| (row.get(0), row.get(1), row.get(2)))
        .collect();
    let expected = expected_catalog
        .objects
        .iter()
        .filter_map(|object| {
            object
                .row_security
                .map(|(enabled, forced)| (object.name.clone(), enabled, forced))
        })
        .collect();
    if actual != expected {
        return Err(PostgresKernelError::CatalogInvariant(
            "managed row-security flags differ from the closed catalog",
        ));
    }
    Ok(())
}

fn policy_role_arrays(
    runtime_role: &SqlIdentifier,
    roles: &BTreeSet<PolicyRoleKey>,
) -> (Vec<String>, Vec<String>) {
    let mut names = Vec::with_capacity(roles.len());
    let mut labels = Vec::with_capacity(roles.len());
    for key in roles {
        names.push(
            policy_role_name(runtime_role, key.kind, &key.profile_id)
                .as_str()
                .to_owned(),
        );
        labels.push(key.canonical_label());
    }
    (names, labels)
}

fn parse_policy_role_label(label: &str) -> Option<PolicyRoleKey> {
    let (kind, profile_id) = label.split_once(':')?;
    Some(PolicyRoleKey {
        kind: PolicyRoleKind::parse(kind)?,
        profile_id: profile_id.to_owned(),
    })
}

async fn verify_policies(
    client: &impl GenericClient,
    expected_catalog: &ExpectedManagedCatalog,
    runtime_role: &SqlIdentifier,
) -> Result<()> {
    let (role_names, role_labels) =
        policy_role_arrays(runtime_role, &expected_catalog.policy_roles);
    // A single-role deployment owns the tables with the runtime login. Under
    // role-scoped policies no Record table policy names that login, so the
    // owner label keeps one fingerprint for both deployment shapes.
    let owner_scoped = expected_catalog.policy_layout == PolicyLayout::RoleScoped;
    let rows = client
        .query(
            "WITH policy_roles(role_oid, role_label) AS (
                 SELECT r.oid, u.role_label
                   FROM unnest($4::text[], $5::text[]) AS u(role_name, role_label)
                   JOIN pg_catalog.pg_roles r ON r.rolname = u.role_name
             )
             SELECT n.nspname || '.' || c.relname,
                    p.polname,
                    p.polcmd::text,
                    p.polpermissive,
                    CASE
                        WHEN p.polroles = ARRAY[0::oid] THEN ARRAY['public']::text[]
                        WHEN $6::boolean AND n.nspname = 'registry_data'
                             AND p.polroles = ARRAY[c.relowner] THEN ARRAY['owner']::text[]
                        WHEN p.polroles = ARRAY[runtime.oid] THEN ARRAY['runtime']::text[]
                        WHEN p.polroles = ARRAY[bbox.oid] THEN ARRAY['spatial_bbox']::text[]
                        ELSE ARRAY(
                            SELECT COALESCE(pr.role_label, 'other')
                              FROM unnest(p.polroles) AS pol(role_oid)
                              LEFT JOIN policy_roles pr ON pr.role_oid = pol.role_oid
                             ORDER BY 1
                        )
                    END,
                    p.polqual IS NOT NULL,
                    p.polwithcheck IS NOT NULL
             FROM pg_catalog.pg_policy p
             JOIN pg_catalog.pg_class c ON c.oid = p.polrelid
             JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
             LEFT JOIN pg_catalog.pg_roles runtime ON runtime.rolname = $2
             LEFT JOIN pg_catalog.pg_roles bbox ON bbox.rolname = $3
             WHERE n.nspname = ANY($1::text[])",
            &[
                &MANAGED_SCHEMAS,
                &runtime_role.as_str(),
                &spatial_bbox_role(runtime_role).as_str(),
                &role_names,
                &role_labels,
                &owner_scoped,
            ],
        )
        .await?;
    let actual: BTreeSet<ManagedPolicy> = rows
        .into_iter()
        .map(|row| {
            let labels: Vec<String> = row.get(4);
            let role = match labels.as_slice() {
                [single] if single == "public" => ManagedPolicyRole::Public,
                [single] if single == "runtime" => ManagedPolicyRole::Runtime,
                [single] if single == "spatial_bbox" => ManagedPolicyRole::SpatialBbox,
                [single] if single == "owner" => ManagedPolicyRole::Owner,
                many if !many.is_empty() => {
                    let mut keys = BTreeSet::new();
                    for label in many {
                        let Some(key) = parse_policy_role_label(label) else {
                            return Err(PostgresKernelError::CatalogInvariant(
                                "managed policy role differs from the closed catalog",
                            ));
                        };
                        keys.insert(key);
                    }
                    ManagedPolicyRole::PolicyRoles(keys)
                }
                _ => {
                    return Err(PostgresKernelError::CatalogInvariant(
                        "managed policy role differs from the closed catalog",
                    ));
                }
            };
            Ok(ManagedPolicy {
                table: row.get(0),
                name: row.get(1),
                command: row.get(2),
                permissive: row.get(3),
                role,
                has_using: row.get(5),
                has_check: row.get(6),
            })
        })
        .collect::<Result<_>>()?;
    if actual != expected_catalog.policies {
        return Err(PostgresKernelError::CatalogInvariant(
            "managed policy inventory differs from the closed catalog",
        ));
    }
    Ok(())
}

async fn query_categorized_acl(
    client: &impl GenericClient,
    runtime_role: &SqlIdentifier,
    policy_roles: &BTreeSet<PolicyRoleKey>,
) -> Result<Vec<tokio_postgres::Row>> {
    let (role_names, role_labels) = policy_role_arrays(runtime_role, policy_roles);
    Ok(client
        .query(
            "WITH managed_objects(object_kind, object_name, owner_oid, acl) AS (
                 SELECT 'schema'::text,
                        n.nspname::text,
                        n.nspowner,
                        COALESCE(n.nspacl, pg_catalog.acldefault('n', n.nspowner))
                 FROM pg_catalog.pg_namespace n
                 WHERE n.nspname = ANY($2::text[])
                 UNION ALL
                 SELECT CASE c.relkind WHEN 'r' THEN 'table' WHEN 'v' THEN 'view' ELSE 'sequence' END,
                        n.nspname || '.' || c.relname,
                        c.relowner,
                        COALESCE(
                            c.relacl,
                            CASE c.relkind
                                WHEN 'r' THEN pg_catalog.acldefault('r', c.relowner)
                                WHEN 'v' THEN pg_catalog.acldefault('r', c.relowner)
                                ELSE pg_catalog.acldefault('S', c.relowner)
                            END
                        )
                 FROM pg_catalog.pg_class c
                 JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                 WHERE n.nspname = ANY($2::text[])
                   AND c.relkind IN ('r', 'v', 'S')
                 UNION ALL
                 SELECT 'function'::text,
                        n.nspname || '.' || p.proname || '(' || pg_catalog.pg_get_function_identity_arguments(p.oid) || ')',
                        p.proowner,
                        COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))
                 FROM pg_catalog.pg_proc p
                 JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
                 WHERE n.nspname = ANY($2::text[])
             ), runtime AS (
                 SELECT oid FROM pg_catalog.pg_roles WHERE rolname = $1
             ), spatial_bbox AS (
                 SELECT oid FROM pg_catalog.pg_roles WHERE rolname = $3
             ), policy_roles(role_oid, role_label) AS (
                 SELECT r.oid, u.role_label
                   FROM unnest($4::text[], $5::text[]) AS u(role_name, role_label)
                   JOIN pg_catalog.pg_roles r ON r.rolname = u.role_name
             )
             SELECT o.object_kind,
                    o.object_name,
                    CASE
                        WHEN a.grantee = 0 THEN 'public'
                        WHEN a.grantee = o.owner_oid THEN 'owner'
                        WHEN a.grantee = runtime.oid THEN 'runtime'
                        WHEN a.grantee = spatial_bbox.oid THEN 'spatial_bbox'
                        WHEN pr.role_label IS NOT NULL THEN pr.role_label
                        ELSE 'other'
                    END,
                    a.privilege_type,
                    a.is_grantable
             FROM managed_objects o
             CROSS JOIN runtime
             LEFT JOIN spatial_bbox ON true
             CROSS JOIN LATERAL pg_catalog.aclexplode(o.acl) a
             LEFT JOIN policy_roles pr ON pr.role_oid = a.grantee
             ORDER BY 1, 2, 3, 4, 5",
            &[
                &runtime_role.as_str(),
                &MANAGED_SCHEMAS,
                &spatial_bbox_role(runtime_role).as_str(),
                &role_names,
                &role_labels,
            ],
        )
        .await?)
}

/// Compares every managed object ACL with the closed catalog. In single-role
/// mode the runtime role owns each migration-owned object, so its grants there
/// are the owner privileges and carry no separate runtime row.
async fn verify_exact_acl(
    client: &impl GenericClient,
    runtime_role: &SqlIdentifier,
    single_role: bool,
    expected_catalog: &ExpectedManagedCatalog,
) -> Result<()> {
    let actual: BTreeSet<(String, String, String, String, bool)> =
        query_categorized_acl(client, runtime_role, &expected_catalog.policy_roles)
            .await?
            .into_iter()
            .map(|row| (row.get(0), row.get(1), row.get(2), row.get(3), row.get(4)))
            .collect();
    let mut expected = BTreeSet::new();
    for object in &expected_catalog.objects {
        let owner_privileges = match object.kind {
            ManagedObjectKind::Schema => &["CREATE", "USAGE"][..],
            ManagedObjectKind::Table => TABLE_OWNER_PRIVILEGES,
            ManagedObjectKind::View => TABLE_OWNER_PRIVILEGES,
            ManagedObjectKind::Sequence => SEQUENCE_OWNER_PRIVILEGES,
            ManagedObjectKind::Function => FUNCTION_OWNER_PRIVILEGES,
        };
        for privilege in owner_privileges {
            expected.insert((
                object.kind.as_str().to_owned(),
                object.name.clone(),
                "owner".to_owned(),
                (*privilege).to_owned(),
                false,
            ));
        }
        let runtime_is_owner = single_role && object.owner == DdlObjectOwner::Migration;
        for privilege in object
            .runtime_privileges
            .iter()
            .filter(|_| !runtime_is_owner)
        {
            expected.insert((
                object.kind.as_str().to_owned(),
                object.name.clone(),
                "runtime".to_owned(),
                privilege.clone(),
                false,
            ));
        }
        for privilege in &object.spatial_bbox_privileges {
            expected.insert((
                object.kind.as_str().to_owned(),
                object.name.clone(),
                "spatial_bbox".to_owned(),
                privilege.clone(),
                false,
            ));
        }
        for (role, privileges) in &object.policy_role_privileges {
            let label = role.canonical_label();
            for privilege in privileges {
                expected.insert((
                    object.kind.as_str().to_owned(),
                    object.name.clone(),
                    label.clone(),
                    privilege.clone(),
                    false,
                ));
            }
        }
    }
    if actual != expected {
        return Err(PostgresKernelError::CatalogInvariant(
            "managed object privileges differ from the closed catalog",
        ));
    }
    verify_exact_column_acl(client, runtime_role, single_role, expected_catalog).await?;
    Ok(())
}

/// Whether a split-role runtime role or any derived policy role lacks a grant
/// the closed catalog gives it. Reassigning an object's ownership back to the
/// migration role strips the grants held on it, so an apply of the active
/// package treats missing grants as pending and reissues them. A missing table
/// of [`ENGINE_STATE_GRANTS`] is no lost grant: no apply of the active package
/// brings it back, and the catalog comparison names it.
pub(crate) async fn runtime_grants_missing(
    client: &impl GenericClient,
    runtime_role: &SqlIdentifier,
    expected_catalog: &ExpectedManagedCatalog,
) -> Result<bool> {
    let installed = installed_inventory(client, expected_catalog).await?;
    let expected_catalog = &*installed;
    let held: BTreeSet<(String, String, String, String)> =
        query_categorized_acl(client, runtime_role, &expected_catalog.policy_roles)
            .await?
            .into_iter()
            .map(|row| (row.get(0), row.get(1), row.get(2), row.get(3)))
            .collect();
    let missing_tables = missing_engine_state_tables(client).await?;
    let mut present = expected_catalog
        .objects
        .iter()
        .filter(|object| !missing_tables.contains(&object.name));
    let object_grant_missing = present.any(|object| {
        object.runtime_privileges.iter().any(|privilege| {
            !held.contains(&(
                object.kind.as_str().to_owned(),
                object.name.clone(),
                "runtime".to_owned(),
                privilege.clone(),
            ))
        }) || object
            .policy_role_privileges
            .iter()
            .any(|(role, privileges)| {
                let label = role.canonical_label();
                privileges.iter().any(|privilege| {
                    !held.contains(&(
                        object.kind.as_str().to_owned(),
                        object.name.clone(),
                        label.clone(),
                        privilege.clone(),
                    ))
                })
            })
    });
    if object_grant_missing {
        return Ok(true);
    }
    let checked_tables = expected_column_acl_tables(expected_catalog);
    let held_columns: BTreeSet<(String, String, String, String)> = query_categorized_column_acl(
        client,
        runtime_role,
        &checked_tables,
        &expected_catalog.policy_roles,
    )
    .await?
    .into_iter()
    .map(|row| (row.get(0), row.get(1), row.get(2), row.get(3)))
    .collect();
    Ok(expected_catalog.column_privileges.iter().any(|privilege| {
        (privilege.grantee == "runtime" || privilege.grantee.contains(':'))
            && !held_columns.contains(&(
                privilege.table.clone(),
                privilege.column.clone(),
                privilege.grantee.clone(),
                privilege.privilege.clone(),
            ))
    }))
}

/// What differs from the active package's catalog once an activation gave its
/// runtime grants back. It installs what the activation installs in the
/// caller's transaction, which the caller rolls back.
///
/// The install keeps no reason for a failure. A missing or foreign object is
/// looked for afterwards, and any other failure is returned, as when another
/// session holds a lock.
pub(crate) async fn catalog_finding_with_grants(
    rehearsal: &mut tokio_postgres::Transaction<'_>,
    registry: &CompiledRegistry,
    expected: &ExpectedRegistryIdentity,
    expected_catalog: &ExpectedManagedCatalog,
    migration_role: &SqlIdentifier,
    runtime_role: &SqlIdentifier,
) -> Result<Option<&'static str>> {
    let install = rehearsal.transaction().await?;
    let installed = async {
        refuse_missing_engine_state_tables(&install).await?;
        install_registry_state_schema(&install, runtime_role).await?;
        crate::history_store::install_history_schema_store(&install, runtime_role)
            .await
            .map_err(|_| PostgresKernelError::Connection)?;
        super::interlock::reconcile_package_runtime_acl_in(
            &install,
            registry,
            runtime_role,
            expected_catalog,
        )
        .await
    }
    .await;
    let compared = match installed {
        Ok(()) => {
            install.commit().await?;
            verify_serving_catalog(
                rehearsal,
                expected,
                expected_catalog,
                migration_role,
                runtime_role,
            )
            .await
        }
        Err(error) => {
            install.rollback().await?;
            let owners = verify_managed_owners_for_catalog(
                rehearsal,
                migration_role,
                runtime_role,
                expected_catalog,
            )
            .await;
            match owners {
                Ok(()) => verify_closed_ambient_catalog(rehearsal, expected_catalog)
                    .await
                    .and(Err(error)),
                refused => refused,
            }
        }
    };
    match compared {
        Ok(()) => Ok(None),
        Err(PostgresKernelError::CatalogInvariant(finding)) => Ok(Some(finding)),
        Err(PostgresKernelError::SchemaFingerprintMismatch { .. }) => {
            Ok(Some(super::interlock::SCHEMA_FINGERPRINT_FINDING))
        }
        Err(error) => Err(error),
    }
}

/// Compares every managed column ACL with the closed catalog. In single-role
/// mode a runtime column grant on a migration-owned table is held by the owner.
async fn verify_exact_column_acl(
    client: &impl GenericClient,
    runtime_role: &SqlIdentifier,
    single_role: bool,
    expected_catalog: &ExpectedManagedCatalog,
) -> Result<()> {
    let checked_tables = expected_column_acl_tables(expected_catalog);
    let rows = query_categorized_column_acl(
        client,
        runtime_role,
        &checked_tables,
        &expected_catalog.policy_roles,
    )
    .await?;
    let actual: BTreeSet<ManagedColumnPrivilege> = rows
        .into_iter()
        .map(|row| ManagedColumnPrivilege {
            table: row.get(0),
            column: row.get(1),
            grantee: row.get(2),
            privilege: row.get(3),
            grantable: row.get(4),
        })
        .collect();
    let expected: BTreeSet<ManagedColumnPrivilege> = expected_catalog
        .column_privileges
        .iter()
        .cloned()
        .map(|mut privilege| {
            if single_role
                && privilege.grantee == "runtime"
                && expected_catalog.objects.iter().any(|object| {
                    object.name == privilege.table && object.owner == DdlObjectOwner::Migration
                })
            {
                "owner".clone_into(&mut privilege.grantee);
            }
            privilege
        })
        .collect();
    if actual != expected {
        return Err(PostgresKernelError::CatalogInvariant(
            "managed column privileges differ from the closed catalog",
        ));
    }
    Ok(())
}

fn expected_column_acl_tables(expected_catalog: &ExpectedManagedCatalog) -> Vec<String> {
    expected_catalog
        .objects
        .iter()
        .filter(|object| {
            matches!(
                object.kind,
                ManagedObjectKind::Table | ManagedObjectKind::View
            )
        })
        .map(|object| object.name.clone())
        .collect()
}

async fn query_categorized_column_acl(
    client: &impl GenericClient,
    runtime_role: &SqlIdentifier,
    checked_tables: &[String],
    policy_roles: &BTreeSet<PolicyRoleKey>,
) -> Result<Vec<tokio_postgres::Row>> {
    if checked_tables.is_empty() {
        return Ok(Vec::new());
    }
    let (role_names, role_labels) = policy_role_arrays(runtime_role, policy_roles);
    Ok(client
        .query(
            "WITH managed_column_acl AS (
                 SELECT n.nspname || '.' || c.relname AS table_name,
                        n.nspname,
                        c.relname,
                        a.attname AS column_name,
                        c.relowner AS owner_oid,
                        a.attacl AS acl
                   FROM pg_catalog.pg_class c
                   JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                   JOIN pg_catalog.pg_attribute a
                     ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
                  WHERE n.nspname = ANY($2::text[])
                    AND n.nspname || '.' || c.relname = ANY($3::text[])
                    AND c.relkind IN ('r', 'v')
                    AND a.attacl IS NOT NULL
             ), runtime AS (
                 SELECT oid FROM pg_catalog.pg_roles WHERE rolname = $1
             ), policy_roles(role_oid, role_label) AS (
                 SELECT r.oid, u.role_label
                   FROM unnest($4::text[], $5::text[]) AS u(role_name, role_label)
                   JOIN pg_catalog.pg_roles r ON r.rolname = u.role_name
             )
             SELECT a.table_name,
                    a.column_name,
                    CASE
                        WHEN x.grantee = 0 THEN 'public'
                        WHEN x.grantee = a.owner_oid THEN 'owner'
                        WHEN x.grantee = runtime.oid THEN 'runtime'
                        WHEN pr.role_label IS NOT NULL THEN pr.role_label
                        ELSE 'other'
                    END,
                    x.privilege_type,
                    x.is_grantable,
                    a.nspname,
                    a.relname
               FROM managed_column_acl a
               CROSS JOIN runtime
               CROSS JOIN LATERAL pg_catalog.aclexplode(a.acl) x
               LEFT JOIN policy_roles pr ON pr.role_oid = x.grantee
              ORDER BY 1, 2, 3, 4, 5",
            &[
                &runtime_role.as_str(),
                &MANAGED_SCHEMAS,
                &checked_tables,
                &role_names,
                &role_labels,
            ],
        )
        .await?)
}

/// Computes a deterministic fingerprint over the exact expected managed
/// catalog, including sequences, indexes, constraints, policies, and ACLs.
/// Table columns are identified by name, not their physical PostgreSQL slots.
pub async fn managed_schema_fingerprint(
    client: &impl GenericClient,
    runtime_role: &SqlIdentifier,
    expected_catalog: &ExpectedManagedCatalog,
) -> Result<String> {
    let migration_role = current_role(client).await?;
    let installed = installed_inventory(client, expected_catalog).await?;
    let expected_catalog = &*installed;
    verify_managed_owners_for_catalog(client, &migration_role, runtime_role, expected_catalog)
        .await?;
    super::prepared_indexes::verify_managed_indexes_valid(
        client,
        &expected_catalog.declared_indexes,
        UnfinishedIndexes::Refuse,
    )
    .await?;
    verify_closed_ambient_catalog(client, expected_catalog).await?;
    verify_exact_acl(
        client,
        runtime_role,
        &migration_role == runtime_role,
        expected_catalog,
    )
    .await?;
    verify_row_security(client, expected_catalog).await?;
    verify_policies(client, expected_catalog, runtime_role).await?;
    let accepted_prepared =
        super::prepared_indexes::verified_prepared_index_names(client, UnfinishedIndexes::Refuse)
            .await?;
    fingerprint_catalog(client, runtime_role, expected_catalog, &accepted_prepared).await
}

pub(super) async fn fingerprint_catalog(
    client: &impl GenericClient,
    runtime_role: &SqlIdentifier,
    expected_catalog: &ExpectedManagedCatalog,
    accepted_prepared: &BTreeSet<String>,
) -> Result<String> {
    let (role_names, role_labels) =
        policy_role_arrays(runtime_role, &expected_catalog.policy_roles);
    let owner_scoped = expected_catalog.policy_layout == PolicyLayout::RoleScoped;
    let prior_search_path: String = client
        .query_one("SELECT pg_catalog.current_setting('search_path')", &[])
        .await?
        .get(0);
    let column_rows = client
        .query(
            "WITH deparse_context AS MATERIALIZED (
                 SELECT pg_catalog.set_config('search_path', 'pg_catalog', true)
             )
             SELECT n.nspname,
                    c.relname,
                    c.relkind::text,
                    c.relrowsecurity,
                    c.relforcerowsecurity,
                    c.relowner = n.nspowner,
                    a.attnum,
                    a.attname,
                    pg_catalog.format_type(a.atttypid, a.atttypmod),
                    a.attnotnull,
                    COALESCE(pg_catalog.pg_get_expr(d.adbin, d.adrelid), ''),
                    COALESCE(collation_namespace.nspname, ''),
                    COALESCE(coll.collname, '')
             FROM deparse_context
             CROSS JOIN pg_catalog.pg_class c
             JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
             JOIN pg_catalog.pg_attribute a
               ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
             LEFT JOIN pg_catalog.pg_attrdef d
               ON d.adrelid = c.oid AND d.adnum = a.attnum
             LEFT JOIN pg_catalog.pg_collation coll ON coll.oid = a.attcollation
             LEFT JOIN pg_catalog.pg_namespace collation_namespace
               ON collation_namespace.oid = coll.collnamespace
             WHERE n.nspname = ANY($1::text[])
               AND c.relkind IN ('r', 'v', 'S')
             ORDER BY n.nspname, c.relname,
                      CASE WHEN c.relkind = 'r' THEN a.attname END COLLATE \"C\",
                      a.attnum",
            &[&MANAGED_SCHEMAS],
        )
        .await?;
    let constraint_rows = client
        .query(
            "WITH deparse_context AS MATERIALIZED (
                 SELECT pg_catalog.set_config('search_path', 'pg_catalog', true)
             )
             SELECT n.nspname,
                    c.relname,
                    x.conname,
                    x.contype::text,
                    pg_catalog.pg_get_constraintdef(x.oid, false),
                    x.convalidated
             FROM deparse_context
             CROSS JOIN pg_catalog.pg_constraint x
             JOIN pg_catalog.pg_class c ON c.oid = x.conrelid
             JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = ANY($1::text[])
             ORDER BY n.nspname, c.relname, x.conname",
            &[&MANAGED_SCHEMAS],
        )
        .await?;
    let index_rows = client
        .query(
            "WITH deparse_context AS MATERIALIZED (
                 SELECT pg_catalog.set_config('search_path', 'pg_catalog', true)
             )
             SELECT n.nspname,
                    table_class.relname,
                    index_class.relname,
                    pg_catalog.pg_get_indexdef(index_class.oid, 0, false)
             FROM deparse_context
             CROSS JOIN pg_catalog.pg_index x
             JOIN pg_catalog.pg_class table_class ON table_class.oid = x.indrelid
             JOIN pg_catalog.pg_class index_class ON index_class.oid = x.indexrelid
             JOIN pg_catalog.pg_namespace n ON n.oid = table_class.relnamespace
             WHERE n.nspname = ANY($1::text[])
             ORDER BY n.nspname, table_class.relname, index_class.relname",
            &[&MANAGED_SCHEMAS],
        )
        .await?;
    let policy_rows = client
        .query(
            "WITH deparse_context AS MATERIALIZED (
                 SELECT pg_catalog.set_config('search_path', 'pg_catalog', true)
             ), policy_roles(role_oid, role_label) AS (
                 SELECT r.oid, u.role_label
                   FROM unnest($2::text[], $3::text[]) AS u(role_name, role_label)
                   JOIN pg_catalog.pg_roles r ON r.rolname = u.role_name
             )
             SELECT n.nspname,
                    c.relname,
                    p.polname,
                    p.polcmd::text,
                    p.polpermissive,
                    p.polroles = ARRAY[0::oid],
                    COALESCE(pg_catalog.pg_get_expr(p.polqual, p.polrelid), ''),
                    COALESCE(pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid), ''),
                    CASE
                        WHEN p.polroles = ARRAY[0::oid] THEN ARRAY['public']::text[]
                        WHEN $6::boolean AND n.nspname = 'registry_data'
                             AND p.polroles = ARRAY[c.relowner] THEN ARRAY['owner']::text[]
                        WHEN p.polroles = ARRAY[runtime.oid] THEN ARRAY['runtime']::text[]
                        WHEN p.polroles = ARRAY[bbox.oid] THEN ARRAY['spatial_bbox']::text[]
                        ELSE ARRAY(
                            SELECT COALESCE(pr.role_label, 'other')
                              FROM unnest(p.polroles) AS pol(role_oid)
                              LEFT JOIN policy_roles pr ON pr.role_oid = pol.role_oid
                             ORDER BY 1
                        )
                    END
             FROM deparse_context
             CROSS JOIN pg_catalog.pg_policy p
             JOIN pg_catalog.pg_class c ON c.oid = p.polrelid
             JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
             LEFT JOIN pg_catalog.pg_roles runtime ON runtime.rolname = $4
             LEFT JOIN pg_catalog.pg_roles bbox ON bbox.rolname = $5
             WHERE n.nspname = ANY($1::text[])
             ORDER BY n.nspname, c.relname, p.polname",
            &[
                &MANAGED_SCHEMAS,
                &role_names,
                &role_labels,
                &runtime_role.as_str(),
                &spatial_bbox_role(runtime_role).as_str(),
                &owner_scoped,
            ],
        )
        .await?;
    let view_rows = client
        .query(
            "WITH deparse_context AS MATERIALIZED (
                 SELECT pg_catalog.set_config('search_path', 'pg_catalog', true)
             )
             SELECT n.nspname,
                    c.relname,
                    pg_catalog.pg_get_viewdef(c.oid, false),
                    COALESCE(array_to_string(c.reloptions, ','), '')
             FROM deparse_context
             CROSS JOIN pg_catalog.pg_class c
             JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = ANY($1::text[])
               AND c.relkind = 'v'
             ORDER BY n.nspname, c.relname",
            &[&MANAGED_SCHEMAS],
        )
        .await?;
    let function_rows = client
        .query(
            "WITH deparse_context AS MATERIALIZED (
                 SELECT pg_catalog.set_config('search_path', 'pg_catalog', true)
             )
             SELECT n.nspname,
                    p.proname,
                    pg_catalog.pg_get_function_identity_arguments(p.oid),
                    pg_catalog.format_type(p.prorettype, NULL),
                    p.provolatile::text,
                    p.prosecdef,
                    p.prokind::text,
                    pg_catalog.pg_get_functiondef(p.oid)
             FROM deparse_context
             CROSS JOIN pg_catalog.pg_proc p
             JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
             WHERE n.nspname = ANY($1::text[])
             ORDER BY n.nspname, p.proname, pg_catalog.pg_get_function_identity_arguments(p.oid)",
            &[&MANAGED_SCHEMAS],
        )
        .await?;
    let acl_rows =
        query_categorized_acl(client, runtime_role, &expected_catalog.policy_roles).await?;
    client
        .query_one(
            "SELECT pg_catalog.set_config('search_path', $1, true)",
            &[&prior_search_path],
        )
        .await?;
    let mut hasher = Sha256::new();
    // Runtime statements address table columns explicitly by name. ALTER TABLE
    // appends physical slots, whereas a fresh install uses compiler field order.
    // v6 hashes the same named table schema for both histories, including after
    // dropped-column gaps. View/sequence order and every other catalog input
    // remain covered. The versioned domain keeps a hash of physical column
    // order from ever matching this one.
    hasher.update(b"breg/catalog/v6/columns");
    // Both deployment-owned posture columns can be absent on a legacy
    // database. Validate their shape here and preserve the fingerprint of
    // the package's existing managed catalog in either case.
    let mut posture_columns = 0;
    let mut posture_checks = 0;
    let mut policy_layout_columns = 0;
    let mut policy_layout_checks = 0;
    for row in column_rows {
        if row.get::<_, &str>(0) == "registry_internal"
            && matches!(
                row.get::<_, &str>(1),
                "registry_state" | "registry_migrations"
            )
            && row.get::<_, &str>(7) == "posture"
        {
            if row.get::<_, &str>(8) != "text"
                || !row.get::<_, bool>(9)
                || row.get::<_, &str>(10) != "'production'::text"
            {
                return Err(PostgresKernelError::CatalogInvariant(
                    "the activation posture column has drifted",
                ));
            }
            posture_columns += 1;
            continue;
        }
        if row.get::<_, &str>(0) == "registry_internal"
            && matches!(
                row.get::<_, &str>(1),
                "registry_state" | "registry_migrations"
            )
            && row.get::<_, &str>(7) == "policy_layout"
        {
            if row.get::<_, &str>(8) != "text"
                || !row.get::<_, bool>(9)
                || row.get::<_, &str>(10) != "'legacy'::text"
            {
                return Err(PostgresKernelError::CatalogInvariant(
                    "the activation policy layout column has drifted",
                ));
            }
            policy_layout_columns += 1;
            continue;
        }
        for index in [0, 1, 2, 7, 8, 10, 11, 12] {
            hash_text(&mut hasher, &row.get::<_, String>(index));
        }
        for index in [3, 4, 5, 9] {
            hash_bool(&mut hasher, row.get(index));
        }
        if row.get::<_, &str>(2) != "r" {
            hasher.update(row.get::<_, i16>(6).to_be_bytes());
        }
    }
    hasher.update(b"breg/catalog/v4/constraints");
    for row in constraint_rows {
        let kind = row.get::<_, String>(3);
        if kind == "n" && !row.get::<_, bool>(5) {
            return Err(PostgresKernelError::CatalogInvariant(
                "a managed NOT NULL constraint is not validated; validate it before applying the package",
            ));
        }
        if row.get::<_, &str>(0) == "registry_internal"
            && matches!(
                (row.get::<_, &str>(1), row.get::<_, &str>(2)),
                ("registry_state", "registry_state_posture_closed")
                    | ("registry_migrations", "registry_migrations_posture_closed")
            )
        {
            if kind != "c"
                || !row.get::<_, bool>(5)
                || row.get::<_, &str>(4)
                    != "CHECK ((posture = ANY (ARRAY['development'::text, 'production'::text])))"
            {
                return Err(PostgresKernelError::CatalogInvariant(
                    "the activation posture constraint has drifted",
                ));
            }
            posture_checks += 1;
            continue;
        }
        if row.get::<_, &str>(0) == "registry_internal"
            && matches!(
                (row.get::<_, &str>(1), row.get::<_, &str>(2)),
                ("registry_state", "registry_state_policy_layout_closed")
                    | (
                        "registry_migrations",
                        "registry_migrations_policy_layout_closed"
                    )
            )
        {
            if kind != "c"
                || !row.get::<_, bool>(5)
                || row.get::<_, &str>(4)
                    != "CHECK ((policy_layout = ANY (ARRAY['legacy'::text, 'role-scoped'::text])))"
            {
                return Err(PostgresKernelError::CatalogInvariant(
                    "the activation policy layout constraint has drifted",
                ));
            }
            policy_layout_checks += 1;
            continue;
        }
        if !constraint_belongs_in_fingerprint(&kind) {
            continue;
        }
        for index in 0..5 {
            hash_text(&mut hasher, &row.get::<_, String>(index));
        }
    }
    if !matches!((posture_columns, posture_checks), (0, 0) | (2, 2)) {
        return Err(PostgresKernelError::CatalogInvariant(
            "the activation posture catalog is incomplete",
        ));
    }
    if !matches!(
        (policy_layout_columns, policy_layout_checks),
        (0, 0) | (2, 2)
    ) {
        return Err(PostgresKernelError::CatalogInvariant(
            "the activation policy layout catalog is incomplete",
        ));
    }
    hasher.update(b"breg/catalog/v3/indexes");
    for row in index_rows {
        let schema: String = row.get(0);
        let index_name: String = row.get(2);
        if accepted_prepared.contains(&format!("{schema}.{index_name}")) {
            continue;
        }
        for index in 0..4 {
            hash_text(&mut hasher, &row.get::<_, String>(index));
        }
    }
    let has_derived_roles = policy_rows.iter().any(|row| {
        let labels: Vec<String> = row.get(8);
        labels.iter().any(|label| label.contains(':'))
    });
    if expected_catalog.policy_layout == PolicyLayout::RoleScoped || has_derived_roles {
        hasher.update(b"breg/catalog/v4/policies");
        for row in policy_rows {
            for index in [0, 1, 2, 3, 6, 7] {
                hash_text(&mut hasher, &row.get::<_, String>(index));
            }
            hash_bool(&mut hasher, row.get(4));
            let labels: Vec<String> = row.get(8);
            hasher.update((labels.len() as u64).to_be_bytes());
            for label in labels {
                hash_text(&mut hasher, &label);
            }
        }
    } else {
        hasher.update(b"breg/catalog/v3/policies");
        for row in policy_rows {
            for index in [0, 1, 2, 3, 6, 7] {
                hash_text(&mut hasher, &row.get::<_, String>(index));
            }
            hash_bool(&mut hasher, row.get(4));
            hash_bool(&mut hasher, row.get(5));
        }
    }
    hasher.update(b"breg/catalog/v4/views");
    for row in view_rows {
        for index in 0..4 {
            hash_text(&mut hasher, &row.get::<_, String>(index));
        }
    }
    hasher.update(b"breg/catalog/v4/functions");
    for row in function_rows {
        for index in [0, 1, 2, 3, 4, 6, 7] {
            hash_text(&mut hasher, &row.get::<_, String>(index));
        }
        hash_bool(&mut hasher, row.get(5));
    }
    // The fingerprint leaves runtime and derived policy-role grants out of the
    // hash, so one package fingerprint holds across login names and across
    // single-role and split-role mode. Every grant is still compared exactly
    // with the closed catalog before a fingerprint is taken.
    hasher.update(b"breg/catalog/v6/acl");
    for row in acl_rows {
        let grantee = row.get::<_, &str>(2);
        if grantee == "runtime" || grantee.contains(':') {
            continue;
        }
        for index in 0..4 {
            hash_text(&mut hasher, &row.get::<_, String>(index));
        }
        hash_bool(&mut hasher, row.get(4));
    }
    let trigger_rows = client
        .query(
            "WITH deparse_context AS MATERIALIZED (
                 SELECT pg_catalog.set_config('search_path', 'pg_catalog', true)
             )
             SELECT n.nspname,
                    c.relname,
                    t.tgname,
                    pg_catalog.pg_get_triggerdef(t.oid)
             FROM deparse_context
             CROSS JOIN pg_catalog.pg_trigger t
             JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
             JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = ANY($1::text[])
               AND NOT t.tgisinternal
             ORDER BY n.nspname, c.relname, t.tgname",
            &[&MANAGED_SCHEMAS],
        )
        .await?;
    if !trigger_rows.is_empty() {
        hasher.update(b"breg/catalog/v1/triggers");
        for row in trigger_rows {
            for index in 0..4 {
                hash_text(&mut hasher, &row.get::<_, String>(index));
            }
        }
    }
    let digest = hasher.finalize();
    let mut fingerprint = String::with_capacity(7 + digest.len() * 2);
    fingerprint.push_str("sha256:");
    for byte in digest {
        write!(&mut fingerprint, "{byte:02x}").expect("writing to a String cannot fail");
    }
    Ok(fingerprint)
}

/// Every fact of the installed catalog a trial installation compares, as
/// `(part, object, state, role, grantor)`, in every schema but the ones of
/// PostgreSQL itself. `$1` keeps only the facts that define one table with its
/// indexes and owned sequences, and `$2` names the runtime role.
///
/// A null privilege list stands for the built-in default, so it is read as
/// that default: a `REVOKE` that takes nothing away changes no fact. Roles are
/// the ones this database uses, with every role they are a member of.
const CATALOG_ENTRIES_SQL: &str = r#"WITH RECURSIVE user_schema AS MATERIALIZED (
    SELECT n.oid, n.nspowner, n.nspacl
      FROM pg_catalog.pg_namespace n
     WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
), relation AS MATERIALIZED (
    SELECT c.*,
           sequence_of.refobjid AS owning_table,
           sequence_of.refobjsubid AS owning_column,
           COALESCE(x.indrelid, sequence_of.refobjid, c.oid) AS subject
      FROM pg_catalog.pg_class c
      JOIN user_schema n ON n.oid = c.relnamespace
      LEFT JOIN pg_catalog.pg_index x ON x.indexrelid = c.oid
      LEFT JOIN pg_catalog.pg_depend sequence_of
        ON c.relkind = 'S'
       AND sequence_of.classid = 'pg_catalog.pg_class'::regclass
       AND sequence_of.objid = c.oid
       AND sequence_of.refclassid = 'pg_catalog.pg_class'::regclass
       AND sequence_of.deptype IN ('a', 'i')
), this_database AS MATERIALIZED (
    SELECT d.oid, d.datdba, d.datacl
      FROM pg_catalog.pg_database d
     WHERE d.datname = pg_catalog.current_database()
), used_role(oid) AS (
    SELECT r.oid
      FROM pg_catalog.pg_roles r
     WHERE r.rolname::text IN (current_user::text, $2::text)
    UNION
    SELECT d.refobjid
      FROM pg_catalog.pg_shdepend d
      JOIN this_database
        ON this_database.oid = d.dbid
        OR (d.classid = 'pg_catalog.pg_database'::regclass AND this_database.oid = d.objid)
     WHERE d.refclassid = 'pg_catalog.pg_authid'::regclass
    UNION
    SELECT m.roleid
      FROM pg_catalog.pg_auth_members m
      JOIN used_role ON used_role.oid = m.member
), owned(subject, classid, objid, owner) AS (
    SELECT subject, 'pg_catalog.pg_class'::regclass::oid, oid, relowner
      FROM relation
     WHERE relkind NOT IN ('i', 'I')
    UNION ALL
    SELECT NULL, 'pg_catalog.pg_namespace'::regclass, oid, nspowner FROM user_schema
    UNION ALL
    SELECT NULL, 'pg_catalog.pg_database'::regclass, oid, datdba FROM this_database
    UNION ALL
    SELECT NULL, 'pg_catalog.pg_proc'::regclass, p.oid, p.proowner
      FROM pg_catalog.pg_proc p
      JOIN user_schema n ON n.oid = p.pronamespace
), granted(subject, classid, objid, objsubid, acl) AS (
    SELECT subject, 'pg_catalog.pg_class'::regclass::oid, oid, 0,
           COALESCE(relacl, pg_catalog.acldefault(
               CASE WHEN relkind = 'S' THEN 's' ELSE 'r' END::"char", relowner))
      FROM relation
     WHERE relkind NOT IN ('i', 'I', 'c')
    UNION ALL
    SELECT r.subject, 'pg_catalog.pg_class'::regclass, r.oid, a.attnum, a.attacl
      FROM relation r
      JOIN pg_catalog.pg_attribute a ON a.attrelid = r.oid AND a.attacl IS NOT NULL
    UNION ALL
    SELECT NULL, 'pg_catalog.pg_namespace'::regclass, oid, 0,
           COALESCE(nspacl, pg_catalog.acldefault('n', nspowner))
      FROM user_schema
    UNION ALL
    SELECT NULL, 'pg_catalog.pg_database'::regclass, oid, 0,
           COALESCE(datacl, pg_catalog.acldefault('d', datdba))
      FROM this_database
    UNION ALL
    SELECT NULL, 'pg_catalog.pg_proc'::regclass, p.oid, 0,
           COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))
      FROM pg_catalog.pg_proc p
      JOIN user_schema n ON n.oid = p.pronamespace
), entry(part, subject, classid, objid, objsubid, state, role, grantor) AS (
    SELECT 'relation', r.subject, 'pg_catalog.pg_class'::regclass::oid, r.oid, 0,
           pg_catalog.jsonb_build_array(
               r.relkind, r.relpersistence, r.relrowsecurity, r.relforcerowsecurity,
               r.relreplident, r.reloptions,
               (SELECT m.amname FROM pg_catalog.pg_am m WHERE m.oid = r.relam),
               pg_catalog.pg_get_expr(r.relpartbound, r.oid),
               ARRAY(SELECT i.inhparent::regclass::text
                       FROM pg_catalog.pg_inherits i
                      WHERE i.inhrelid = r.oid
                      ORDER BY i.inhseqno),
               r.owning_table::regclass, r.owning_column)::text,
           NULL::oid, NULL::oid
      FROM relation r
    UNION ALL
    SELECT 'column', r.subject, 'pg_catalog.pg_class'::regclass, r.oid, a.attnum,
           pg_catalog.jsonb_build_array(
               pg_catalog.format_type(a.atttypid, a.atttypmod), a.attnotnull,
               pg_catalog.pg_get_expr(d.adbin, d.adrelid), a.attidentity, a.attgenerated,
               a.attcollation::regcollation, a.attstorage, a.attcompression,
               -- PostgreSQL assigns pg_attver from a local WAL position.
               -- Keep it in snapshots of this database. Only a portable table
               -- definition must compare equal across installations.
               CASE WHEN $1::oid IS NULL THEN a.attoptions ELSE (
                   SELECT pg_catalog.array_agg(opt ORDER BY ord)
                     FROM pg_catalog.unnest(a.attoptions) WITH ORDINALITY AS opts(opt, ord)
                    WHERE opt !~ '^pg_attver=[0-9]+$'
               ) END)::text,
           NULL, NULL
      FROM relation r
      JOIN pg_catalog.pg_attribute a
        ON a.attrelid = r.oid AND a.attnum > 0 AND NOT a.attisdropped
      LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid = r.oid AND d.adnum = a.attnum
     WHERE r.relkind NOT IN ('i', 'I')
    UNION ALL
    SELECT 'constraint', r.subject, 'pg_catalog.pg_constraint'::regclass, x.oid, 0,
           pg_catalog.pg_get_constraintdef(x.oid, false), NULL, NULL
      FROM relation r
      JOIN pg_catalog.pg_constraint x ON x.conrelid = r.oid
    UNION ALL
    SELECT 'index', r.subject, 'pg_catalog.pg_class'::regclass, r.oid, 0,
           pg_catalog.jsonb_build_array(
               pg_catalog.pg_get_indexdef(r.oid, 0, false),
               x.indisvalid, x.indisready, x.indislive, x.indimmediate)::text,
           NULL, NULL
      FROM relation r
      JOIN pg_catalog.pg_index x ON x.indexrelid = r.oid
    UNION ALL
    SELECT 'trigger', CASE WHEN t.tgisinternal THEN NULL ELSE r.subject END,
           'pg_catalog.pg_trigger'::regclass, t.oid, 0,
           pg_catalog.jsonb_build_array(pg_catalog.pg_get_triggerdef(t.oid), t.tgenabled)::text,
           NULL, NULL
      FROM relation r
      JOIN pg_catalog.pg_trigger t ON t.tgrelid = r.oid
    UNION ALL
    SELECT 'policy', r.subject, 'pg_catalog.pg_policy'::regclass, p.oid, 0,
           pg_catalog.jsonb_build_array(
               p.polcmd, p.polpermissive, 0 = ANY(p.polroles),
               pg_catalog.pg_get_expr(p.polqual, p.polrelid),
               pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid))::text,
           NULL, NULL
      FROM relation r
      JOIN pg_catalog.pg_policy p ON p.polrelid = r.oid
    UNION ALL
    SELECT 'policy role', r.subject, 'pg_catalog.pg_policy'::regclass, p.oid, 0,
           NULL, policy_role.oid, NULL
      FROM relation r
      JOIN pg_catalog.pg_policy p ON p.polrelid = r.oid
     CROSS JOIN LATERAL pg_catalog.unnest(p.polroles) AS policy_role(oid)
     WHERE policy_role.oid <> 0
    UNION ALL
    SELECT 'rule', r.subject, 'pg_catalog.pg_rewrite'::regclass, w.oid, 0,
           pg_catalog.jsonb_build_array(pg_catalog.pg_get_ruledef(w.oid), w.ev_enabled)::text,
           NULL, NULL
      FROM relation r
      JOIN pg_catalog.pg_rewrite w ON w.ev_class = r.oid
    UNION ALL
    SELECT 'sequence settings', r.subject, 'pg_catalog.pg_class'::regclass, r.oid, 0,
           pg_catalog.jsonb_build_array(
               pg_catalog.format_type(s.seqtypid, NULL), s.seqstart, s.seqincrement,
               s.seqmin, s.seqmax, s.seqcache, s.seqcycle)::text,
           NULL, NULL
      FROM relation r
      JOIN pg_catalog.pg_sequence s ON s.seqrelid = r.oid
    UNION ALL
    SELECT 'owner', subject, classid, objid, 0, NULL, owner, NULL FROM owned
    UNION ALL
    SELECT 'grant', g.subject, g.classid, g.objid, g.objsubid,
           pg_catalog.concat(
               acl.privilege_type, CASE WHEN acl.is_grantable THEN ' with grant option' END),
           acl.grantee, acl.grantor
      FROM granted g
     CROSS JOIN LATERAL pg_catalog.aclexplode(g.acl) AS acl
    UNION ALL
    SELECT 'storage file', NULL, 'pg_catalog.pg_class'::regclass, r.oid, 0,
           pg_catalog.pg_relation_filenode(r.oid)::text, NULL, NULL
      FROM relation r
     WHERE pg_catalog.pg_relation_filenode(r.oid) IS NOT NULL
    UNION ALL
    SELECT 'function', NULL, 'pg_catalog.pg_proc'::regclass, p.oid, 0,
           (pg_catalog.to_jsonb(p) - ARRAY['oid', 'proowner', 'proacl'])::text, NULL, NULL
      FROM pg_catalog.pg_proc p
      JOIN user_schema n ON n.oid = p.pronamespace
    UNION ALL
    SELECT 'object', NULL, d.classid, d.objid, 0, NULL, NULL, NULL
      FROM pg_catalog.pg_depend d
      JOIN user_schema n
        ON d.refclassid = 'pg_catalog.pg_namespace'::regclass AND n.oid = d.refobjid
    UNION ALL
    SELECT 'comment', NULL, d.classoid, d.objoid, d.objsubid, d.description, NULL, NULL
      FROM pg_catalog.pg_description d
     WHERE d.objoid >= 16384
    UNION ALL
    SELECT 'default privileges', NULL, 'pg_catalog.pg_default_acl'::regclass, d.oid, 0,
           (SELECT pg_catalog.jsonb_agg(
                       pg_catalog.to_jsonb(acl)
                       ORDER BY acl.grantee, acl.grantor, acl.privilege_type)
              FROM pg_catalog.aclexplode(d.defaclacl) AS acl)::text,
           NULL, NULL
      FROM pg_catalog.pg_default_acl d
    UNION ALL
    SELECT 'extension', NULL, 'pg_catalog.pg_extension'::regclass, e.oid, 0,
           (pg_catalog.to_jsonb(e) - 'oid')::text, NULL, NULL
      FROM pg_catalog.pg_extension e
    UNION ALL
    SELECT 'role', NULL, 'pg_catalog.pg_authid'::regclass, r.oid, 0,
           (pg_catalog.to_jsonb(r) - ARRAY['rolpassword', 'rolconfig'])::text, NULL, NULL
      FROM pg_catalog.pg_roles r
      JOIN used_role ON used_role.oid = r.oid
    UNION ALL
    SELECT 'setting', NULL,
           CASE WHEN s.setrole = 0 THEN 'pg_catalog.pg_database'::regclass
                ELSE 'pg_catalog.pg_authid'::regclass END,
           CASE WHEN s.setrole = 0 THEN this_database.oid ELSE s.setrole END, 0,
           pg_catalog.to_jsonb(s)::text, NULL, NULL
      FROM pg_catalog.pg_db_role_setting s
      JOIN this_database ON s.setdatabase IN (0, this_database.oid)
     WHERE s.setrole = 0 OR s.setrole IN (SELECT oid FROM used_role)
    UNION ALL
    SELECT 'membership', NULL, 'pg_catalog.pg_auth_members'::regclass, m.oid, 0,
           (pg_catalog.to_jsonb(m) - 'oid')::text, NULL, NULL
      FROM pg_catalog.pg_auth_members m
     WHERE m.roleid IN (SELECT oid FROM used_role)
        OR m.member IN (SELECT oid FROM used_role)
)
SELECT entry.part,
       COALESCE(named.type || ' ' || named.identity,
                pg_catalog.concat_ws(' ', entry.classid::regclass, entry.objid)) AS object,
       COALESCE(entry.state, '') AS state,
       entry.role,
       entry.grantor
  FROM entry
 CROSS JOIN LATERAL pg_catalog.pg_identify_object(
            entry.classid, entry.objid, entry.objsubid) AS named
 WHERE $1::oid IS NULL OR entry.subject = $1"#;

/// One fact of the installed catalog.
#[derive(Eq, Ord, PartialEq, PartialOrd)]
struct CatalogEntry {
    part: String,
    object: String,
    state: String,
    /// The role an owner, a grant, or a policy names. Zero is `PUBLIC`. The id
    /// is kept because a label would not show that two roles changed places.
    role: Option<u32>,
    grantor: Option<u32>,
}

/// The installed catalog at one moment: the managed schema fingerprint, and
/// the facts it does not hold or cannot name.
pub(crate) struct CatalogSnapshot {
    fingerprint: String,
    entries: BTreeSet<CatalogEntry>,
}

/// One object that differs between two snapshots, and which part of it. It
/// carries no value of that part.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct CatalogDifference {
    pub(crate) part: String,
    pub(crate) object: String,
}

impl CatalogSnapshot {
    /// Names everything that was added, removed, or changed between the two.
    pub(crate) fn difference(&self, other: &Self) -> BTreeSet<CatalogDifference> {
        let mut differences: BTreeSet<_> = self
            .entries
            .symmetric_difference(&other.entries)
            .map(|entry| CatalogDifference {
                part: entry.part.clone(),
                object: entry.object.clone(),
            })
            .collect();
        if self.fingerprint != other.fingerprint {
            differences.insert(CatalogDifference {
                part: "fingerprint".to_owned(),
                object: "managed schemas".to_owned(),
            });
        }
        differences
    }
}

/// Reads the installed catalog inside the caller's transaction. Two snapshots
/// compare only when both were taken with the same arguments.
pub(crate) async fn snapshot(
    client: &impl GenericClient,
    runtime_role: &SqlIdentifier,
    expected_catalog: &ExpectedManagedCatalog,
    accepted_prepared: &BTreeSet<String>,
) -> Result<CatalogSnapshot> {
    Ok(CatalogSnapshot {
        fingerprint: fingerprint_catalog(client, runtime_role, expected_catalog, accepted_prepared)
            .await?,
        entries: catalog_entries(client, None, runtime_role).await?,
    })
}

/// Digests what defines one installed table: its columns, constraints,
/// indexes, triggers, policies, rules, row security flags, owned sequences,
/// and every grant. The migration role, which reads it, stands as the owner
/// and the runtime role as the runtime, so the digest is the same in every
/// database of one PostgreSQL major version. Any other owner or grantee is
/// refused. `None` means the table does not exist.
pub(crate) async fn table_definition(
    client: &impl GenericClient,
    table: &str,
    runtime_role: &SqlIdentifier,
) -> Result<Option<String>> {
    let row = client
        .query_one(
            "SELECT pg_catalog.to_regclass($1)::oid,
                    (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = current_user),
                    (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = $2)",
            &[&table, &runtime_role.as_str()],
        )
        .await?;
    let Some(table) = row.get::<_, Option<u32>>(0) else {
        return Ok(None);
    };
    let owner: u32 = row.get(1);
    let runtime: Option<u32> = row.get(2);
    let label = |role: Option<u32>| match role {
        None => Ok(""),
        Some(role) if role == owner => Ok("owner"),
        Some(role) if Some(role) == runtime => Ok("runtime"),
        Some(_) => Err(PostgresKernelError::CatalogInvariant(
            "a role other than the migration role and the runtime role owns an \
             engine table or holds a privilege on it",
        )),
    };
    // Labels replace the ids before the order is fixed, because two databases
    // give the same roles ids in another order.
    let mut facts = BTreeSet::new();
    for entry in catalog_entries(client, Some(table), runtime_role).await? {
        let (role, grantor) = (label(entry.role)?, label(entry.grantor)?);
        facts.insert([
            entry.part,
            entry.object,
            entry.state,
            role.to_owned(),
            grantor.to_owned(),
        ]);
    }
    let parts: Vec<&str> = facts.iter().flatten().map(String::as_str).collect();
    Ok(Some(sha256_reference("breg/table-definition/v1", &parts)))
}

async fn catalog_entries(
    client: &impl GenericClient,
    table: Option<u32>,
    runtime_role: &SqlIdentifier,
) -> Result<BTreeSet<CatalogEntry>> {
    // PostgreSQL leaves out the schema of a name the search path finds, so
    // every definition is written under the same path.
    let prior_search_path: String = client
        .query_one("SELECT pg_catalog.current_setting('search_path')", &[])
        .await?
        .get(0);
    let set_search_path = "SELECT pg_catalog.set_config('search_path', $1, true)";
    client.execute(set_search_path, &[&"pg_catalog"]).await?;
    let rows = client
        .query(CATALOG_ENTRIES_SQL, &[&table, &runtime_role.as_str()])
        .await?;
    client
        .execute(set_search_path, &[&prior_search_path])
        .await?;
    Ok(rows
        .into_iter()
        .map(|row| CatalogEntry {
            part: row.get(0),
            object: row.get(1),
            state: row.get(2),
            role: row.get(3),
            grantor: row.get(4),
        })
        .collect())
}

/// Names each text sorting order whose recorded version is not the one the
/// server sorts by now: the database default, and every collation an index of
/// a managed schema uses. Such an index can miss rows until it is rebuilt.
#[cfg_attr(
    not(any(feature = "tooling", all(test, feature = "postgres-test"))),
    expect(
        dead_code,
        reason = "only the tooling decides whether a plan needs a trial"
    )
)]
pub(crate) async fn outdated_text_sorting(client: &impl GenericClient) -> Result<Vec<String>> {
    Ok(client
        .query(
            "WITH managed_index AS (
                 SELECT x.indexrelid, x.indcollation
                   FROM pg_catalog.pg_index x
                   JOIN pg_catalog.pg_class c ON c.oid = x.indexrelid
                   JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                  WHERE n.nspname = ANY($1::text[])
             ), used_collation(oid) AS (
                 SELECT pg_catalog.unnest(indcollation) FROM managed_index
                 UNION
                 -- A collation inside an index expression or predicate, except
                 -- one PostgreSQL ships: it records no dependency on those.
                 SELECT d.refobjid
                   FROM pg_catalog.pg_depend d
                   JOIN managed_index ON managed_index.indexrelid = d.objid
                  WHERE d.classid = 'pg_catalog.pg_class'::regclass
                    AND d.refclassid = 'pg_catalog.pg_collation'::regclass
             )
             SELECT 'database default'
               FROM pg_catalog.pg_database d
              WHERE d.datname = pg_catalog.current_database()
                AND d.datcollversion IS DISTINCT FROM
                    pg_catalog.pg_database_collation_actual_version(d.oid)
             UNION ALL
             SELECT 'collation ' || pg_catalog.format('%I.%I', n.nspname, c.collname)
               FROM pg_catalog.pg_collation c
               JOIN pg_catalog.pg_namespace n ON n.oid = c.collnamespace
              WHERE c.oid IN (SELECT oid FROM used_collation)
                -- The default collation has the version of the database.
                AND c.collprovider <> 'd'
                AND c.collversion IS DISTINCT FROM
                    pg_catalog.pg_collation_actual_version(c.oid)
              ORDER BY 1",
            &[&MANAGED_SCHEMAS],
        )
        .await?
        .into_iter()
        .map(|row| row.get(0))
        .collect())
}

async fn current_role(client: &impl GenericClient) -> Result<SqlIdentifier> {
    let role: String = client.query_one("SELECT current_user", &[]).await?.get(0);
    SqlIdentifier::parse(&role)
}

fn hash_text(hasher: &mut Sha256, value: &str) {
    hasher.update((value.len() as u64).to_be_bytes());
    hasher.update(value.as_bytes());
}

fn hash_bool(hasher: &mut Sha256, value: bool) {
    hasher.update([u8::from(value)]);
}

fn constraint_belongs_in_fingerprint(kind: &str) -> bool {
    // PostgreSQL 18 exposes NOT NULL constraints through pg_constraint as
    // contype=n. Requiredness is already hashed from pg_attribute.attnotnull,
    // which PostgreSQL 17 and 18 both expose, so including the new catalog row
    // would count the same invariant twice and make one schema major-specific.
    kind != "n"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn not_null_is_fingerprinted_once_through_the_column_catalog() {
        assert!(!constraint_belongs_in_fingerprint("n"));
        for kind in ["c", "f", "p", "u", "x"] {
            assert!(
                constraint_belongs_in_fingerprint(kind),
                "constraint kind {kind} remains part of the fingerprint"
            );
        }
    }

    #[test]
    fn the_inventory_names_every_platform_delivery_object() {
        let inventoried: Vec<&str> = DELIVERY_TABLE_PRIVILEGES
            .iter()
            .map(|(name, _)| *name)
            .chain([DELIVERY_SEQUENCE])
            .collect();
        for object in
            registry_platform_hooks::delivery_schema::object_names(crate::hooks::DELIVERY_SCHEMA)
        {
            assert!(
                inventoried.contains(&object.as_str()),
                "the managed catalog does not inventory the delivery object {object}"
            );
        }
    }

    fn minimal_compiled_registry() -> CompiledRegistry {
        let project = crate::contract::parse_project_json(
            br#"{
              "apiVersion":"id.registrystack.org/formats/breg/project/v1",
              "kind":"BRegProject",
              "project":{"id":"catalog-hook-inventory","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
              "datasets":{"test-dataset": {}},
              "recordTypes":{"entry": {"primaryDataset":"test-dataset","route":"entries","mutationMode":"mutable",
                "fields":[{"id":"label","type":"string","maximumLength":64,"required":true,"classification":"internal"}]
              }},
              "accessProfiles":{"operator": {"default":true,"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{"records":[{"recordType":"entry","operations":["get"],"readableFields":["label"],"rowBoundaries":"unrestricted"}]}}}
            }"#,
        )
        .expect("minimal catalog fixture parses");
        crate::compiler::compile_project(&project, &[], crate::compiler::CompileProfile::Authoring)
            .expect("minimal catalog fixture compiles")
    }

    #[test]
    fn compiled_inventory_lists_hook_retention_function_with_runtime_execute() {
        let registry = minimal_compiled_registry();
        let catalog = ExpectedManagedCatalog::compiled(&registry);
        let expected_name = "registry_internal.prune_terminal_hook_deliveries(integer, integer)";
        let function = catalog
            .objects
            .iter()
            .find(|object| {
                object.kind == ManagedObjectKind::Function && object.name == expected_name
            })
            .unwrap_or_else(|| panic!("compiled catalog must inventory {expected_name}"));
        assert_eq!(function.owner, DdlObjectOwner::Migration);
        assert_eq!(
            function.runtime_privileges,
            BTreeSet::from(["EXECUTE".to_owned()])
        );
        assert!(function.spatial_bbox_privileges.is_empty());
        assert_eq!(function.row_security, None);
    }

    #[test]
    fn compiled_inventory_narrows_hook_delivery_table_acls_without_delete() {
        let registry = minimal_compiled_registry();
        let catalog = ExpectedManagedCatalog::compiled(&registry);
        for (table, expected_privileges) in [
            (
                "registry_internal.registry_outbox",
                &["INSERT", "SELECT"][..],
            ),
            (
                "registry_internal.registry_webhook_deliveries",
                &["INSERT", "SELECT"][..],
            ),
            (
                "registry_internal.registry_webhook_delivery_state",
                &["INSERT", "SELECT", "UPDATE"][..],
            ),
        ] {
            let object = catalog
                .objects
                .iter()
                .find(|object| object.kind == ManagedObjectKind::Table && object.name == table)
                .unwrap_or_else(|| panic!("compiled catalog must inventory {table}"));
            assert_eq!(object.owner, DdlObjectOwner::Migration);
            assert!(
                !object.runtime_privileges.contains("DELETE"),
                "{table} must not grant runtime DELETE"
            );
            let expected: BTreeSet<String> = expected_privileges
                .iter()
                .map(|privilege| (*privilege).to_owned())
                .collect();
            assert_eq!(
                object.runtime_privileges, expected,
                "{table} runtime table privileges must match narrowed hook ACL"
            );
            assert!(object.spatial_bbox_privileges.is_empty());
            assert_eq!(object.row_security, Some((false, false)));
        }
        let outbox_column_privileges: Vec<_> = catalog
            .column_privileges
            .iter()
            .filter(|grant| grant.table == "registry_internal.registry_outbox")
            .collect();
        assert_eq!(
            outbox_column_privileges,
            [&ManagedColumnPrivilege {
                table: "registry_internal.registry_outbox".to_owned(),
                column: "payload".to_owned(),
                grantee: "runtime".to_owned(),
                privilege: "UPDATE".to_owned(),
                grantable: false,
            }]
        );
    }

    #[test]
    fn v058_unreferenced_membership_source_has_no_runtime_select() {
        let registry = crate::generated_ddl::compile_membership_with_unreferenced_source();
        let historical_ddl = crate::generated_ddl::generate_ddl_with_locks(
            registry.entities(),
            registry.physical_names(),
            registry.actions(),
            &registry.access().mandate_checks,
            MembershipLocks::V058,
        );
        let historical =
            ExpectedManagedCatalog::from_ddl(&registry, &historical_ddl, MembershipLocks::V058)
                .v059_predecessor();
        let current = ExpectedManagedCatalog::compiled(&registry);

        let table_privileges = |catalog: &ExpectedManagedCatalog, entity_id: &str| {
            let name = format!(
                "registry_data.{}",
                registry.entities()[entity_id].physical_table
            );
            catalog
                .objects
                .iter()
                .find(|object| object.kind == ManagedObjectKind::Table && object.name == name)
                .unwrap_or_else(|| panic!("catalog must inventory {name}"))
                .runtime_privileges
                .clone()
        };
        let select_only = BTreeSet::from(["SELECT".to_owned()]);
        let empty = BTreeSet::new();

        assert_eq!(table_privileges(&historical, "membership"), select_only);
        assert_eq!(table_privileges(&historical, "reserve"), empty);
        assert_eq!(table_privileges(&current, "membership"), select_only);
        assert_eq!(table_privileges(&current, "reserve"), select_only);
    }

    /// The reach and lock helpers of a `within` boundary run as their caller,
    /// so exactly the policy roles that evaluate one read the closure table.
    #[test]
    fn closure_reads_and_within_helpers_go_to_the_roles_that_evaluate_them() {
        let project = crate::contract::parse_project_yaml(include_bytes!(
            "../../tests/fixtures/area-access.yaml"
        ))
        .expect("area access fixture parses");
        let registry = crate::compiler::compile_project(
            &project,
            &[],
            crate::compiler::CompileProfile::Authoring,
        )
        .expect("area access fixture compiles");
        let plan = policy_role_grants(&registry);
        let governed = BTreeSet::from([
            PolicyRoleKey::action("worker"),
            PolicyRoleKey::proposal("worker"),
        ]);
        // The worker's Record role answers an Action availability dry run, which
        // tests the Action's own boundary.
        let mut evaluating = governed.clone();
        evaluating.insert(PolicyRoleKey::record("reader"));
        evaluating.insert(PolicyRoleKey::record("worker"));

        let closure = format!(
            "registry_derived.{}",
            crate::hierarchy::closure_table_name("unit")
        );
        let readers = &plan.tables[&closure];
        assert_eq!(
            readers.keys().cloned().collect::<BTreeSet<_>>(),
            evaluating,
            "only these roles walk the hierarchy"
        );
        for privileges in readers.values() {
            assert_eq!(privileges, &BTreeSet::from(["SELECT".to_owned()]));
        }
        let compiled = ExpectedManagedCatalog::compiled(&registry);
        let inventoried = compiled
            .objects
            .iter()
            .find(|object| object.name == closure)
            .expect("closure table is inventoried");
        assert!(
            inventoried.runtime_privileges.is_empty(),
            "the runtime login reads no closure row without a policy role"
        );

        let holders = |prefix: &str, arguments: &str| -> BTreeSet<PolicyRoleKey> {
            plan.functions
                .iter()
                .filter(|(signature, _)| {
                    signature.starts_with(&format!("registry_context.{prefix}"))
                        && signature.ends_with(arguments)
                })
                .flat_map(|(_, roles)| roles.iter().cloned())
                .collect()
        };
        assert_eq!(holders("within_", "()"), evaluating);
        assert_eq!(holders("within_lock_", "(uuid)"), governed);
        assert!(
            holders("breg_h_", ")").is_empty(),
            "no request role calls a hierarchy maintenance function"
        );
    }

    #[test]
    fn v060_predecessor_inventory_differs_only_by_the_prepared_indexes_ledger() {
        let compiled = ExpectedManagedCatalog::compiled(&minimal_compiled_registry());
        let predecessor = compiled.clone().v060_predecessor();
        assert_eq!(
            compiled
                .objects
                .difference(&predecessor.objects)
                .map(|object| object.name.as_str())
                .collect::<Vec<_>>(),
            [crate::postgres::prepared_indexes::PREPARED_INDEXES_TABLE]
        );
        assert!(predecessor.objects.is_subset(&compiled.objects));
        assert_eq!(predecessor.column_privileges, compiled.column_privileges);
        assert_eq!(predecessor.policies, compiled.policies);
    }

    #[test]
    fn legacy_policy_layout_restores_ungrouped_proposal_policy_names() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/breg/examples/minimal/registry.yaml");
        let bytes = std::fs::read(&path).expect("minimal example registry.yaml reads");
        let project = crate::contract::parse_project_yaml(&bytes)
            .expect("minimal example registry.yaml parses");
        let registry = crate::compiler::compile_project(
            &project,
            &[],
            crate::compiler::CompileProfile::Authoring,
        )
        .expect("minimal example compiles");
        let compiled = ExpectedManagedCatalog::compiled(&registry);
        let legacy = compiled.clone().legacy_policy_layout(&registry);
        assert_eq!(compiled.policy_layout, PolicyLayout::RoleScoped);
        assert_eq!(legacy.policy_layout, PolicyLayout::Legacy);
        assert!(legacy.policy_roles.is_empty());

        let expected_legacy_proposal: BTreeSet<String> = registry
            .entities()
            .values()
            .flat_map(|entity| {
                crate::generated_ddl::legacy_proposal_policies(entity, registry.actions())
            })
            .map(|policy| policy.name)
            .collect();
        let actual_legacy_proposal: BTreeSet<String> = legacy
            .policies
            .iter()
            .filter(|policy| policy.name.starts_with("registry_proposal_"))
            .map(|policy| policy.name.clone())
            .collect();
        let compiled_proposal: BTreeSet<String> = compiled
            .policies
            .iter()
            .filter(|policy| policy.name.starts_with("registry_proposal_"))
            .map(|policy| policy.name.clone())
            .collect();
        assert!(!expected_legacy_proposal.is_empty());
        assert_eq!(actual_legacy_proposal, expected_legacy_proposal);
        assert_ne!(compiled_proposal, actual_legacy_proposal);
    }

    #[test]
    fn legacy_policy_layout_keeps_path_policies_public_on_spatial_bbox_tables() {
        let project = crate::contract::parse_project_json(
            br#"{
              "apiVersion":"id.registrystack.org/formats/breg/project/v1",
              "kind":"BRegProject",
              "project":{"id":"catalog-bbox-path","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
              "datasets":{"geo": {}},
              "recordTypes":{
                "site": {
                  "primaryDataset":"geo",
                  "route":"sites",
                  "mutationMode":"mutable",
                  "readPaths":[{"id":"links","through":"site-link","to":"target","route":"targets"}],
                  "fields":[
                    {"id":"label","type":"string","maximumLength":64,"required":true,"classification":"internal"},
                    {"id":"location","type":"crs84-point","precision":6,"required":true,"classification":"internal"}
                  ],
                  "geojson":{"geometryField":"location"}
                },
                "target": {
                  "primaryDataset":"geo",
                  "route":"targets",
                  "mutationMode":"create-only",
                  "fields":[{"id":"label","type":"string","maximumLength":64,"required":true,"classification":"internal"}]
                },
                "site-link": {
                  "primaryDataset":"geo",
                  "route":"site-links",
                  "mutationMode":"create-only",
                  "fields":[
                    {"id":"site","type":"reference","target":"site","required":true,"classification":"internal"},
                    {"id":"target","type":"reference","target":"target","required":true,"classification":"internal"}
                  ]
                }
              },
              "accessProfiles":{
                "reader": {
                  "default":true,
                  "principalClaim":"principal",
                  "requiredScopes":"unrestricted",
                  "permissions":{
                    "records":[
                      {
                        "recordType":"site",
                        "operations":["get","list"],
                        "readableFields":["label","location"],
                        "readPaths":[{"path":"links","readableFields":["label"]}],
                        "spatialQueries":{"bbox":{"maximumLongitudeSpanDegrees":0.25,"maximumLatitudeSpanDegrees":1.5}},
                        "rowBoundaries":"unrestricted"
                      },
                      {"recordType":"target","operations":["get","list"],"readableFields":["label"],"rowBoundaries":"unrestricted"},
                      {"recordType":"site-link","operations":["get","list"],"readableFields":["site","target"],"rowBoundaries":"unrestricted"}
                    ]
                  }
                }
              }
            }"#,
        )
        .expect("bbox path fixture parses");
        let registry = crate::compiler::compile_project(
            &project,
            &[],
            crate::compiler::CompileProfile::Authoring,
        )
        .expect("bbox path fixture compiles");
        let site_table = format!(
            "registry_data.{}",
            registry.entities()["site"].physical_table
        );
        let legacy = ExpectedManagedCatalog::compiled(&registry).legacy_policy_layout(&registry);
        let candidate_view = format!(
            "registry_context.{}",
            crate::physical_names::spatial_candidate_view_name("site")
        );
        let login_reads = |catalog: &ExpectedManagedCatalog| {
            catalog
                .objects
                .iter()
                .find(|object| object.name == candidate_view)
                .expect("candidate view is inventoried")
                .runtime_privileges
                .contains("SELECT")
        };
        assert!(login_reads(&legacy));
        assert!(!login_reads(&ExpectedManagedCatalog::compiled(&registry)));
        let site_path_policies: Vec<_> = legacy
            .policies
            .iter()
            .filter(|policy| {
                policy.table == site_table && policy.name.starts_with("registry_path_rls_")
            })
            .collect();
        assert!(!site_path_policies.is_empty());
        for policy in site_path_policies {
            assert_eq!(policy.role, ManagedPolicyRole::Public, "{}", policy.name);
        }
        let site_record_policies: Vec<_> = legacy
            .policies
            .iter()
            .filter(|policy| policy.table == site_table && policy.name.starts_with("registry_rls_"))
            .collect();
        assert!(!site_record_policies.is_empty());
        for policy in site_record_policies {
            assert_eq!(policy.role, ManagedPolicyRole::Runtime, "{}", policy.name);
        }
    }

    #[test]
    fn v059_predecessor_inventory_differs_only_by_hook_function_and_delivery_deletes() {
        let registry = minimal_compiled_registry();
        let compiled = ExpectedManagedCatalog::compiled(&registry);
        let predecessor = compiled.clone().v059_predecessor();
        assert_ne!(predecessor, compiled);
        assert!(
            !compiled.column_privileges.is_empty(),
            "minimal compiled catalog must cover column privileges"
        );
        assert!(
            !compiled.policies.is_empty(),
            "minimal compiled catalog must cover row-level policies"
        );

        let hook_function_name =
            "registry_internal.prune_terminal_hook_deliveries(integer, integer)";
        let delivery_tables = BTreeSet::from([
            "registry_internal.registry_outbox",
            "registry_internal.registry_webhook_deliveries",
            "registry_internal.registry_webhook_delivery_state",
        ]);

        // Every column privilege and row-level policy remains identical across
        // the whole catalog.
        assert_eq!(predecessor.column_privileges, compiled.column_privileges);
        assert_eq!(predecessor.policies, compiled.policies);

        // Derive the exact v0.59 catalog from compiled(): drop only the hook
        // retention function and the prepared-indexes ledger, and restore
        // runtime DELETE only on the three delivery tables, keeping every other
        // object, owner, ACL, spatial privilege set, and row-security setting
        // identical.
        let prepared_indexes_table = crate::postgres::prepared_indexes::PREPARED_INDEXES_TABLE;
        let mut removed_functions = 0usize;
        let mut removed_prepared_table = 0usize;
        let mut restored_tables = BTreeSet::new();
        let mut expected_objects = BTreeSet::new();
        for object in &compiled.objects {
            if object.kind == ManagedObjectKind::Function && object.name == hook_function_name {
                removed_functions += 1;
                continue;
            }
            if object.kind == ManagedObjectKind::Table && object.name == prepared_indexes_table {
                removed_prepared_table += 1;
                continue;
            }
            let mut expected = object.clone();
            if expected.kind == ManagedObjectKind::Table
                && delivery_tables.contains(expected.name.as_str())
            {
                assert!(
                    expected.runtime_privileges.insert("DELETE".to_owned()),
                    "compiled inventory must not already grant runtime DELETE on {}",
                    expected.name
                );
                restored_tables.insert(expected.name.clone());
            }
            expected_objects.insert(expected);
        }
        assert_eq!(
            removed_functions, 1,
            "compiled inventory must list the hook retention function once"
        );
        assert_eq!(
            removed_prepared_table, 1,
            "compiled inventory must list the prepared-indexes ledger once"
        );
        let expected_tables: BTreeSet<String> = delivery_tables
            .iter()
            .map(|name| (*name).to_owned())
            .collect();
        assert_eq!(
            restored_tables, expected_tables,
            "compiled inventory must list all three hook delivery tables"
        );

        let expected_predecessor = ExpectedManagedCatalog {
            objects: expected_objects,
            column_privileges: compiled.column_privileges.clone(),
            policies: compiled.policies.clone(),
            triggers: compiled.triggers.clone(),
            membership_locks: MembershipLocks::Current,
            declared_indexes: compiled.declared_indexes.clone(),
            policy_layout: compiled.policy_layout,
            policy_roles: compiled.policy_roles.clone(),
            sealed_without_continuations: false,
        };
        assert_eq!(predecessor, expected_predecessor);

        assert_eq!(predecessor.objects.len() + 2, compiled.objects.len());
        assert!(
            !predecessor.objects.iter().any(|object| {
                object.kind == ManagedObjectKind::Function && object.name == hook_function_name
            }),
            "v0.59 predecessor inventory must omit {hook_function_name}"
        );
        assert!(
            !predecessor.objects.iter().any(|object| {
                object.kind == ManagedObjectKind::Table && object.name == prepared_indexes_table
            }),
            "v0.59 predecessor inventory must omit {prepared_indexes_table}"
        );
        for (table, expected_privileges) in [
            (
                "registry_internal.registry_outbox",
                &["DELETE", "INSERT", "SELECT"][..],
            ),
            (
                "registry_internal.registry_webhook_deliveries",
                &["DELETE", "INSERT", "SELECT"][..],
            ),
            (
                "registry_internal.registry_webhook_delivery_state",
                &["DELETE", "INSERT", "SELECT", "UPDATE"][..],
            ),
        ] {
            let object = predecessor
                .objects
                .iter()
                .find(|object| object.kind == ManagedObjectKind::Table && object.name == table)
                .unwrap_or_else(|| panic!("v0.59 predecessor inventory must include {table}"));
            let expected: BTreeSet<String> = expected_privileges
                .iter()
                .map(|privilege| (*privilege).to_owned())
                .collect();
            assert_eq!(object.owner, DdlObjectOwner::Migration);
            assert_eq!(object.runtime_privileges, expected);
            assert!(object.spatial_bbox_privileges.is_empty());
            assert_eq!(object.row_security, Some((false, false)));
        }
    }

    #[cfg(feature = "postgres-test")]
    mod snapshots {
        use tokio::task::JoinHandle;
        use tokio_postgres::Client;

        use super::super::*;
        use crate::postgres::{
            install_compiled_schema, posture_test_support::TestDatabase, SqlIdentifier,
        };

        /// An engine table that nothing else in the catalog depends on.
        const ENGINE_TABLE: &str = "registry_internal.registry_subject_access_log";

        /// The minimal registry, installed for its own migration and runtime
        /// roles.
        struct Installed {
            database: TestDatabase,
            migration: Client,
            migration_task: JoinHandle<()>,
            catalog: ExpectedManagedCatalog,
            /// The table of the one Record type.
            records: String,
            /// The column of its one text field.
            label: String,
        }

        impl Installed {
            async fn create() -> Self {
                let database = TestDatabase::create(1).await;
                let (migration, migration_task) = database.connect_migration().await;
                let registry = super::minimal_compiled_registry();
                let entry = &registry.entities()["entry"];
                database.provision_policy_roles(&registry).await;
                install_compiled_schema(&migration, &registry, &database.runtime_role)
                    .await
                    .expect("the migration role installs the compiled schema");
                Self {
                    database,
                    migration,
                    migration_task,
                    catalog: ExpectedManagedCatalog::compiled(&registry),
                    records: format!("registry_data.{}", entry.physical_table),
                    label: entry.fields["label"].physical_name.clone(),
                }
            }

            /// Read by the migration role inside a transaction, as a trial
            /// installation reads it.
            async fn snapshot(&self) -> CatalogSnapshot {
                self.migration.batch_execute("BEGIN").await.unwrap();
                let taken = snapshot(
                    &self.migration,
                    &self.database.runtime_role,
                    &self.catalog,
                    &BTreeSet::new(),
                )
                .await
                .expect("the migration role reads the installed catalog");
                self.migration.batch_execute("ROLLBACK").await.unwrap();
                taken
            }

            async fn definition(&self, runtime_role: &SqlIdentifier) -> Result<Option<String>> {
                self.migration.batch_execute("BEGIN").await.unwrap();
                let measured = table_definition(&self.migration, ENGINE_TABLE, runtime_role).await;
                self.migration.batch_execute("ROLLBACK").await.unwrap();
                measured
            }

            async fn administer(&self, statements: &str) {
                self.database
                    .admin
                    .batch_execute(statements)
                    .await
                    .unwrap_or_else(|error| panic!("{statements}: {error:?}"));
            }

            async fn database_name(&self) -> String {
                self.database
                    .admin
                    .query_one("SELECT pg_catalog.quote_ident(current_database())", &[])
                    .await
                    .unwrap()
                    .get(0)
            }

            /// The differences the administrator's statements make. The
            /// fingerprint is one of them only when it changed too.
            async fn changed_by(&self, statements: &str) -> Vec<(String, String)> {
                let before = self.snapshot().await;
                self.administer(statements).await;
                before
                    .difference(&self.snapshot().await)
                    .into_iter()
                    .map(|difference| (difference.part, difference.object))
                    .collect()
            }

            async fn assert_changes(&self, statements: &str, expected: &[(&str, &str)]) {
                let expected: Vec<(String, String)> = expected
                    .iter()
                    .map(|(part, object)| ((*part).to_owned(), (*object).to_owned()))
                    .collect();
                assert_eq!(self.changed_by(statements).await, expected, "{statements}");
            }

            async fn cleanup(self) {
                self.migration_task.abort();
                self.database.cleanup().await;
            }
        }

        #[tokio::test]
        async fn a_snapshot_names_a_grant_that_changed_role_column_option_or_grantor() {
            let installed = Installed::create().await;
            let records = installed.records.clone();
            let label = installed.label.clone();
            let table = format!("table {records}");
            let policy = format!("policy keep on {records}");
            let runtime = installed.database.runtime_role.as_str().to_owned();
            let intruder = installed.database.intruder_role.as_str().to_owned();

            // The package names neither role, so the fingerprint gives both
            // the same label and does not see them change places.
            installed
                .administer(&format!(
                    "GRANT SELECT ON {records} TO \"{intruder}\";
                     GRANT INSERT ON {records} TO pg_monitor;
                     CREATE POLICY keep ON {records} TO \"{intruder}\" USING (true);"
                ))
                .await;
            installed
                .assert_changes(
                    &format!(
                        "REVOKE SELECT ON {records} FROM \"{intruder}\";
                         REVOKE INSERT ON {records} FROM pg_monitor;
                         GRANT INSERT ON {records} TO \"{intruder}\";
                         GRANT SELECT ON {records} TO pg_monitor;"
                    ),
                    &[("grant", &table)],
                )
                .await;
            installed
                .assert_changes(
                    &format!("ALTER POLICY keep ON {records} TO pg_monitor"),
                    &[("policy role", &policy)],
                )
                .await;
            installed
                .assert_changes(
                    &format!("GRANT REFERENCES ({label}) ON {records} TO \"{intruder}\""),
                    &[("grant", &format!("table column {records}.{label}"))],
                )
                .await;
            // The fingerprint leaves every grant to the runtime role out.
            installed
                .assert_changes(
                    &format!("GRANT SELECT ON {records} TO \"{runtime}\" WITH GRANT OPTION"),
                    &[("grant", &table)],
                )
                .await;
            // The other role has the privilege already. Only who granted it
            // is another.
            installed
                .administer(&format!("GRANT SELECT ON {records} TO \"{intruder}\""))
                .await;
            installed
                .assert_changes(
                    &format!(
                        "SET ROLE \"{runtime}\";
                         GRANT SELECT ON {records} TO \"{intruder}\";
                         RESET ROLE;"
                    ),
                    &[("fingerprint", "managed schemas"), ("grant", &table)],
                )
                .await;
            installed.cleanup().await;
        }

        #[tokio::test]
        async fn a_snapshot_names_a_changed_grant_or_owner_on_every_kind_of_object() {
            let installed = Installed::create().await;
            let runtime = installed.database.runtime_role.as_str().to_owned();
            let intruder = installed.database.intruder_role.as_str().to_owned();
            let migration = installed.database.migration_role.as_str().to_owned();
            let database = installed.database_name().await;
            let records = &installed.records;
            // The database already uses the role, so it is no new role below.
            installed
                .administer(&format!("GRANT SELECT ON {records} TO \"{intruder}\""))
                .await;
            // The kind and name each `ALTER ... OWNER TO` takes are the ones
            // the difference names.
            for (privilege, kind, name) in [
                ("TRUNCATE", "table", records.as_str()),
                ("INSERT", "view", "registry_source.entry"),
                (
                    "UPDATE",
                    "sequence",
                    "registry_internal.registry_outbox_outbox_id_seq",
                ),
                (
                    "EXECUTE",
                    "function",
                    "registry_internal.expire_subject_access_log()",
                ),
                ("CREATE", "schema", "registry_data"),
                ("CREATE", "schema", "public"),
                ("TEMPORARY", "database", database.as_str()),
            ] {
                let object = format!("{kind} {name}");
                let on = match kind {
                    "view" => format!("TABLE {name}"),
                    _ => format!("{} {name}", kind.to_uppercase()),
                };
                let granted = installed
                    .changed_by(&format!("GRANT {privilege} ON {on} TO \"{intruder}\""))
                    .await;
                assert!(
                    granted.contains(&("grant".to_owned(), object.clone())),
                    "{object}: {granted:?}"
                );
                assert!(
                    granted
                        .iter()
                        .all(|(part, named)| part == "fingerprint" || *named == object),
                    "{object}: {granted:?}"
                );
                // A sequence has the owner of the table that owns it.
                if kind == "sequence" {
                    continue;
                }
                let owned = installed
                    .changed_by(&format!("ALTER {kind} {name} OWNER TO \"{intruder}\""))
                    .await;
                assert!(
                    owned.contains(&("owner".to_owned(), object.clone())),
                    "{object}: {owned:?}"
                );
            }

            let defaults =
                format!("default acl for role {migration} in schema registry_internal on tables");
            installed
                .assert_changes(
                    &format!(
                        "ALTER DEFAULT PRIVILEGES FOR ROLE \"{migration}\"
                             IN SCHEMA registry_internal
                             GRANT SELECT ON TABLES TO \"{intruder}\""
                    ),
                    &[("default privileges", &defaults), ("object", &defaults)],
                )
                .await;
            installed
                .assert_changes(
                    &format!(
                        "ALTER DEFAULT PRIVILEGES FOR ROLE \"{migration}\"
                             IN SCHEMA registry_internal
                             GRANT INSERT ON TABLES TO \"{runtime}\""
                    ),
                    &[("default privileges", &defaults)],
                )
                .await;
            installed.cleanup().await;
        }

        #[tokio::test]
        async fn a_revoke_that_takes_nothing_away_is_no_difference() {
            let installed = Installed::create().await;
            let runtime = installed.database.runtime_role.as_str().to_owned();
            installed
                .administer(
                    "CREATE TABLE public.plain (id integer);
                     CREATE SEQUENCE public.plain_ids;
                     CREATE FUNCTION public.plain_one() RETURNS integer LANGUAGE sql AS 'SELECT 1';
                     CREATE SCHEMA plain;",
                )
                .await;
            let written = "SELECT count(*) FROM (
                     SELECT relacl FROM pg_catalog.pg_class
                      WHERE oid IN ('public.plain'::regclass, 'public.plain_ids'::regclass)
                     UNION ALL SELECT proacl FROM pg_catalog.pg_proc
                      WHERE oid = 'public.plain_one'::regproc
                     UNION ALL SELECT nspacl FROM pg_catalog.pg_namespace WHERE nspname = 'plain'
                 ) AS lists(acl) WHERE acl IS NOT NULL";
            let admin = &installed.database.admin;
            assert_eq!(
                admin
                    .query_one(written, &[])
                    .await
                    .unwrap()
                    .get::<_, i64>(0),
                0
            );
            installed
                .assert_changes(
                    &format!(
                        "REVOKE ALL ON public.plain FROM \"{runtime}\";
                         REVOKE ALL ON SEQUENCE public.plain_ids FROM \"{runtime}\";
                         REVOKE ALL ON FUNCTION public.plain_one() FROM \"{runtime}\";
                         REVOKE ALL ON SCHEMA plain FROM \"{runtime}\";"
                    ),
                    &[],
                )
                .await;
            // PostgreSQL wrote each default list out, and the snapshot reads
            // the two forms as one.
            assert_eq!(
                admin
                    .query_one(written, &[])
                    .await
                    .unwrap()
                    .get::<_, i64>(0),
                4
            );
            installed
                .assert_changes(
                    "REVOKE EXECUTE ON FUNCTION public.plain_one() FROM PUBLIC",
                    &[("grant", "function public.plain_one()")],
                )
                .await;
            installed.cleanup().await;
        }

        #[tokio::test]
        async fn a_snapshot_names_changed_roles_settings_and_memberships() {
            let installed = Installed::create().await;
            let runtime = installed.database.runtime_role.as_str().to_owned();
            let intruder = installed.database.intruder_role.as_str().to_owned();
            let role = format!("role {runtime}");
            let membership =
                format!("role membership membership of role {runtime} in role {intruder}");
            installed
                .assert_changes(
                    &format!("GRANT \"{intruder}\" TO \"{runtime}\""),
                    &[
                        ("membership", &membership),
                        ("role", &format!("role {intruder}")),
                    ],
                )
                .await;
            installed
                .assert_changes(
                    &format!("GRANT \"{intruder}\" TO \"{runtime}\" WITH ADMIN OPTION"),
                    &[("membership", &membership)],
                )
                .await;
            // A role counts once this database names it, and once a role that
            // counts is a member of it.
            let stranger = format!("{runtime}_stranger");
            let database = installed.database_name().await;
            installed
                .assert_changes(&format!("CREATE ROLE \"{stranger}\""), &[])
                .await;
            installed
                .assert_changes(
                    &format!("GRANT \"{stranger}\" TO \"{intruder}\""),
                    &[
                        (
                            "membership",
                            &format!(
                                "role membership membership of role {intruder} in role {stranger}"
                            ),
                        ),
                        ("role", &format!("role {stranger}")),
                    ],
                )
                .await;
            installed
                .administer(&format!(
                    "REVOKE \"{stranger}\" FROM \"{intruder}\";
                     GRANT CONNECT ON DATABASE {database} TO \"{stranger}\";"
                ))
                .await;
            installed
                .assert_changes(
                    &format!("ALTER ROLE \"{stranger}\" CREATEDB"),
                    &[("role", &format!("role {stranger}"))],
                )
                .await;
            installed
                .administer(&format!(
                    "REVOKE CONNECT ON DATABASE {database} FROM \"{stranger}\";
                     DROP ROLE \"{stranger}\";"
                ))
                .await;
            installed
                .assert_changes(
                    &format!("ALTER ROLE \"{runtime}\" BYPASSRLS"),
                    &[("role", &role)],
                )
                .await;
            installed
                .assert_changes(
                    &format!("ALTER ROLE \"{runtime}\" SET row_security = off"),
                    &[("setting", &role)],
                )
                .await;
            installed
                .assert_changes(
                    &format!("ALTER DATABASE {database} SET row_security = off"),
                    &[("setting", &format!("database {database}"))],
                )
                .await;
            installed.cleanup().await;
        }

        #[tokio::test]
        async fn a_snapshot_names_objects_outside_the_managed_schemas() {
            let installed = Installed::create().await;
            installed
                .assert_changes(
                    "CREATE TABLE public.extra (id integer)",
                    &[
                        ("column", "table column public.extra.id"),
                        ("grant", "table public.extra"),
                        ("object", "table public.extra"),
                        ("owner", "table public.extra"),
                        ("relation", "table public.extra"),
                        ("storage file", "table public.extra"),
                    ],
                )
                .await;
            installed
                .assert_changes(
                    "ALTER TABLE public.extra ENABLE ROW LEVEL SECURITY",
                    &[("relation", "table public.extra")],
                )
                .await;
            installed
                .assert_changes(
                    "CREATE FUNCTION public.extra_one() RETURNS integer LANGUAGE sql AS 'SELECT 1'",
                    &[
                        ("function", "function public.extra_one()"),
                        ("grant", "function public.extra_one()"),
                        ("object", "function public.extra_one()"),
                        ("owner", "function public.extra_one()"),
                    ],
                )
                .await;
            installed
                .assert_changes(
                    "ALTER FUNCTION public.extra_one() SECURITY DEFINER",
                    &[("function", "function public.extra_one()")],
                )
                .await;
            installed
                .assert_changes(
                    "CREATE TYPE public.extra_kind AS ENUM ('one')",
                    &[("object", "type public.extra_kind")],
                )
                .await;
            installed
                .assert_changes(
                    "CREATE SCHEMA extra",
                    &[("grant", "schema extra"), ("owner", "schema extra")],
                )
                .await;
            installed.cleanup().await;
        }

        #[tokio::test]
        async fn a_snapshot_names_what_the_fingerprint_does_not_hold() {
            let installed = Installed::create().await;
            let records = installed.records.clone();
            let table = format!("table {records}");
            installed
                .administer(&format!(
                    "CREATE FUNCTION public.keep() RETURNS trigger LANGUAGE plpgsql
                         AS 'BEGIN RETURN NEW; END';
                     CREATE TRIGGER keep BEFORE UPDATE ON {records}
                         FOR EACH ROW EXECUTE FUNCTION public.keep();"
                ))
                .await;
            installed
                .assert_changes(
                    &format!("ALTER TABLE {records} DISABLE TRIGGER keep"),
                    &[("trigger", &format!("trigger keep on {records}"))],
                )
                .await;
            let policy: String = installed
                .database
                .admin
                .query_one(
                    "SELECT pg_catalog.quote_ident(polname) FROM pg_catalog.pg_policy
                      WHERE polrelid = pg_catalog.to_regclass($1) ORDER BY 1 LIMIT 1",
                    &[&records],
                )
                .await
                .expect("the Record table has a row policy")
                .get(0);
            installed
                .assert_changes(
                    &format!("COMMENT ON POLICY {policy} ON {records} IS 'another marker'"),
                    &[("comment", &format!("policy {policy} on {records}"))],
                )
                .await;
            let outbox = "sequence registry_internal.registry_outbox_outbox_id_seq";
            let step = installed
                .changed_by(
                    "ALTER SEQUENCE registry_internal.registry_outbox_outbox_id_seq INCREMENT BY 2",
                )
                .await;
            assert!(
                step.contains(&("sequence settings".to_owned(), outbox.to_owned())),
                "{step:?}"
            );
            assert!(step.iter().all(|(_, object)| object == outbox), "{step:?}");
            installed
                .assert_changes(
                    "UPDATE pg_catalog.pg_extension SET extversion = 'other'
                      WHERE extname = 'plpgsql'",
                    &[("extension", "extension plpgsql")],
                )
                .await;
            let emptied = installed.changed_by(&format!("TRUNCATE {records}")).await;
            assert!(
                emptied.contains(&("storage file".to_owned(), table.clone())),
                "{emptied:?}"
            );
            assert!(
                emptied.iter().all(|(part, _)| part == "storage file"),
                "{emptied:?}"
            );
            installed
                .assert_changes(
                    &format!("CREATE RULE keep_all AS ON DELETE TO {records} DO INSTEAD NOTHING"),
                    &[("rule", &format!("rule keep_all on {records}"))],
                )
                .await;
            // What the fingerprint holds is named too.
            installed
                .assert_changes(
                    &format!("ALTER TABLE {records} ADD COLUMN extra integer"),
                    &[
                        ("column", &format!("table column {records}.extra")),
                        ("fingerprint", "managed schemas"),
                    ],
                )
                .await;
            installed.cleanup().await;
        }

        #[tokio::test]
        async fn a_table_definition_is_the_same_in_every_database_and_holds_every_part() {
            let installed = Installed::create().await;
            let other = Installed::create().await;
            let runtime = installed.database.runtime_role.clone();
            let declared = installed
                .definition(&runtime)
                .await
                .unwrap()
                .expect("the engine table exists");
            // The runtime role of the first database is older than the
            // migration role of the second, so there the two ids sort the
            // other way round.
            other
                .administer(&format!(
                    "REVOKE ALL ON {ENGINE_TABLE} FROM \"{}\";
                     GRANT SELECT, INSERT ON {ENGINE_TABLE} TO \"{}\";",
                    other.database.runtime_role.as_str(),
                    runtime.as_str(),
                ))
                .await;
            assert_eq!(
                other.definition(&runtime).await.unwrap(),
                Some(declared.clone())
            );
            other.cleanup().await;

            let migration = installed.database.migration_role.as_str();
            installed
                .administer(&format!("GRANT CREATE ON SCHEMA public TO \"{migration}\""))
                .await;
            for (part, change, back) in [
                (
                    "column",
                    "ALTER TABLE @ ADD COLUMN extra text",
                    "ALTER TABLE @ DROP COLUMN extra",
                ),
                (
                    "column option",
                    "ALTER TABLE @ ALTER COLUMN purpose SET (n_distinct = 42)",
                    "ALTER TABLE @ ALTER COLUMN purpose RESET (n_distinct)",
                ),
                (
                    "trigger",
                    "CREATE FUNCTION public.keep() RETURNS trigger LANGUAGE plpgsql
                         AS 'BEGIN RETURN NEW; END';
                     CREATE TRIGGER keep BEFORE UPDATE ON @
                         FOR EACH ROW EXECUTE FUNCTION public.keep()",
                    "DROP TRIGGER keep ON @",
                ),
                (
                    "policy",
                    "CREATE POLICY keep ON @ USING (true)",
                    "DROP POLICY keep ON @",
                ),
                (
                    "row security",
                    "ALTER TABLE @ ENABLE ROW LEVEL SECURITY",
                    "ALTER TABLE @ DISABLE ROW LEVEL SECURITY",
                ),
                (
                    "foreign key",
                    "ALTER TABLE @ ADD CONSTRAINT keep FOREIGN KEY (event_id) REFERENCES @",
                    "ALTER TABLE @ DROP CONSTRAINT keep",
                ),
                (
                    "index",
                    "DROP INDEX registry_internal.registry_subject_access_log_expiry;
                     CREATE INDEX registry_subject_access_log_expiry ON @ (accessed_at)",
                    "DROP INDEX registry_internal.registry_subject_access_log_expiry;
                     CREATE INDEX registry_subject_access_log_expiry ON @ (expires_at)",
                ),
                (
                    "rule",
                    "CREATE RULE keep AS ON DELETE TO @ DO INSTEAD NOTHING",
                    "DROP RULE keep ON @",
                ),
                (
                    "owned sequence",
                    "CREATE SEQUENCE registry_internal.keep OWNED BY @.event_id",
                    "DROP SEQUENCE registry_internal.keep",
                ),
                (
                    "grant",
                    "GRANT DELETE ON @ TO \"RUNTIME\"",
                    "REVOKE DELETE ON @ FROM \"RUNTIME\"",
                ),
                (
                    "column grant",
                    "GRANT UPDATE (purpose) ON @ TO \"RUNTIME\"",
                    "REVOKE UPDATE (purpose) ON @ FROM \"RUNTIME\"",
                ),
                (
                    "grant option",
                    "GRANT SELECT ON @ TO \"RUNTIME\" WITH GRANT OPTION",
                    "REVOKE GRANT OPTION FOR SELECT ON @ FROM \"RUNTIME\"",
                ),
            ] {
                let statement = |sql: &str| {
                    let sql = sql
                        .replace('@', ENGINE_TABLE)
                        .replace("RUNTIME", runtime.as_str());
                    // The table and its sequence have one owner.
                    format!("SET ROLE \"{migration}\"; {sql}; RESET ROLE;")
                };
                installed.administer(&statement(change)).await;
                let measured = installed.definition(&runtime).await.unwrap();
                assert!(measured.is_some(), "{part}");
                assert_ne!(measured, Some(declared.clone()), "{part}");
                installed.administer(&statement(back)).await;
                assert_eq!(
                    installed.definition(&runtime).await.unwrap(),
                    Some(declared.clone()),
                    "{part}"
                );
            }

            for grantee in [
                format!("\"{}\"", installed.database.intruder_role.as_str()),
                "PUBLIC".to_owned(),
            ] {
                installed
                    .administer(&format!("GRANT SELECT ON {ENGINE_TABLE} TO {grantee}"))
                    .await;
                assert!(
                    matches!(
                        installed.definition(&runtime).await,
                        Err(PostgresKernelError::CatalogInvariant(_))
                    ),
                    "{grantee}"
                );
                installed
                    .administer(&format!("REVOKE SELECT ON {ENGINE_TABLE} FROM {grantee}"))
                    .await;
            }
            installed
                .administer(&format!(
                    "ALTER TABLE {ENGINE_TABLE} OWNER TO \"{}\"",
                    installed.database.intruder_role.as_str()
                ))
                .await;
            assert!(matches!(
                installed.definition(&runtime).await,
                Err(PostgresKernelError::CatalogInvariant(_))
            ));
            installed
                .administer(&format!("DROP TABLE {ENGINE_TABLE}"))
                .await;
            assert_eq!(installed.definition(&runtime).await.unwrap(), None);
            installed.cleanup().await;
        }

        #[tokio::test]
        async fn text_sorting_is_outdated_when_the_database_or_an_index_collation_is() {
            let installed = Installed::create().await;
            let (records, label) = (&installed.records, &installed.label);
            let outdated = || async { outdated_text_sorting(&installed.migration).await.unwrap() };
            assert_eq!(outdated().await, Vec::<String>::new());
            // PostgreSQL records the version it is given, as pg_upgrade does.
            installed
                .administer(
                    "CREATE COLLATION public.key_order
                         (provider = icu, locale = 'de', version = 'older');
                     CREATE COLLATION public.predicate_order
                         (provider = icu, locale = 'fr', version = 'older');
                     CREATE COLLATION public.current_order (provider = icu, locale = 'sv');
                     UPDATE pg_catalog.pg_collation SET collversion = 'older'
                      WHERE oid = 'pg_catalog.unicode'::regcollation;",
                )
                .await;
            assert_eq!(
                outdated().await,
                Vec::<String>::new(),
                "no managed index uses them"
            );
            // PostgreSQL records no dependency on `unicode`, which it ships.
            installed
                .administer(&format!(
                    "CREATE INDEX by_label ON {records}
                         ({label} COLLATE public.key_order, {label} COLLATE public.current_order,
                          {label} COLLATE pg_catalog.unicode)
                         WHERE {label} COLLATE public.predicate_order < 'm'"
                ))
                .await;
            assert_eq!(
                outdated().await,
                [
                    "collation pg_catalog.unicode",
                    "collation public.key_order",
                    "collation public.predicate_order"
                ]
            );
            installed
                .administer(
                    "UPDATE pg_catalog.pg_database SET datcollversion = 'older'
                      WHERE datname = current_database()",
                )
                .await;
            assert_eq!(
                outdated().await,
                [
                    "collation pg_catalog.unicode",
                    "collation public.key_order",
                    "collation public.predicate_order",
                    "database default"
                ]
            );
            installed.cleanup().await;
        }
    }
}
