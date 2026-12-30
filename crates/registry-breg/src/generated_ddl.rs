// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[path = "proposal_ddl.rs"]
mod proposal;
pub(crate) use proposal::party_qualifier;
#[cfg(feature = "runtime")]
pub(crate) use proposal::{
    caller_write_fields, carried_submission_sql, ledger_row_sql, ACTIVE_LEDGER_ROW_SQL,
};

use crate::contract::{
    maximum_polygon_json_bytes, BoundaryOperator, ComparisonOperator, ConstraintSource,
    FieldTypeSource, Operation, RowBoundaryOperand, ValidTimeRole, MAX_CRS84_POLYGON_POSITIONS,
    MAX_CRS84_PRECISION, MIN_CRS84_POLYGON_POSITIONS,
};
use crate::membership::MembershipLocks;
use crate::model::{
    CompiledAction, CompiledActionInventory, CompiledActionTargetUse,
    CompiledActionTargetUseSource, CompiledEntity, CompiledLogicalField, CompiledMandateCheck,
    CompiledPlanEffect, CompiledPlanMutation, DisclosureWithhold, REFERENCE_INDEX_PREFIX,
};
use crate::physical_names::{
    hex_prefix, spatial_candidate_view_name, spatial_geometry_column_name,
    spatial_geometry_index_name, PhysicalNameInventory,
};

pub(crate) const RECORD_ID_COLUMN: &str = "record_id";
/// Wrapper-only source-view column exposing `record_revision` so list reads do
/// not join `registry_source` views back to their `registry_data` base table.
/// `$` is outside the closed logical identifier grammar so authored fields
/// cannot collide with it.
pub const SOURCE_VIEW_REVISION_COLUMN: &str = "__registry$record_revision";
const GENERATED_TEXT_COLLATION: &str = "pg_catalog.pg_c_utf8";
pub(crate) const REFERENCE_PROBE_ENTITY_SETTING: &str = "registry.reference_probe_entity";
pub(crate) const REFERENCE_LIFECYCLE_COLUMN: &str = "record_reference_lifecycle";
/// The schema the generated spatial SQL reads PostGIS from.
pub const POSTGIS_EXTENSION_SCHEMA: &str = "registry_spatial_ext";
pub(crate) const SPATIAL_BBOX_FUNCTION_NAME: &str = "spatial_bbox_geometry";
pub(crate) const SPATIAL_POLYGON_CONTRACT_FUNCTION_NAME: &str = "valid_crs84_polygon";
const SPATIAL_POLYGON_CONTRACT_ARGUMENTS: &str =
    "jsonb, integer, numeric, numeric, numeric, numeric, integer";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DdlStatementKind {
    Schema,
    Table,
    Column,
    View,
    Function,
    Reference,
    Constraint,
    Index,
    RowSecurity,
    Policy,
    Grant,
    Trigger,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TablePrivilege {
    Select,
    Insert,
    Update,
}

impl TablePrivilege {
    pub fn as_sql(self) -> &'static str {
        match self {
            Self::Select => "SELECT",
            Self::Insert => "INSERT",
            Self::Update => "UPDATE",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyCommand {
    Select,
    Insert,
    Update,
    All,
}

impl PolicyCommand {
    pub fn as_sql(self) -> &'static str {
        match self {
            Self::Select => "SELECT",
            Self::Insert => "INSERT",
            Self::Update => "UPDATE",
            Self::All => "ALL",
        }
    }
}

/// The operation class of a derived per-profile PostgreSQL role.
///
/// Each access profile receives one `NOLOGIN` role per operation kind it uses
/// so PostgreSQL evaluates only that role's row policies on each statement.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyRoleKind {
    Record,
    Action,
    Proposal,
    System,
}

impl PolicyRoleKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Record => "record",
            Self::Action => "action",
            Self::Proposal => "proposal",
            Self::System => "system",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "record" => Some(Self::Record),
            "action" => Some(Self::Action),
            "proposal" => Some(Self::Proposal),
            "system" => Some(Self::System),
            _ => None,
        }
    }
}

/// Logical identity of one derived PostgreSQL policy role, portable across
/// login role names and single-role vs split-role deployments.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PolicyRoleKey {
    pub kind: PolicyRoleKind,
    pub profile_id: String,
}

impl PolicyRoleKey {
    pub fn record(profile_id: impl Into<String>) -> Self {
        Self {
            kind: PolicyRoleKind::Record,
            profile_id: profile_id.into(),
        }
    }

    pub fn action(profile_id: impl Into<String>) -> Self {
        Self {
            kind: PolicyRoleKind::Action,
            profile_id: profile_id.into(),
        }
    }

    pub fn proposal(profile_id: impl Into<String>) -> Self {
        Self {
            kind: PolicyRoleKind::Proposal,
            profile_id: profile_id.into(),
        }
    }

    pub fn system(profile_id: impl Into<String>) -> Self {
        Self {
            kind: PolicyRoleKind::System,
            profile_id: profile_id.into(),
        }
    }

    pub fn canonical_label(&self) -> String {
        format!("{}:{}", self.kind.as_str(), self.profile_id)
    }
}

/// Derive the PostgreSQL role identifier for one `(runtime_role, kind, profile_id)`.
///
/// Follows the `spatial_bbox_role` naming rule: `<runtime>__p_<16 hex>` when
/// it fits inside PostgreSQL's 63-byte identifier limit, else `breg_p_<16 hex>`.
pub fn policy_role_name_str(runtime_role: &str, kind: PolicyRoleKind, profile_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"breg/policy-role/v1");
    for part in [runtime_role, kind.as_str(), profile_id] {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part.as_bytes());
    }
    let hex16 = hex_prefix(&hasher.finalize(), 8);
    let candidate = format!("{runtime_role}__p_{hex16}");
    if candidate.len() <= 63 {
        candidate
    } else {
        format!("breg_p_{hex16}")
    }
}

/// Whether `candidate` matches the derived policy-role naming shape for `runtime_role`.
pub fn is_derived_policy_role_name_str(runtime_role: &str, candidate: &str) -> bool {
    let prefix = format!("{runtime_role}__p_");
    let suffix = if let Some(rest) = candidate.strip_prefix(&prefix) {
        rest
    } else if let Some(rest) = candidate.strip_prefix("breg_p_") {
        rest
    } else {
        return false;
    };
    suffix.len() == 16
        && suffix
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[derive(Clone, Debug, Default, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DdlPolicyRole {
    #[default]
    Public,
    Runtime,
    SpatialBbox,
    /// The role that owns the table. It serves only a compiler-owned
    /// `SECURITY DEFINER` function, which runs as that owner.
    Owner,
    PolicyRoles(BTreeSet<PolicyRoleKey>),
}

impl DdlPolicyRole {
    pub(crate) fn is_public(value: &Self) -> bool {
        *value == Self::Public
    }

    pub fn policy_role(key: PolicyRoleKey) -> Self {
        Self::PolicyRoles(BTreeSet::from([key]))
    }

    pub fn policy_roles(keys: impl IntoIterator<Item = PolicyRoleKey>) -> Self {
        Self::PolicyRoles(keys.into_iter().collect())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DdlPolicy {
    pub name: String,
    /// Permissive policies are ORed. A restrictive policy is ANDed with them,
    /// so no permissive grant can reach a row it hides.
    #[serde(default = "permissive_default", skip_serializing_if = "is_true")]
    pub permissive: bool,
    pub command: PolicyCommand,
    pub access_profile: String,
    #[serde(default, skip_serializing_if = "DdlPolicyRole::is_public")]
    pub applies_to: DdlPolicyRole,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub using_expression: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub check_expression: Option<String>,
}

fn permissive_default() -> bool {
    true
}

fn is_true(value: &bool) -> bool {
    *value
}

#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DdlObjectOwner {
    #[default]
    Migration,
    SpatialBbox,
}

impl DdlObjectOwner {
    pub(crate) fn is_migration(value: &Self) -> bool {
        *value == Self::Migration
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DdlTable {
    pub entity_id: String,
    pub physical_name: String,
    pub runtime_privileges: BTreeSet<TablePrivilege>,
    /// UPDATE on the immutable identifier is sufficient for PostgreSQL row
    /// locks. Read-only target policies retain WITH CHECK false.
    #[serde(default, skip_serializing_if = "is_false")]
    pub runtime_lock_column: bool,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub spatial_bbox_privileges: BTreeSet<TablePrivilege>,
    pub policies: Vec<DdlPolicy>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DdlView {
    pub id: String,
    pub schema: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "DdlObjectOwner::is_migration")]
    pub owner: DdlObjectOwner,
    pub runtime_privileges: BTreeSet<TablePrivilege>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DdlFunction {
    pub id: String,
    pub schema: String,
    pub name: String,
    pub arguments: String,
    pub runtime_execute: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub spatial_bbox_execute: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DdlStatement {
    pub id: String,
    pub kind: DdlStatementKind,
    pub sql: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DdlDerivedTable {
    pub entity_id: String,
    pub schema: String,
    pub name: String,
    pub runtime_privileges: BTreeSet<TablePrivilege>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DdlTrigger {
    pub table: String,
    pub name: String,
    pub function: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DdlInventory {
    pub requires_btree_gist: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub requires_postgis: bool,
    pub statements: Vec<DdlStatement>,
    pub tables: Vec<DdlTable>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub derived_tables: Vec<DdlDerivedTable>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub views: Vec<DdlView>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub functions: Vec<DdlFunction>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub triggers: Vec<DdlTrigger>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl DdlInventory {
    #[cfg(feature = "runtime")]
    pub(crate) fn requires_spatial_bbox(&self) -> bool {
        self.views
            .iter()
            .any(|view| view.owner == DdlObjectOwner::SpatialBbox)
    }

    #[cfg(any(test, feature = "runtime"))]
    pub(crate) fn requires_spatial_polygon_contract(&self) -> bool {
        self.functions
            .iter()
            .any(|function| function.name == SPATIAL_POLYGON_CONTRACT_FUNCTION_NAME)
    }

    pub fn script(&self) -> String {
        let mut output = String::new();
        for statement in &self.statements {
            output.push_str(&statement.sql);
            output.push_str(";\n");
        }
        output
    }
}

fn membership_query_body(name: &str, query: &str) -> String {
    format!(
        "DECLARE prior_marker text := current_setting('registry.membership_probe', true); BEGIN PERFORM set_config('registry.membership_probe', {}, true); RETURN QUERY {query}; PERFORM set_config('registry.membership_probe', COALESCE(prior_marker, ''), true); RETURN; EXCEPTION WHEN OTHERS THEN RAISE; END",
        quote_literal(name),
    )
}

pub(crate) fn generate_ddl_with_actions(
    entities: &BTreeMap<String, CompiledEntity>,
    names: &PhysicalNameInventory,
    actions: &CompiledActionInventory,
    mandate_checks: &[CompiledMandateCheck],
) -> DdlInventory {
    generate_ddl_with_locks(
        entities,
        names,
        actions,
        mandate_checks,
        MembershipLocks::Current,
    )
}

/// Historical locks select the function, policy and grant inventory for
/// catalog comparison only. Executable statements use the current compiler.
pub(crate) fn generate_ddl_with_locks(
    entities: &BTreeMap<String, CompiledEntity>,
    names: &PhysicalNameInventory,
    actions: &CompiledActionInventory,
    mandate_checks: &[CompiledMandateCheck],
    locks: MembershipLocks,
) -> DdlInventory {
    let membership_probes = crate::membership::probes(entities, actions, locks);
    let mut statements = vec![DdlStatement {
        id: "schema.registry_data".to_owned(),
        kind: DdlStatementKind::Schema,
        sql: "CREATE SCHEMA IF NOT EXISTS registry_data".to_owned(),
    }];
    for schema in ["registry_source", "registry_derived", "registry_context"] {
        statements.push(DdlStatement {
            id: format!("schema.{schema}"),
            kind: DdlStatementKind::Schema,
            sql: format!("CREATE SCHEMA IF NOT EXISTS {schema}"),
        });
    }
    statements.push(DdlStatement {
        id: "function.registry_context.evaluation_date".to_owned(),
        kind: DdlStatementKind::Function,
        sql: "CREATE OR REPLACE FUNCTION registry_context.evaluation_date()
              RETURNS date
              LANGUAGE sql
              STABLE
              SECURITY INVOKER
              AS $breg_function$
                  SELECT NULLIF(current_setting('registry.evaluation_date', true), '')::date
              $breg_function$"
            .to_owned(),
    });
    let requires_spatial_bbox = entities
        .values()
        .any(|entity| spatial_bbox_geometry_field(entity).is_some());
    let requires_spatial_polygon_contract = entities.values().any(|entity| {
        entity
            .fields
            .values()
            .any(|field| matches!(field.field_type, FieldTypeSource::Crs84Polygon { .. }))
    });
    let requires_postgis = requires_spatial_bbox
        || entities.values().any(|entity| {
            entity
                .fields
                .values()
                .any(|field| matches!(field.field_type, FieldTypeSource::Crs84Polygon { .. }))
        })
        || actions.actions.iter().any(|action| {
            action
                .inputs
                .iter()
                .any(|input| matches!(input.field_type, FieldTypeSource::Crs84Polygon { .. }))
        });
    if requires_spatial_bbox {
        statements.push(spatial_bbox_function_statement());
    }
    if requires_spatial_polygon_contract {
        statements.push(spatial_polygon_contract_statement());
    }

    for entity in entities.values() {
        let mut columns = vec![
            "record_id uuid NOT NULL".to_owned(),
            "record_revision bigint NOT NULL DEFAULT 1 CHECK (record_revision > 0)".to_owned(),
            format!("record_lifecycle text COLLATE {GENERATED_TEXT_COLLATION} NOT NULL DEFAULT 'active' CHECK (record_lifecycle IN ('active', 'tombstoned'))"),
            "created_at timestamptz NOT NULL DEFAULT transaction_timestamp()".to_owned(),
            "updated_at timestamptz NOT NULL DEFAULT transaction_timestamp()".to_owned(),
            format!("active_package_revision text COLLATE {GENERATED_TEXT_COLLATION} NOT NULL DEFAULT NULLIF(current_setting('registry.active_package_revision', true), '') CHECK (active_package_revision <> '')"),
            "PRIMARY KEY (record_id)".to_owned(),
        ];
        for field in entity.fields.values() {
            columns.push(column_definition_for_entity(entity, field));
            if let Some(blind) = field
                .encryption
                .as_ref()
                .and_then(|encryption| encryption.blind_index.as_ref())
            {
                // The blind-index sibling is always nullable: it carries no
                // value until the backfill populates it, and ciphertext CHECKs
                // do not apply.
                columns.push(format!("{} bytea", quote_identifier(&blind.physical_name)));
            }
        }
        for field_id in spatial_projection_fields(entity) {
            columns.push(spatial_projection_column_definition(entity, &field_id));
        }
        statements.push(DdlStatement {
            id: format!("entity.{}.table", entity.id),
            kind: DdlStatementKind::Table,
            sql: format!(
                "CREATE TABLE registry_data.{} ({})",
                quote_identifier(&entity.physical_table),
                columns.join(", ")
            ),
        });
    }

    // Reserve values already present when generation is enabled on a retained
    // field. On an initial install these statements are no-ops because the
    // tables are empty. A successor migration selects the same stable
    // statement after its reviewed field backfill and before serving writes.
    for entity in entities.values() {
        for field in entity.generated_fields() {
            statements.push(generated_identifier_seed_statement(entity, field));
        }
    }

    // Install every referenced key before any foreign key, including cycles.
    // The physical-name inventory records these compiler-owned constraints:
    // a predecessor without them still reconstructs its original schema.
    for entity in entities.values() {
        let constraints = &names.entities[&entity.id].constraints;
        let table = quote_identifier(&entity.physical_table);
        if constraints
            .keys()
            .any(|key| key.starts_with("active-reference:"))
        {
            statements.push(DdlStatement {
                id: format!("entity.{}.reference-lifecycle.column", entity.id),
                kind: DdlStatementKind::Column,
                sql: format!(
                    "ALTER TABLE registry_data.{table} ADD COLUMN {REFERENCE_LIFECYCLE_COLUMN} text COLLATE {GENERATED_TEXT_COLLATION}
                     GENERATED ALWAYS AS (CASE WHEN record_lifecycle = 'active' THEN 'active'::text ELSE NULL::text END) STORED"
                ),
            });
        }
        if let Some(name) = constraints.get("active-reference-key:record-lifecycle") {
            statements.push(DdlStatement {
                id: format!("entity.{}.reference-lifecycle.key", entity.id),
                kind: DdlStatementKind::Constraint,
                sql: format!(
                    "ALTER TABLE registry_data.{table} ADD CONSTRAINT {} UNIQUE (record_id, record_lifecycle)",
                    quote_identifier(name)
                ),
            });
        }
    }

    for entity in entities.values() {
        let entity_names = &names.entities[&entity.id];
        if entity.temporal.is_some() {
            statements.push(DdlStatement {
                id: format!("entity.{}.constraint.temporal-order", entity.id),
                kind: DdlStatementKind::Constraint,
                sql: temporal_order_constraint_sql(entity),
            });
        }
        for field in entity.fields.values() {
            if let Some(pattern) = &field.pattern {
                let check = field_pattern_check_sql(field, pattern);
                let pattern = field_pattern_literal(pattern);
                statements.push(DdlStatement {
                    id: format!("entity.{}.field.{}.pattern", entity.id, field.id),
                    kind: DdlStatementKind::Constraint,
                    // Evaluate the native expression even when the table is empty.
                    // No second regex engine participates in authoring or runtime.
                    sql: format!(
                        "SELECT '' ~ {pattern}; ALTER TABLE registry_data.{table} ADD CONSTRAINT {name} CHECK ({check})",
                        table = quote_identifier(&entity.physical_table),
                        name = quote_identifier(&field_pattern_constraint_name(&entity.id, &field.id)),
                    ),
                });
            }
            for (kind, required_when, rule_expr) in [
                ("required-when", true, field.required_when.as_ref()),
                ("allowed-when", false, field.allowed_when.as_ref()),
            ] {
                if let Some(expr) = rule_expr {
                    let check_sql = field_rule_check_sql(entity, field, required_when, expr)
                        .expect("validated field rule predicate");
                    let name =
                        crate::predicate::field_rule_constraint_name(&entity.id, &field.id, kind);
                    statements.push(DdlStatement {
                        id: field_rule_statement_id(&entity.id, &field.id, kind),
                        kind: DdlStatementKind::Constraint,
                        sql: format!(
                            "ALTER TABLE registry_data.{table} ADD CONSTRAINT {name} CHECK ({check_sql})",
                            table = quote_identifier(&entity.physical_table),
                            name = quote_identifier(&name),
                        ),
                    });
                }
            }
            if let FieldTypeSource::Reference { target, .. } = &field.field_type {
                let constraint_name = derived_reference_name(entity_names, &field.id);
                statements.push(DdlStatement {
                    id: format!("entity.{}.field.{}.reference", entity.id, field.id),
                    kind: DdlStatementKind::Reference,
                    sql: format!(
                        "ALTER TABLE registry_data.{} ADD CONSTRAINT {} FOREIGN KEY ({}) REFERENCES registry_data.{} (record_id) ON DELETE RESTRICT",
                        quote_identifier(&entity.physical_table),
                        quote_identifier(constraint_name),
                        quote_identifier(&field.physical_name),
                        quote_identifier(&entities[target].physical_table),
                    ),
                });
                if let Some(active_name) = entity_names
                    .constraints
                    .get(&format!("active-reference:{}", field.id))
                {
                    statements.push(DdlStatement {
                        id: format!("entity.{}.field.{}.active-reference", entity.id, field.id),
                        kind: DdlStatementKind::Reference,
                        // MATCH SIMPLE releases the live restriction when the
                        // source is tombstoned. The original UUID FK above
                        // still preserves its retained reference. Native FK
                        // locking and visibility protect concurrent writes
                        // and references hidden by the caller's RLS policies.
                        // Initial validation must see every existing source
                        // and target row. Temporarily exempt their owner from
                        // FORCE RLS under the ALTER TABLE locks, which exclude
                        // runtime table access until both settings are restored.
                        // Failure rolls back this statement's transaction;
                        // earlier reviewed-plan checkpoints remain committed.
                        sql: format!(
                            "ALTER TABLE registry_data.{table} NO FORCE ROW LEVEL SECURITY;\n\
                             ALTER TABLE registry_data.{target_table} NO FORCE ROW LEVEL SECURITY;\n\
                             ALTER TABLE registry_data.{table} ADD CONSTRAINT {} FOREIGN KEY ({}, {REFERENCE_LIFECYCLE_COLUMN}) REFERENCES registry_data.{target_table} (record_id, record_lifecycle) MATCH SIMPLE ON UPDATE NO ACTION ON DELETE RESTRICT;\n\
                             ALTER TABLE registry_data.{table} FORCE ROW LEVEL SECURITY;\n\
                             ALTER TABLE registry_data.{target_table} FORCE ROW LEVEL SECURITY",
                            quote_identifier(active_name),
                            quote_identifier(&field.physical_name),
                            target_table = quote_identifier(&entities[target].physical_table),
                            table = quote_identifier(&entity.physical_table),
                        ),
                    });
                }
            }
            if let Some(blind) = field
                .encryption
                .as_ref()
                .and_then(|encryption| encryption.blind_index.as_ref())
                .filter(|blind| blind.unique)
            {
                // Blind-index uniqueness is declared via lookup.unique, not via
                // authored constraints. Postgres' default NULLS DISTINCT keeps
                // rows without a derived index value outside the uniqueness.
                statements.push(DdlStatement {
                    id: format!("entity.{}.field.{}.lookup-unique", entity.id, field.id),
                    kind: DdlStatementKind::Index,
                    sql: format!(
                        "CREATE UNIQUE INDEX {} ON registry_data.{} ({})",
                        quote_identifier(&field_lookup_index_name(&entity.id, &field.id)),
                        quote_identifier(&entity.physical_table),
                        quote_identifier(&blind.physical_name),
                    ),
                });
            }
        }

        for (constraint_id, constraint) in &entity.constraints {
            let kind = if matches!(
                constraint,
                ConstraintSource::Unique {
                    active_only: true,
                    ..
                } | ConstraintSource::Unique { when: Some(_), .. }
            ) {
                DdlStatementKind::Index
            } else {
                DdlStatementKind::Constraint
            };
            statements.push(DdlStatement {
                id: format!("entity.{}.constraint.{constraint_id}", entity.id),
                kind,
                sql: constraint_sql(entity, entity_names, constraint_id, constraint),
            });
        }

        for (index_id, fields) in &entity.indexes {
            let mut columns = fields
                .iter()
                .map(|field| quote_identifier(&entity.fields[field].physical_name))
                .collect::<Vec<_>>();
            // Every list page orders by the record id last, so an authored
            // index ends with it: the index then holds the complete page
            // order and a continuation seeks to its position. A reference
            // index serves lookups by the referenced record, not page order.
            if !index_id.starts_with(REFERENCE_INDEX_PREFIX) {
                columns.push(RECORD_ID_COLUMN.to_owned());
            }
            let columns = columns.join(", ");
            statements.push(DdlStatement {
                id: format!("entity.{}.index.{index_id}", entity.id),
                kind: DdlStatementKind::Index,
                sql: format!(
                    "CREATE INDEX {} ON registry_data.{} ({columns})",
                    quote_identifier(&entity_names.indexes[index_id]),
                    quote_identifier(&entity.physical_table),
                ),
            });
        }
        for field_id in spatial_projection_fields(entity) {
            statements.push(spatial_projection_statements(entity, &field_id).create_index);
        }
        for (id, _, sql) in crate::consent::index_statements(entity) {
            statements.push(DdlStatement {
                id,
                kind: DdlStatementKind::Index,
                sql,
            });
        }
        for (id, kind, _, sql) in crate::membership::uniqueness_statements(entity) {
            statements.push(DdlStatement { id, kind, sql });
        }
    }

    let mut tables = Vec::new();
    let mut derived_tables = Vec::new();
    let mut views = Vec::new();
    let mut triggers = Vec::new();
    let mut functions = vec![DdlFunction {
        id: "registry_context.evaluation_date".to_owned(),
        schema: "registry_context".to_owned(),
        name: "evaluation_date".to_owned(),
        arguments: String::new(),
        runtime_execute: true,
        spatial_bbox_execute: false,
    }];
    if requires_spatial_bbox {
        functions.push(DdlFunction {
            id: format!("registry_context.{SPATIAL_BBOX_FUNCTION_NAME}"),
            schema: "registry_context".to_owned(),
            name: SPATIAL_BBOX_FUNCTION_NAME.to_owned(),
            arguments: String::new(),
            runtime_execute: true,
            spatial_bbox_execute: true,
        });
    }
    if requires_spatial_polygon_contract {
        functions.push(DdlFunction {
            id: format!("registry_context.{SPATIAL_POLYGON_CONTRACT_FUNCTION_NAME}"),
            schema: "registry_context".to_owned(),
            name: SPATIAL_POLYGON_CONTRACT_FUNCTION_NAME.to_owned(),
            arguments: SPATIAL_POLYGON_CONTRACT_ARGUMENTS.to_owned(),
            runtime_execute: true,
            spatial_bbox_execute: false,
        });
    }
    // Invoker helpers give membership facts a processing-only RLS context.
    // The exception block rolls back the local marker on errors; normal return
    // restores its prior value. No cluster-wide custom-parameter ACL is needed.
    for probe in &membership_probes {
        let boundary = probe.boundary;
        let name = probe.name.clone();
        if boundary.is_within() && !probe.locks {
            let closure_table = boundary
                .closure_table
                .as_deref()
                .expect("compiled within boundary carries closure table");
            let query = format!(
                "SELECT c.descendant FROM registry_derived.{} AS c WHERE c.ancestor IN (SELECT membership.{} FROM registry_data.{} AS membership WHERE {})",
                quote_identifier(closure_table),
                quote_identifier(&boundary.membership_key_column),
                quote_identifier(&boundary.membership_table),
                crate::membership::source_predicate(probe, "membership"),
            );
            let body = membership_query_body(&name, &query);
            statements.push(DdlStatement {
                id: format!("registry_context.{name}"),
                kind: DdlStatementKind::Function,
                sql: format!(
                    "CREATE FUNCTION registry_context.{}() RETURNS SETOF uuid LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path = pg_catalog AS {}",
                    quote_identifier(&name),
                    quote_literal(&body),
                ),
            });
            functions.push(DdlFunction {
                id: format!("registry_context.{name}"),
                schema: "registry_context".to_owned(),
                name,
                arguments: String::new(),
                runtime_execute: true,
                spatial_bbox_execute: false,
            });
            continue;
        }
        if probe.locks {
            let query = if boundary.is_within() {
                let closure_table = boundary
                    .closure_table
                    .as_deref()
                    .expect("compiled within boundary carries closure table");
                format!(
                    "SELECT membership.record_id, membership.record_revision FROM registry_data.{} AS membership WHERE {} AND membership.{} IN (SELECT c.ancestor FROM registry_derived.{} AS c WHERE c.descendant = $1) ORDER BY membership.record_id FOR SHARE",
                    quote_identifier(&boundary.membership_table),
                    crate::membership::source_predicate(probe, "membership"),
                    quote_identifier(&boundary.membership_key_column),
                    quote_identifier(closure_table),
                )
            } else {
                format!(
                    "SELECT membership.record_id, membership.record_revision FROM registry_data.{} AS membership WHERE {} AND membership.{} = $1 ORDER BY membership.record_id FOR SHARE",
                    quote_identifier(&boundary.membership_table),
                    crate::membership::source_predicate(probe, "membership"),
                    quote_identifier(&boundary.membership_key_column),
                )
            };
            let body = membership_query_body(&name, &query);
            statements.push(DdlStatement {
                id: format!("registry_context.{name}"),
                kind: DdlStatementKind::Function,
                sql: format!(
                    "CREATE FUNCTION registry_context.{}(uuid) RETURNS TABLE(record_id uuid, record_revision bigint) LANGUAGE plpgsql VOLATILE STRICT SECURITY INVOKER SET search_path = pg_catalog AS {}",
                    quote_identifier(&name),
                    quote_literal(&body),
                ),
            });
        } else {
            let scan = format!(
                "1 FROM registry_data.{} AS membership WHERE {} AND membership.{} = $1",
                quote_identifier(&boundary.membership_table),
                crate::membership::source_predicate(probe, "membership"),
                quote_identifier(&boundary.membership_key_column),
            );
            let body = format!(
                "DECLARE prior_marker text := current_setting('registry.membership_probe', true); authorized boolean; BEGIN PERFORM set_config('registry.membership_probe', {}, true); SELECT EXISTS (SELECT {scan}) INTO authorized; PERFORM set_config('registry.membership_probe', COALESCE(prior_marker, ''), true); RETURN authorized; EXCEPTION WHEN OTHERS THEN RAISE; END",
                quote_literal(&name),
            );
            statements.push(DdlStatement {
                id: format!("registry_context.{name}"),
                kind: DdlStatementKind::Function,
                sql: format!(
                    "CREATE FUNCTION registry_context.{}(uuid) RETURNS boolean LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER SET search_path = pg_catalog AS {}",
                    quote_identifier(&name),
                    quote_literal(&body),
                ),
            });
        }
        functions.push(DdlFunction {
            id: format!("registry_context.{name}"),
            schema: "registry_context".to_owned(),
            name,
            arguments: "uuid".to_owned(),
            runtime_execute: true,
            spatial_bbox_execute: false,
        });
    }
    let mut mandate_policies = BTreeMap::new();
    // Party-listing probes for `GET /v1/acting-for/parties`: one STABLE invoker
    // helper per membership source returning active, in-window parties for the
    // current principal.
    for entity in entities.values() {
        let Some(declaration) = entity.membership.as_ref() else {
            continue;
        };
        if declaration.profiles.is_empty() {
            continue;
        }
        let Some(predicate) = crate::membership::parties_source_predicate(entity, "membership")
        else {
            continue;
        };
        let key_col = quote_identifier(&entity.fields[&declaration.key].physical_name);
        let from_expr = declaration
            .validity
            .as_ref()
            .and_then(|v| v.from.as_deref())
            .map(|field| {
                format!(
                    "membership.{}",
                    quote_identifier(&entity.fields[field].physical_name)
                )
            })
            .unwrap_or_else(|| "NULL::timestamptz".to_owned());
        let until_expr = declaration
            .validity
            .as_ref()
            .and_then(|v| v.until.as_deref())
            .map(|field| {
                format!(
                    "membership.{}",
                    quote_identifier(&entity.fields[field].physical_name)
                )
            })
            .unwrap_or_else(|| "NULL::timestamptz".to_owned());
        let name = crate::membership::parties_function_name(&entity.id);
        let table = quote_identifier(&entity.physical_table);
        let query = format!(
            "SELECT membership.{key_col}, {from_expr}, {until_expr} FROM registry_data.{table} AS membership WHERE {predicate} ORDER BY membership.{key_col}, membership.record_id",
        );
        let body = membership_query_body(&name, &query);
        statements.push(DdlStatement {
            id: format!("registry_context.{name}"),
            kind: DdlStatementKind::Function,
            sql: format!(
                "CREATE FUNCTION registry_context.{}() RETURNS TABLE(party uuid, valid_from timestamptz, valid_until timestamptz) LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path = pg_catalog AS {}",
                quote_identifier(&name),
                quote_literal(&body),
            ),
        });
        functions.push(DdlFunction {
            id: format!("registry_context.{name}"),
            schema: "registry_context".to_owned(),
            name,
            arguments: String::new(),
            runtime_execute: true,
            spatial_bbox_execute: false,
        });

        // A service checks a stated actor under its own grant. Check the
        // guard in the query too, since another permissive Record policy
        // could independently admit the row.
        let profiles = mandate_checks
            .iter()
            .filter(|grant| grant.sources.contains(&entity.id))
            .map(|grant| grant.profile.id.clone())
            .collect::<crate::contract::UniqueSet<_>>();
        let Some(profile) = profiles.first() else {
            continue;
        };
        let name = crate::membership::mandate_function_name(&entity.id);
        let guard = crate::membership::source_profiles_guard(&name, &profiles);
        let predicate =
            crate::membership::current_source_predicate(entity, "membership", Some("$1"))
                .expect("validated membership source");
        let query = format!(
            "SELECT membership.record_id, membership.record_revision, {until_expr} FROM registry_data.{table} AS membership WHERE ({guard}) AND {predicate} AND membership.{key_col} = $2 ORDER BY {until_expr} DESC NULLS FIRST, membership.record_id LIMIT 1",
        );
        let body = membership_query_body(&name, &query);
        let arguments = "text, uuid";
        statements.push(DdlStatement {
            id: format!("registry_context.{name}"),
            kind: DdlStatementKind::Function,
            sql: format!(
                "CREATE FUNCTION registry_context.{}({arguments}) RETURNS TABLE(record_id uuid, record_revision bigint, valid_until timestamptz) LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER SET search_path = pg_catalog AS {}",
                quote_identifier(&name),
                quote_literal(&body),
            ),
        });
        let current = crate::membership::current_source_predicate(entity, &table, None)
            .expect("validated membership source");
        mandate_policies.insert(
            &entity.id,
            DdlPolicy {
                permissive: true,
                name: format!("registry_{name}"),
                command: PolicyCommand::Select,
                access_profile: profile.clone(),
                applies_to: if locks == MembershipLocks::Current {
                    DdlPolicyRole::policy_roles(profiles.iter().map(PolicyRoleKey::record))
                } else {
                    DdlPolicyRole::Runtime
                },
                using_expression: Some(format!("({guard}) AND ({current})")),
                check_expression: None,
            },
        );
        functions.push(DdlFunction {
            id: format!("registry_context.{name}"),
            schema: "registry_context".to_owned(),
            name,
            arguments: arguments.to_owned(),
            runtime_execute: true,
            spatial_bbox_execute: false,
        });
    }
    // Consent probes share the membership security shape: an invoker helper
    // whose own marker opens the consent table's guarded policy for this
    // probe alone. They take no key and return the consented subjects, so a
    // read path evaluates each one once per query rather than once per row.
    for entity in entities.values() {
        for (profile_id, requirements) in &entity.consent_requirements {
            for (index, requirement) in requirements.iter().enumerate() {
                let record_entity = &entities[&requirement.record];
                let record = record_entity
                    .consent_record
                    .as_ref()
                    .expect("validated consent record");
                let name = crate::consent::function_name(&entity.id, profile_id, index);
                let body = crate::consent::probe_body(&name, &record_entity.physical_table, record);
                statements.push(DdlStatement {
                    id: format!("registry_context.{name}"),
                    kind: DdlStatementKind::Function,
                    sql: format!(
                        "CREATE FUNCTION registry_context.{}() RETURNS SETOF uuid LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path = pg_catalog AS {}",
                        quote_identifier(&name), quote_literal(&body),
                    ),
                });
                functions.push(DdlFunction {
                    id: format!("registry_context.{name}"),
                    schema: "registry_context".to_owned(),
                    name,
                    arguments: String::new(),
                    runtime_execute: true,
                    spatial_bbox_execute: false,
                });
            }
        }
    }
    for entity in entities.values() {
        let runtime_privileges =
            runtime_privileges(entity, entities, actions, &membership_probes, locks);
        let runtime_lock_column = !runtime_privileges.contains(&TablePrivilege::Update)
            && (membership_probes
                .iter()
                .any(|probe| probe.locks && probe.boundary.membership_entity == entity.id)
                || actions
                    .actions
                    .iter()
                    .flat_map(|action| &action.target_uses)
                    .any(|target| {
                        target.entity_id == entity.id
                            && matches!(target.operation, Operation::Get | Operation::Invoke)
                    }));
        let mut policies = policies(entity, entities, actions, &membership_probes, locks);
        policies.extend(mandate_policies.remove(&entity.id));
        let table = quote_identifier(&entity.physical_table);
        statements.push(DdlStatement {
            id: format!("entity.{}.rls.enable", entity.id),
            kind: DdlStatementKind::RowSecurity,
            sql: format!("ALTER TABLE registry_data.{table} ENABLE ROW LEVEL SECURITY"),
        });
        statements.push(DdlStatement {
            id: format!("entity.{}.rls.force", entity.id),
            kind: DdlStatementKind::RowSecurity,
            sql: format!("ALTER TABLE registry_data.{table} FORCE ROW LEVEL SECURITY"),
        });
        for policy in &policies {
            if policy.applies_to == DdlPolicyRole::Public {
                statements.push(DdlStatement {
                    id: format!("entity.{}.policy.{}", entity.id, policy.name),
                    kind: DdlStatementKind::Policy,
                    sql: policy_sql(&table, policy, None),
                });
            }
        }
        tables.push(DdlTable {
            entity_id: entity.id.clone(),
            physical_name: entity.physical_table.clone(),
            runtime_privileges,
            runtime_lock_column,
            spatial_bbox_privileges: spatial_bbox_table_privileges(entity),
            policies,
        });
        if let Some(candidate_view) = spatial_candidate_view_statement(entity) {
            statements.push(candidate_view);
            views.push(DdlView {
                id: format!("entity.{}.spatial-candidates", entity.id),
                schema: "registry_context".to_owned(),
                name: spatial_candidate_view_name(&entity.id),
                owner: DdlObjectOwner::SpatialBbox,
                // The view reads as its owner, so a grant on it is a grant on
                // the rows it admits. Only policy roles hold one.
                runtime_privileges: match locks {
                    MembershipLocks::V058 => BTreeSet::from([TablePrivilege::Select]),
                    MembershipLocks::Current => BTreeSet::new(),
                },
            });
        }
    }

    // Derived SQL may read any compiled registry_source relation. Install the
    // complete logical source layer before installing any dependent view.
    for entity in entities.values() {
        let source_view = quote_identifier(&entity.source_relation.sql_name);
        let mut source_columns = vec![format!(
            "{RECORD_ID_COLUMN} AS {}",
            quote_identifier(&entity.canonical_id.sql_name)
        )];
        if locks == MembershipLocks::Current {
            source_columns.push(format!(
                "record_revision AS {}",
                quote_identifier(SOURCE_VIEW_REVISION_COLUMN)
            ));
        }
        for field_id in &entity.source_relation.stored_fields {
            let field = entity
                .stored_fields
                .iter()
                .find(|field| field.logical.id == *field_id)
                .expect("compiled source relation names only stored fields");
            source_columns.push(format!(
                "{} AS {}",
                quote_identifier(&field.physical_name),
                quote_identifier(&field.logical.sql_name)
            ));
        }
        // The source view is not a barrier view, so the planner flattens it
        // and a list page can reach the declared indexes of the entity table.
        // Row security does not depend on the barrier: PostgreSQL evaluates
        // the policies of the table before any predicate that is not
        // leakproof, whether or not the view above it is a barrier.
        statements.push(DdlStatement {
            id: format!("entity.{}.source-view", entity.id),
            kind: DdlStatementKind::View,
            sql: format!(
                "CREATE VIEW registry_source.{source_view}
                 WITH (security_invoker=true)
                 AS SELECT {}
                    FROM registry_data.{}
                   WHERE record_lifecycle = 'active'",
                source_columns.join(", "),
                quote_identifier(&entity.physical_table),
            ),
        });
        views.push(DdlView {
            id: format!("entity.{}.source", entity.id),
            schema: "registry_source".to_owned(),
            name: entity.source_relation.sql_name.clone(),
            owner: DdlObjectOwner::Migration,
            runtime_privileges: BTreeSet::from([TablePrivilege::Select]),
        });
    }

    for entity in entities.values() {
        for relation in entity.derived_relations.values() {
            let derived_view_name =
                derived_view_name(&entity.source_relation.sql_name, &relation.id);
            let view = quote_identifier(&derived_view_name);
            let sql = std::str::from_utf8(&relation.sql_bytes)
                .expect("derived SQL asset was UTF-8 validated")
                .trim()
                .trim_end_matches(';');
            let key = quote_identifier(&relation.key_field.replace('-', "_"));
            // `$` is outside the closed logical identifier grammar, so these
            // wrapper-only names cannot collide with an authored SQL output.
            let canonical_key = quote_identifier("__registry$derived$key");
            let cardinality = quote_identifier("__registry$derived$cardinality");
            let mut columns = vec![format!(
                "{} AS {}",
                canonical_key,
                quote_identifier(&entity.canonical_id.sql_name)
            )];
            for field_id in &relation.fields {
                let field = entity
                    .derived_fields
                    .get(field_id)
                    .expect("compiled relation names only derived fields");
                columns.push(format!(
                    "{} AS {}",
                    derived_field_projection(&entity.id, &field.logical),
                    quote_identifier(&field.logical.sql_name)
                ));
            }
            statements.push(DdlStatement {
                id: format!("entity.{}.derived.{}.view", entity.id, relation.id),
                kind: DdlStatementKind::View,
                sql: format!(
                    "CREATE VIEW registry_derived.{view}
                     WITH (security_invoker=true, security_barrier=true)
                     AS SELECT {}
                        FROM (
                            SELECT canonical_derived.*,
                                   count(*) OVER (PARTITION BY canonical_derived.{canonical_key}) AS {cardinality}
                              FROM (
                                  SELECT trusted_derived.*,
                                         trusted_derived.{key}::{} AS {canonical_key}
                                    FROM ({sql}) AS trusted_derived
                              ) AS canonical_derived
                        ) AS checked_derived
                       WHERE CASE
                           WHEN {canonical_key} IS NOT NULL AND {cardinality} = 1 THEN true
                           -- PostgreSQL has no scalar ASSERT. This row-dependent
                           -- expression raises one stable, value-free error for
                           -- a null or duplicate canonical key.
                           ELSE 1 / ({cardinality} - {cardinality}) = 0
                       END",
                    columns.join(", "),
                    sql_type(&entity.canonical_id.field_type),
                ),
            });
            views.push(DdlView {
                id: format!("entity.{}.derived.{}", entity.id, relation.id),
                schema: "registry_derived".to_owned(),
                name: derived_view_name,
                owner: DdlObjectOwner::Migration,
                runtime_privileges: BTreeSet::from([TablePrivilege::Select]),
            });
        }
    }

    for entity in entities.values() {
        let Some(hierarchy) = entity.hierarchy.as_ref() else {
            continue;
        };
        let Some(parent_field) = entity.fields.get(&hierarchy.parent) else {
            continue;
        };
        let closure_name = crate::hierarchy::closure_table_name(&entity.id);
        let ins_fn = crate::hierarchy::insert_trigger_function_name(&entity.id);
        let upd_fn = crate::hierarchy::update_trigger_function_name(&entity.id);
        let ins_trig = crate::hierarchy::insert_trigger_name(&entity.id);
        let upd_trig = crate::hierarchy::update_trigger_name(&entity.id);

        statements.push(DdlStatement {
            id: format!("entity.{}.hierarchy.closure-table", entity.id),
            kind: DdlStatementKind::Table,
            sql: crate::hierarchy::closure_table_sql(&entity.id),
        });
        statements.push(DdlStatement {
            id: format!("entity.{}.hierarchy.closure-descendant-index", entity.id),
            kind: DdlStatementKind::Index,
            sql: crate::hierarchy::closure_descendant_index_sql(&entity.id),
        });
        statements.push(DdlStatement {
            id: format!("entity.{}.hierarchy.insert-function", entity.id),
            kind: DdlStatementKind::Function,
            sql: crate::hierarchy::insert_trigger_function_sql(entity, &parent_field.physical_name),
        });
        statements.push(DdlStatement {
            id: format!("entity.{}.hierarchy.update-function", entity.id),
            kind: DdlStatementKind::Function,
            sql: crate::hierarchy::update_trigger_function_sql(entity, &parent_field.physical_name),
        });
        statements.push(DdlStatement {
            id: format!("entity.{}.hierarchy.insert-trigger", entity.id),
            kind: DdlStatementKind::Trigger,
            sql: crate::hierarchy::insert_trigger_sql(entity),
        });
        statements.push(DdlStatement {
            id: format!("entity.{}.hierarchy.update-trigger", entity.id),
            kind: DdlStatementKind::Trigger,
            sql: crate::hierarchy::update_trigger_sql(entity),
        });

        derived_tables.push(DdlDerivedTable {
            entity_id: entity.id.clone(),
            schema: "registry_derived".to_owned(),
            name: closure_name,
            // No row policy guards the closure. Only the policy roles that
            // walk the hierarchy read it.
            runtime_privileges: BTreeSet::new(),
        });
        functions.push(DdlFunction {
            id: format!("registry_internal.{ins_fn}"),
            schema: "registry_internal".to_owned(),
            name: ins_fn.clone(),
            arguments: String::new(),
            runtime_execute: false,
            spatial_bbox_execute: false,
        });
        functions.push(DdlFunction {
            id: format!("registry_internal.{upd_fn}"),
            schema: "registry_internal".to_owned(),
            name: upd_fn.clone(),
            arguments: String::new(),
            runtime_execute: false,
            spatial_bbox_execute: false,
        });
        let table_qualified = format!("registry_data.{}", entity.physical_table);
        triggers.push(DdlTrigger {
            table: table_qualified.clone(),
            name: ins_trig,
            function: format!("registry_internal.{ins_fn}()"),
        });
        triggers.push(DdlTrigger {
            table: table_qualified,
            name: upd_trig,
            function: format!("registry_internal.{upd_fn}()"),
        });
        let moved_nodes_fn = crate::hierarchy::moved_nodes_function_name(&entity.id);
        statements.push(DdlStatement {
            id: format!("entity.{}.hierarchy.move-count.{}", entity.id, entity.id),
            kind: DdlStatementKind::Function,
            sql: crate::hierarchy::moved_nodes_function_sql(&entity.id),
        });
        functions.push(DdlFunction {
            id: format!("registry_internal.{moved_nodes_fn}"),
            schema: "registry_internal".to_owned(),
            name: moved_nodes_fn,
            arguments: "uuid".to_owned(),
            runtime_execute: true,
            spatial_bbox_execute: false,
        });
        for ref_entity in entities.values() {
            if ref_entity.id == entity.id {
                continue;
            }
            let ref_cols = crate::hierarchy::referencing_columns(ref_entity, &entity.id);
            if ref_cols.is_empty() {
                continue;
            }
            let cnt_fn = crate::hierarchy::move_count_function_name(&entity.id, &ref_entity.id);
            statements.push(DdlStatement {
                id: format!(
                    "entity.{}.hierarchy.move-count.{}",
                    entity.id, ref_entity.id
                ),
                kind: DdlStatementKind::Function,
                sql: crate::hierarchy::move_count_function_sql(&entity.id, ref_entity, &ref_cols),
            });
            functions.push(DdlFunction {
                id: format!("registry_internal.{cnt_fn}"),
                schema: "registry_internal".to_owned(),
                name: cnt_fn,
                arguments: "uuid".to_owned(),
                runtime_execute: true,
                spatial_bbox_execute: false,
            });
        }
    }

    // `within` write guard triggers (BEFORE UPDATE row triggers).
    for entity in entities.values() {
        let Some(fn_sql) = crate::membership::within_update_trigger_function_sql(entity, actions)
        else {
            continue;
        };
        let fn_name = crate::membership::within_update_trigger_function_name(&entity.id);
        let trig_name = crate::membership::within_update_trigger_name(&entity.id);
        let table_qualified = format!("registry_data.{}", entity.physical_table);
        statements.push(DdlStatement {
            id: format!("entity.{}.within.update-function", entity.id),
            kind: DdlStatementKind::Function,
            sql: fn_sql,
        });
        statements.push(DdlStatement {
            id: format!("entity.{}.within.update-trigger", entity.id),
            kind: DdlStatementKind::Trigger,
            sql: format!(
                "CREATE TRIGGER {} BEFORE UPDATE ON registry_data.{} FOR EACH ROW EXECUTE FUNCTION registry_internal.{}()",
                quote_identifier(&trig_name),
                quote_identifier(&entity.physical_table),
                quote_identifier(&fn_name),
            ),
        });
        functions.push(DdlFunction {
            id: format!("registry_internal.{fn_name}"),
            schema: "registry_internal".to_owned(),
            name: fn_name.clone(),
            arguments: String::new(),
            runtime_execute: true,
            spatial_bbox_execute: false,
        });
        triggers.push(DdlTrigger {
            table: table_qualified,
            name: trig_name,
            function: format!("registry_internal.{fn_name}()"),
        });
    }

    DdlInventory {
        requires_btree_gist: entities.values().any(|entity| {
            entity
                .constraints
                .values()
                .any(|value| matches!(value, ConstraintSource::TemporalNonOverlap { .. }))
                || entity
                    .membership
                    .as_ref()
                    .is_some_and(|membership| membership.validity.is_some())
        }),
        requires_postgis,
        statements,
        tables,
        derived_tables,
        views,
        functions,
        triggers,
    }
}

/// Seed the append-only reservation ledger and sequence high-water state from
/// retained rows. Runtime allocation never derives a candidate from record
/// data; only an exclusive migration uses this statement while adopting the
/// generated-field contract for existing data.
pub(crate) fn generated_identifier_seed_statement(
    entity: &CompiledEntity,
    field: &crate::model::CompiledField,
) -> DdlStatement {
    use crate::model::CompiledGeneratedIdentifierStrategy;

    let generation = field
        .generate
        .as_ref()
        .expect("seed statement is emitted only for a generated field");
    let table = quote_identifier(&entity.physical_table);
    let column = quote_identifier(&field.physical_name);
    let scope_values = if generation.scope.is_empty() {
        "'[]'::jsonb".to_owned()
    } else {
        let values = generation
            .scope
            .iter()
            .map(|field_id| {
                format!(
                    "to_jsonb({})",
                    quote_identifier(&entity.fields[field_id].physical_name)
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        format!("jsonb_build_array({values})")
    };
    let entity_id = quote_literal(&entity.id);
    let field_id = quote_literal(&field.id);
    let mut sql = format!(
        "SET LOCAL TimeZone = 'UTC';
         LOCK TABLE registry_data.{table} IN ACCESS EXCLUSIVE MODE;
         ALTER TABLE registry_data.{table} NO FORCE ROW LEVEL SECURITY;
         INSERT INTO registry_internal.registry_generated_identifier_reservations
             (entity_id, field_id, scope_values, generated_value)
         SELECT {entity_id}, {field_id}, {scope_values}, {column}
           FROM registry_data.{table}
          WHERE {column} IS NOT NULL
         ON CONFLICT (entity_id, field_id, scope_values, generated_value) DO NOTHING"
    );
    if matches!(
        generation.strategy,
        CompiledGeneratedIdentifierStrategy::Sequence { .. }
    ) {
        let prefix = quote_literal(&generation.prefix);
        sql.push_str(&format!(
            "; WITH retained AS MATERIALIZED (
                 SELECT {scope_values} AS scope_values,
                        substring({column} FROM char_length({prefix}) + 1) AS suffix
                   FROM registry_data.{table}
                  WHERE {column} IS NOT NULL
                    AND left({column}, char_length({prefix})) = {prefix}
             ), normalized AS MATERIALIZED (
                 SELECT scope_values,
                        CASE WHEN suffix ~ '^[0-9]+$'
                             THEN COALESCE(NULLIF(ltrim(suffix, '0'), ''), '0')
                             ELSE NULL END AS canonical_digits
                   FROM retained
             ), parsed AS MATERIALIZED (
                 SELECT scope_values,
                        CASE WHEN canonical_digits IS NOT NULL
                                  AND char_length(canonical_digits) <= 19
                             THEN canonical_digits::numeric
                             ELSE NULL END AS numeric_suffix
                   FROM normalized
             ), candidates AS MATERIALIZED (
                 SELECT scope_values,
                        CASE WHEN numeric_suffix <= 9223372036854775807::numeric
                             THEN numeric_suffix + 1
                             ELSE NULL END AS next_value
                   FROM parsed
             ), high_water AS MATERIALIZED (
                 SELECT scope_values, max(next_value) AS next_value
                   FROM candidates
                  WHERE next_value IS NOT NULL
                  GROUP BY scope_values
             )
             INSERT INTO registry_internal.registry_generated_identifier_counters
                 (entity_id, field_id, scope_values, next_value)
             SELECT {entity_id}, {field_id}, scope_values, next_value
               FROM high_water
             ON CONFLICT (entity_id, field_id, scope_values)
             DO UPDATE SET
                 next_value = GREATEST(
                     registry_internal.registry_generated_identifier_counters.next_value,
                     EXCLUDED.next_value
                 ),
                 updated_at = transaction_timestamp()"
        ));
    }
    sql.push_str(&format!(
        "; ALTER TABLE registry_data.{table} FORCE ROW LEVEL SECURITY"
    ));
    DdlStatement {
        id: format!(
            "entity.{}.field.{}.generated-identifiers.seed",
            entity.id, field.id
        ),
        kind: DdlStatementKind::Constraint,
        sql,
    }
}

pub(crate) fn spatial_projection_fields(entity: &CompiledEntity) -> BTreeSet<String> {
    entity
        .fields
        .values()
        .filter(|field| matches!(field.field_type, FieldTypeSource::Crs84Polygon { .. }))
        .map(|field| field.id.clone())
        .chain(spatial_bbox_geometry_field(entity).map(str::to_owned))
        .collect()
}

fn spatial_bbox_geometry_field(entity: &CompiledEntity) -> Option<&str> {
    let geojson = entity.geojson.as_ref()?;
    entity
        .access_profiles
        .values()
        .any(|profile| {
            profile.operations.contains(&Operation::List)
                && profile
                    .spatial_queries
                    .as_ref()
                    .and_then(|spatial| spatial.bbox.as_ref())
                    .is_some()
        })
        .then_some(geojson.geometry_field.as_str())
}

fn ordinary_policy_role(entity: &CompiledEntity) -> DdlPolicyRole {
    if spatial_bbox_geometry_field(entity).is_none() {
        DdlPolicyRole::Public
    } else {
        DdlPolicyRole::Runtime
    }
}

fn record_policy_role(
    entity: &CompiledEntity,
    profile_id: &str,
    locks: MembershipLocks,
) -> DdlPolicyRole {
    if locks == MembershipLocks::Current {
        DdlPolicyRole::policy_role(PolicyRoleKey::record(profile_id))
    } else {
        ordinary_policy_role(entity)
    }
}

fn action_policy_role(
    entity: &CompiledEntity,
    profile_id: &str,
    locks: MembershipLocks,
) -> DdlPolicyRole {
    if locks == MembershipLocks::Current {
        DdlPolicyRole::policy_role(PolicyRoleKey::action(profile_id))
    } else {
        ordinary_policy_role(entity)
    }
}

pub(super) fn proposal_policy_role(
    entity: &CompiledEntity,
    profile_id: &str,
    locks: MembershipLocks,
) -> DdlPolicyRole {
    if locks == MembershipLocks::Current {
        DdlPolicyRole::policy_role(PolicyRoleKey::proposal(profile_id))
    } else {
        ordinary_policy_role(entity)
    }
}

pub(super) fn system_policy_role(
    entity: &CompiledEntity,
    profile_id: &str,
    locks: MembershipLocks,
) -> DdlPolicyRole {
    if locks == MembershipLocks::Current {
        DdlPolicyRole::policy_role(PolicyRoleKey::system(profile_id))
    } else {
        ordinary_policy_role(entity)
    }
}

#[cfg_attr(
    not(feature = "runtime"),
    allow(dead_code, reason = "runtime package planning consumes this helper")
)]
pub(crate) fn drop_spatial_bbox_function_statement() -> DdlStatement {
    DdlStatement {
        id: format!("function.registry_context.{SPATIAL_BBOX_FUNCTION_NAME}.drop"),
        kind: DdlStatementKind::Function,
        sql: format!("DROP FUNCTION IF EXISTS registry_context.{SPATIAL_BBOX_FUNCTION_NAME}()"),
    }
}

pub(crate) fn spatial_bbox_function_statement() -> DdlStatement {
    DdlStatement {
        id: format!("function.registry_context.{SPATIAL_BBOX_FUNCTION_NAME}"),
        kind: DdlStatementKind::Function,
        sql: format!(
            "CREATE OR REPLACE FUNCTION registry_context.{SPATIAL_BBOX_FUNCTION_NAME}()
             RETURNS {POSTGIS_EXTENSION_SCHEMA}.geometry
             LANGUAGE sql
             STABLE
             SECURITY INVOKER
             AS $breg_function$
                 SELECT CASE
                     WHEN west = east AND south = north THEN
                         {POSTGIS_EXTENSION_SCHEMA}.ST_SetSRID(
                             {POSTGIS_EXTENSION_SCHEMA}.ST_MakePoint(west, south),
                             4326
                         )::{POSTGIS_EXTENSION_SCHEMA}.geometry
                     WHEN west = east OR south = north THEN
                         {POSTGIS_EXTENSION_SCHEMA}.ST_MakeLine(
                             {POSTGIS_EXTENSION_SCHEMA}.ST_SetSRID(
                                 {POSTGIS_EXTENSION_SCHEMA}.ST_MakePoint(west, south),
                                 4326
                             ),
                             {POSTGIS_EXTENSION_SCHEMA}.ST_SetSRID(
                                 {POSTGIS_EXTENSION_SCHEMA}.ST_MakePoint(east, north),
                                 4326
                             )
                         )::{POSTGIS_EXTENSION_SCHEMA}.geometry
                     ELSE
                         {POSTGIS_EXTENSION_SCHEMA}.ST_MakeEnvelope(west, south, east, north, 4326)
                 END
                   FROM (
                     SELECT NULLIF(current_setting('registry.bbox_west', true), '')::double precision AS west,
                            NULLIF(current_setting('registry.bbox_south', true), '')::double precision AS south,
                            NULLIF(current_setting('registry.bbox_east', true), '')::double precision AS east,
                            NULLIF(current_setting('registry.bbox_north', true), '')::double precision AS north
                   ) AS registry_bbox
             $breg_function$"
        ),
    }
}

#[cfg_attr(
    not(feature = "runtime"),
    allow(dead_code, reason = "runtime package planning consumes this helper")
)]
pub(crate) fn drop_spatial_polygon_contract_statement() -> DdlStatement {
    DdlStatement {
        id: format!(
            "function.registry_context.{SPATIAL_POLYGON_CONTRACT_FUNCTION_NAME}.drop"
        ),
        kind: DdlStatementKind::Function,
        sql: format!(
            "DROP FUNCTION IF EXISTS registry_context.{SPATIAL_POLYGON_CONTRACT_FUNCTION_NAME}({SPATIAL_POLYGON_CONTRACT_ARGUMENTS})"
        ),
    }
}

pub(crate) fn spatial_polygon_contract_statement() -> DdlStatement {
    DdlStatement {
        id: format!("function.registry_context.{SPATIAL_POLYGON_CONTRACT_FUNCTION_NAME}"),
        kind: DdlStatementKind::Function,
        sql: format!(
            "CREATE OR REPLACE FUNCTION registry_context.{SPATIAL_POLYGON_CONTRACT_FUNCTION_NAME}(
                 {SPATIAL_POLYGON_CONTRACT_ARGUMENTS}
             ) RETURNS boolean
             LANGUAGE plpgsql IMMUTABLE STRICT
             SECURITY INVOKER
             SET search_path = pg_catalog
             AS $breg_polygon_contract$
             DECLARE
                 geometry_value ALIAS FOR $1;
                 coordinate_precision ALIAS FOR $2;
                 west_bound ALIAS FOR $3;
                 south_bound ALIAS FOR $4;
                 east_bound ALIAS FOR $5;
                 north_bound ALIAS FOR $6;
                 maximum_positions ALIAS FOR $7;
                 polygons jsonb;
                 polygon_value jsonb;
                 ring_value jsonb;
                 position_value jsonb;
                 polygon_count integer;
                 ring_count integer;
                 ring_length integer;
                 position_count integer := 0;
                 polygon_index integer;
                 ring_index integer;
                 position_index integer;
                 longitude numeric;
                 latitude numeric;
                 first_longitude numeric;
                 first_latitude numeric;
                 previous_longitude numeric;
             BEGIN
                 IF coordinate_precision NOT BETWEEN 0 AND {MAX_CRS84_PRECISION}
                    OR maximum_positions NOT BETWEEN {MIN_CRS84_POLYGON_POSITIONS} AND {MAX_CRS84_POLYGON_POSITIONS}
                    OR west_bound < -180 OR east_bound > 180 OR west_bound > east_bound
                    OR south_bound < -90 OR north_bound > 90 OR south_bound > north_bound
                 THEN
                     RETURN false;
                 END IF;
                 IF pg_catalog.jsonb_typeof(geometry_value) <> 'object'
                    OR NOT geometry_value ? 'type'
                    OR NOT geometry_value ? 'coordinates'
                    OR geometry_value - 'type' - 'coordinates' <> '{{}}'::jsonb
                 THEN
                     RETURN false;
                 END IF;

                 IF geometry_value ->> 'type' = 'Polygon' THEN
                     polygons := pg_catalog.jsonb_build_array(geometry_value -> 'coordinates');
                 ELSIF geometry_value ->> 'type' = 'MultiPolygon' THEN
                     polygons := geometry_value -> 'coordinates';
                 ELSE
                     RETURN false;
                 END IF;
                 IF pg_catalog.jsonb_typeof(polygons) <> 'array' THEN
                     RETURN false;
                 END IF;
                 IF pg_catalog.jsonb_array_length(polygons) = 0 THEN
                     RETURN false;
                 END IF;

                 polygon_count := pg_catalog.jsonb_array_length(polygons);
                 FOR polygon_index IN 0..(polygon_count - 1) LOOP
                     polygon_value := polygons -> polygon_index;
                     IF pg_catalog.jsonb_typeof(polygon_value) <> 'array' THEN
                         RETURN false;
                     END IF;
                     IF pg_catalog.jsonb_array_length(polygon_value) = 0 THEN
                         RETURN false;
                     END IF;
                     ring_count := pg_catalog.jsonb_array_length(polygon_value);
                     FOR ring_index IN 0..(ring_count - 1) LOOP
                         ring_value := polygon_value -> ring_index;
                         IF pg_catalog.jsonb_typeof(ring_value) <> 'array' THEN
                             RETURN false;
                         END IF;
                         ring_length := pg_catalog.jsonb_array_length(ring_value);
                         position_count := position_count + ring_length;
                         IF ring_length < {MIN_CRS84_POLYGON_POSITIONS} OR position_count > maximum_positions THEN
                             RETURN false;
                         END IF;
                         previous_longitude := NULL;
                         FOR position_index IN 0..(ring_length - 1) LOOP
                             position_value := ring_value -> position_index;
                             IF pg_catalog.jsonb_typeof(position_value) <> 'array' THEN
                                 RETURN false;
                             END IF;
                             IF pg_catalog.jsonb_array_length(position_value) <> 2 THEN
                                 RETURN false;
                             END IF;
                             IF pg_catalog.jsonb_typeof(position_value -> 0) <> 'number'
                                OR pg_catalog.jsonb_typeof(position_value -> 1) <> 'number'
                             THEN
                                 RETURN false;
                             END IF;
                             longitude := (position_value ->> 0)::numeric;
                             latitude := (position_value ->> 1)::numeric;
                             IF longitude <> pg_catalog.trunc(longitude, coordinate_precision)
                                OR latitude <> pg_catalog.trunc(latitude, coordinate_precision)
                                OR longitude NOT BETWEEN west_bound AND east_bound
                                OR latitude NOT BETWEEN south_bound AND north_bound
                                OR (previous_longitude IS NOT NULL
                                    AND pg_catalog.abs(longitude - previous_longitude) > 180)
                             THEN
                                 RETURN false;
                             END IF;
                             IF position_index = 0 THEN
                                 first_longitude := longitude;
                                 first_latitude := latitude;
                             END IF;
                             previous_longitude := longitude;
                         END LOOP;
                         IF longitude <> first_longitude OR latitude <> first_latitude THEN
                             RETURN false;
                         END IF;
                     END LOOP;
                 END LOOP;
                 RETURN true;
             END;
             $breg_polygon_contract$"
        ),
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct SpatialProjectionStatements {
    pub add_column: DdlStatement,
    pub create_index: DdlStatement,
    pub drop_index: DdlStatement,
    pub drop_column: DdlStatement,
}

pub(crate) fn spatial_projection_statements(
    entity: &CompiledEntity,
    field_id: &str,
) -> SpatialProjectionStatements {
    assert!(entity.fields[field_id].field_type.is_crs84_geometry());
    let column_name = spatial_geometry_column_name(&entity.id, field_id);
    let index_name = spatial_geometry_index_name(&entity.id, field_id);
    let table = quote_identifier(&entity.physical_table);
    let column = quote_identifier(&column_name);
    let index = quote_identifier(&index_name);
    SpatialProjectionStatements {
        add_column: DdlStatement {
            id: format!("entity.{}.field.{field_id}.spatial-column.add", entity.id),
            kind: DdlStatementKind::Column,
            sql: format!(
                "ALTER TABLE registry_data.{table} ADD COLUMN {}",
                spatial_projection_column_definition(entity, field_id)
            ),
        },
        create_index: DdlStatement {
            id: format!("entity.{}.field.{field_id}.spatial-index.create", entity.id),
            kind: DdlStatementKind::Index,
            sql: spatial_projection_index_sql(entity, field_id),
        },
        drop_index: DdlStatement {
            id: format!("entity.{}.field.{field_id}.spatial-index.drop", entity.id),
            kind: DdlStatementKind::Index,
            sql: format!("DROP INDEX IF EXISTS registry_data.{index}"),
        },
        drop_column: DdlStatement {
            id: format!("entity.{}.field.{field_id}.spatial-column.drop", entity.id),
            kind: DdlStatementKind::Column,
            sql: format!("ALTER TABLE registry_data.{table} DROP COLUMN IF EXISTS {column}"),
        },
    }
}

fn spatial_projection_column_definition(entity: &CompiledEntity, field_id: &str) -> String {
    let source = quote_identifier(&entity.fields[field_id].physical_name);
    let column = quote_identifier(&spatial_geometry_column_name(&entity.id, field_id));
    if let FieldTypeSource::Crs84Polygon {
        precision,
        bbox,
        max_positions,
    } = &entity.fields[field_id].field_type
    {
        let contract =
            spatial_polygon_contract_expression(&source, *precision, bbox.as_ref(), *max_positions);
        let maximum_bytes = maximum_polygon_json_bytes(*max_positions);
        // Keep the authored geometry type and winding in JSONB. Use a single
        // typmod for the derived representation of either polygon type.
        return format!(
            "{column} {POSTGIS_EXTENSION_SCHEMA}.geometry(MultiPolygon,4326)
             GENERATED ALWAYS AS (
                 {POSTGIS_EXTENSION_SCHEMA}.ST_Multi(
                     {POSTGIS_EXTENSION_SCHEMA}.ST_SetSRID(
                         {POSTGIS_EXTENSION_SCHEMA}.ST_GeomFromGeoJSON({source}),
                         4326
                     )
                 )::{POSTGIS_EXTENSION_SCHEMA}.geometry(MultiPolygon,4326)
             ) STORED CHECK (
                 pg_catalog.octet_length({source}::text) <= {maximum_bytes}
                 AND {contract}
                 AND {POSTGIS_EXTENSION_SCHEMA}.ST_IsValid({column}, 0)
             )"
        );
    }
    format!(
        "{column} {POSTGIS_EXTENSION_SCHEMA}.geometry(Point,4326)
         GENERATED ALWAYS AS (
             CASE
                 WHEN {source} IS NULL THEN NULL
                 ELSE {POSTGIS_EXTENSION_SCHEMA}.ST_SetSRID(
                     {POSTGIS_EXTENSION_SCHEMA}.ST_MakePoint(
                         ({source} -> 'coordinates' ->> 0)::double precision,
                         ({source} -> 'coordinates' ->> 1)::double precision
                     ),
                     4326
                 )::{POSTGIS_EXTENSION_SCHEMA}.geometry(Point,4326)
             END
         ) STORED"
    )
}

fn spatial_polygon_contract_expression(
    value: &str,
    precision: u8,
    bbox: Option<&crate::contract::Crs84BboxSource>,
    max_positions: u32,
) -> String {
    let (west, south, east, north) = bbox.map_or(("-180", "-90", "180", "90"), |bbox| {
        (
            bbox.west.as_str(),
            bbox.south.as_str(),
            bbox.east.as_str(),
            bbox.north.as_str(),
        )
    });
    format!(
        "registry_context.{SPATIAL_POLYGON_CONTRACT_FUNCTION_NAME}(
             {value}, {precision}, {}::numeric, {}::numeric, {}::numeric, {}::numeric, {max_positions}
         )",
        quote_literal(west),
        quote_literal(south),
        quote_literal(east),
        quote_literal(north),
    )
}

fn spatial_projection_index_sql(entity: &CompiledEntity, field_id: &str) -> String {
    let table = quote_identifier(&entity.physical_table);
    let column = quote_identifier(&spatial_geometry_column_name(&entity.id, field_id));
    let index = quote_identifier(&spatial_geometry_index_name(&entity.id, field_id));
    format!(
        "CREATE INDEX {index} ON registry_data.{table} USING gist ({column}) WHERE {column} IS NOT NULL"
    )
}

pub(crate) fn derived_view_name(source_relation: &str, derived_relation: &str) -> String {
    let slug = derived_relation.replace('-', "_");
    let candidate = format!("{source_relation}__{slug}");
    if candidate.len() <= 63 {
        return candidate;
    }
    let digest = Sha256::digest(format!("breg/derived-view/{candidate}").as_bytes());
    format!("{}_{}", &candidate[..46], hex_prefix(&digest, 8))
}

/// The column a successor adds to an entity that may already hold rows. A
/// required field arrives without `NOT NULL`, because the rows an entity
/// already holds carry no value for it yet;
/// [`set_column_not_null_statement`] carries that requiredness and the apply
/// path runs it once the reviewed backfill has committed.
#[cfg(feature = "runtime")]
pub(crate) fn add_column_statement(
    entity: &CompiledEntity,
    field: &crate::model::CompiledField,
) -> DdlStatement {
    DdlStatement {
        id: format!("entity.{}.field.{}.column", entity.id, field.id),
        kind: DdlStatementKind::Column,
        sql: format!(
            "ALTER TABLE registry_data.{} ADD COLUMN {}",
            quote_identifier(&entity.physical_table),
            column_definition(field, !added_column_defers_not_null(entity, field))
        ),
    }
}

/// The deferred requiredness of a column a successor adds, or `None` when the
/// added column carries its requiredness inline. The compiled `CREATE TABLE`
/// of a fresh database is unaffected: this statement exists only to reach the
/// same column state on a database that already holds rows.
#[cfg(feature = "runtime")]
pub(crate) fn set_column_not_null_statement(
    entity: &CompiledEntity,
    field: &crate::model::CompiledField,
) -> Option<DdlStatement> {
    added_column_defers_not_null(entity, field).then(|| DdlStatement {
        id: format!("entity.{}.field.{}.column.not-null", entity.id, field.id),
        kind: DdlStatementKind::Column,
        sql: format!(
            "ALTER TABLE registry_data.{} ALTER COLUMN {} SET NOT NULL",
            quote_identifier(&entity.physical_table),
            quote_identifier(&field.physical_name)
        ),
    })
}

/// The statement that widens a stored vocabulary-code column to the codes
/// the candidate field declares, or `None` for an encrypted column, which
/// stores envelopes and carries no code check.
///
/// The check was declared inline, so PostgreSQL chose its name. The statement
/// finds the one `CHECK` over exactly this column and replaces it under that
/// same name, which keeps the managed catalog identical to a fresh install.
/// A tombstone-aware requiredness check also reads `record_lifecycle`, so it
/// never matches. An authored vocabulary constraint on the same field is a
/// second `CHECK` over exactly this column, so every constraint name the
/// compiler assigns on the table is excluded; any other match still fails the
/// `STRICT` lookup instead of replacing the wrong check.
///
/// Replacing the check takes an `ACCESS EXCLUSIVE` lock on the table and
/// validates every row. Splitting it into `ADD CONSTRAINT ... NOT VALID` and
/// `VALIDATE CONSTRAINT` would not shorten that lock: an additive successor
/// runs all of its statements in one transaction, so the exclusive lock the
/// add takes is held through the validation until the migration commits.
/// `bregctl diff` reports the change as a lock risk instead.
#[cfg(feature = "runtime")]
pub(crate) fn replace_vocabulary_check_statement(
    entity: &CompiledEntity,
    names: &crate::physical_names::EntityPhysicalNames,
    field: &crate::model::CompiledField,
) -> Option<DdlStatement> {
    replace_inline_field_check_statement(entity, names, field, "vocabulary")
}

/// The statement that relaxes a stored column's length check to the candidate
/// field's bound, or `None` for an encrypted column, which stores envelopes
/// and carries no length check. A raised `text` `maximumLength` or a lowered
/// nonzero `string` `minimumLength` replaces the inline check exactly as
/// [`replace_vocabulary_check_statement`] does, under the same lock and row
/// validation. A `string` `minimumLength` lowered to zero drops the check, since
/// a fresh install of the candidate declares none.
#[cfg(feature = "runtime")]
pub(crate) fn replace_length_check_statement(
    entity: &CompiledEntity,
    names: &crate::physical_names::EntityPhysicalNames,
    field: &crate::model::CompiledField,
) -> Option<DdlStatement> {
    replace_inline_field_check_statement(entity, names, field, "length")
}

/// Replace the one inline `CHECK` over exactly this column with the candidate
/// field's check, keeping the name PostgreSQL chose. A field pattern is a
/// second single-column check under a compiler-assigned name, so that name is
/// excluded beside the entity's named constraints. The block's dollar-quote
/// tag is `breg_` followed by `purpose`, so the statement names the check it
/// replaces wherever an operator reads it.
#[cfg(feature = "runtime")]
fn replace_inline_field_check_statement(
    entity: &CompiledEntity,
    names: &crate::physical_names::EntityPhysicalNames,
    field: &crate::model::CompiledField,
    purpose: &str,
) -> Option<DdlStatement> {
    if field.encryption.is_some() {
        return None;
    }
    let table = quote_literal(&entity.physical_table);
    let alter = match field_check(&quote_identifier(&field.physical_name), &field.field_type) {
        Some(check) => format!(
            "EXECUTE format('ALTER TABLE registry_data.%I DROP CONSTRAINT %I, ADD CONSTRAINT %I CHECK (%s)', {table}, check_name, check_name, {check});",
            check = quote_literal(&check),
        ),
        None => format!(
            "EXECUTE format('ALTER TABLE registry_data.%I DROP CONSTRAINT %I', {table}, check_name);"
        ),
    };
    let named_constraints = names
        .constraints
        .values()
        .cloned()
        .chain([temporal_order_constraint_name(&entity.id)])
        .chain(
            field
                .pattern
                .is_some()
                .then(|| field_pattern_constraint_name(&entity.id, &field.id)),
        )
        .chain(field.required_when.is_some().then(|| {
            crate::predicate::field_rule_constraint_name(&entity.id, &field.id, "required-when")
        }))
        .chain(field.allowed_when.is_some().then(|| {
            crate::predicate::field_rule_constraint_name(&entity.id, &field.id, "allowed-when")
        }))
        .collect::<BTreeSet<_>>()
        .iter()
        .map(|name| quote_literal(name))
        .collect::<Vec<_>>()
        .join(", ");
    Some(DdlStatement {
        id: format!("entity.{}.field.{}.{purpose}", entity.id, field.id),
        kind: DdlStatementKind::Constraint,
        sql: format!(
            "DO $breg_{purpose}$\n\
             DECLARE\n\
             \x20   check_name name;\n\
             BEGIN\n\
             \x20   SELECT c.conname INTO STRICT check_name\n\
             \x20   FROM pg_catalog.pg_constraint c\n\
             \x20   JOIN pg_catalog.pg_class t ON t.oid = c.conrelid\n\
             \x20   JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace\n\
             \x20   JOIN pg_catalog.pg_attribute a ON a.attrelid = t.oid AND a.attname = {column}\n\
             \x20   WHERE n.nspname = 'registry_data' AND t.relname = {table}\n\
             \x20     AND c.contype = 'c' AND c.conkey = ARRAY[a.attnum]\n\
             \x20     AND c.conname <> ALL (ARRAY[{named_constraints}]::name[]);\n\
             \x20   {alter}\n\
             END\n\
             $breg_{purpose}$",
            column = quote_literal(&field.physical_name),
        ),
    })
}

/// Required fields added to existing tables are backfilled before NOT NULL.
#[cfg(feature = "runtime")]
fn added_column_defers_not_null(
    _entity: &CompiledEntity,
    field: &crate::model::CompiledField,
) -> bool {
    field.required
}

/// The blind-index sibling column a successor adds beside an encrypted
/// envelope. It arrives empty and stays nullable; the reviewed backfill
/// populates it.
#[cfg(feature = "runtime")]
pub(crate) fn add_blind_index_column_statement(
    entity: &CompiledEntity,
    field: &crate::model::CompiledField,
) -> DdlStatement {
    let blind = field
        .encryption
        .as_ref()
        .and_then(|encryption| encryption.blind_index.as_ref())
        .expect("statement is emitted only for a field with a declared lookup");
    DdlStatement {
        id: format!("entity.{}.field.{}.lookup-column", entity.id, field.id),
        kind: DdlStatementKind::Column,
        sql: format!(
            "ALTER TABLE registry_data.{} ADD COLUMN {} bytea",
            quote_identifier(&entity.physical_table),
            quote_identifier(&blind.physical_name)
        ),
    }
}

fn column_definition_for_entity(
    _entity: &CompiledEntity,
    field: &crate::model::CompiledField,
) -> String {
    column_definition(field, true)
}

fn column_definition(field: &crate::model::CompiledField, inline_requiredness: bool) -> String {
    let identifier = quote_identifier(&field.physical_name);
    // An encrypted field persists an opaque envelope: the plaintext SQL type
    // and its type-specific CHECKs cannot apply to ciphertext. Requiredness
    // still applies exactly as it does to plaintext columns.
    let encrypted = field.encryption.is_some();
    let mut column = format!(
        "{} {}",
        identifier,
        if encrypted {
            "bytea".to_owned()
        } else {
            sql_type(&field.field_type)
        }
    );
    if !encrypted
        && matches!(
            &field.field_type,
            FieldTypeSource::String { .. }
                | FieldTypeSource::Text { .. }
                | FieldTypeSource::VocabularyCode { .. }
        )
    {
        column.push_str(" COLLATE ");
        column.push_str(GENERATED_TEXT_COLLATION);
    }
    let required = field.required && inline_requiredness;
    if required {
        column.push_str(" NOT NULL");
    }
    if !encrypted {
        if let Some(check) = field_check(&identifier, &field.field_type) {
            column.push_str(" CHECK (");
            column.push_str(&check);
            column.push(')');
        }
    }
    column
}

fn spatial_bbox_table_privileges(entity: &CompiledEntity) -> BTreeSet<TablePrivilege> {
    if spatial_bbox_geometry_field(entity).is_none() {
        BTreeSet::new()
    } else {
        BTreeSet::from([TablePrivilege::Select])
    }
}

fn runtime_privileges(
    entity: &CompiledEntity,
    entities: &BTreeMap<String, CompiledEntity>,
    actions: &CompiledActionInventory,
    membership_probes: &[crate::membership::MembershipProbe<'_>],
    locks: MembershipLocks,
) -> BTreeSet<TablePrivilege> {
    let operations = entity
        .access_profiles
        .values()
        .flat_map(|profile| profile.operations.iter().copied())
        .collect::<BTreeSet<_>>();
    let mut privileges = BTreeSet::new();
    if operations.iter().any(|operation| {
        matches!(
            operation,
            Operation::Get
                | Operation::Lookup
                | Operation::List
                | Operation::Batch
                | Operation::Revisions
                | Operation::Snapshot
                | Operation::Reference
        )
    }) || path_select_entities(entities).contains(&entity.id)
        || (locks == MembershipLocks::Current && entity.membership.is_some())
        || membership_probes
            .iter()
            .any(|probe| probe.boundary.membership_entity == entity.id)
        || entities.values().any(|root| {
            root.consent_requirements
                .values()
                .flatten()
                .any(|requirement| requirement.record == entity.id)
        })
    {
        privileges.insert(TablePrivilege::Select);
    }
    if profile_inserts(&operations) {
        privileges.insert(TablePrivilege::Insert);
        privileges.insert(TablePrivilege::Select);
    }
    if operations
        .iter()
        .any(|operation| matches!(operation, Operation::Patch | Operation::Tombstone))
    {
        privileges.insert(TablePrivilege::Update);
    }
    for action in &actions.actions {
        for target_use in &action.target_uses {
            if target_use.entity_id != entity.id {
                continue;
            }
            privileges.insert(TablePrivilege::Select);
            match target_use.operation {
                Operation::Create => {
                    privileges.insert(TablePrivilege::Insert);
                }
                Operation::Patch => {
                    privileges.insert(TablePrivilege::Update);
                }
                Operation::Invoke if target_use.fields.is_empty() => {
                    privileges.insert(TablePrivilege::Update);
                }
                _ => {}
            }
        }
    }
    privileges
}

fn policies(
    entity: &CompiledEntity,
    entities: &BTreeMap<String, CompiledEntity>,
    actions: &CompiledActionInventory,
    membership_probes: &[crate::membership::MembershipProbe<'_>],
    locks: MembershipLocks,
) -> Vec<DdlPolicy> {
    let mut policies = Vec::new();
    for profile in entity.access_profiles.values() {
        for command in [
            PolicyCommand::Select,
            PolicyCommand::Insert,
            PolicyCommand::Update,
        ] {
            if !profile_supports_command(&profile.operations, command) {
                continue;
            }
            let mut authority = policy_authority_expression(entity, profile);
            if command == PolicyCommand::Select
                && profile.operations.contains(&Operation::Reference)
            {
                authority = format!(
                    "({authority}) AND (SELECT current_setting('{REFERENCE_PROBE_ENTITY_SETTING}', true) = {})",
                    quote_literal(&entity.id),
                );
            }
            let (using_expression, check_expression) = match command {
                PolicyCommand::Select => (
                    Some(format!("({authority}) AND (record_lifecycle = 'active')")),
                    None,
                ),
                PolicyCommand::Insert => (
                    None,
                    Some(format!("({authority}) AND record_lifecycle = 'active'")),
                ),
                PolicyCommand::Update => {
                    let lifecycle_check = if profile.operations.contains(&Operation::Tombstone) {
                        "record_lifecycle IN ('active', 'tombstoned')"
                    } else {
                        "record_lifecycle = 'active'"
                    };
                    (
                        Some(format!("({authority}) AND record_lifecycle = 'active'")),
                        Some(format!("({authority}) AND {lifecycle_check}")),
                    )
                }
                PolicyCommand::All => unreachable!("profile policies are per command"),
            };
            policies.push(DdlPolicy {
                permissive: true,
                name: policy_name(&entity.id, &profile.id, command),
                command,
                access_profile: profile.id.clone(),
                applies_to: record_policy_role(entity, &profile.id, locks),
                using_expression,
                check_expression,
            });
        }
        if profile_inserts(&profile.operations)
            && !profile_supports_command(&profile.operations, PolicyCommand::Select)
        {
            let authority = policy_authority_expression(entity, profile);
            policies.push(DdlPolicy {
                permissive: true,
                name: create_returning_policy_name(&entity.id, &profile.id),
                command: PolicyCommand::Select,
                access_profile: profile.id.clone(),
                applies_to: record_policy_role(entity, &profile.id, locks),
                using_expression: Some(format!(
                    "({authority}) AND record_lifecycle = 'active' AND (SELECT COALESCE(NULLIF(current_setting('registry.created_entity_id', true), '') = {}, false)) AND {}",
                    quote_literal(&entity.id),
                    uuid_equality_scalar(
                        RECORD_ID_COLUMN,
                        "SELECT NULLIF(current_setting('registry.created_record_id', true), '') AS v",
                        "_ctx.v",
                        None,
                    ),
                )),
                check_expression: None,
            });
        }
    }
    policies.extend(membership_source_policies(entity, membership_probes, locks));
    policies.extend(consent_source_policies(entity, entities, locks));
    policies.extend(read_path_policies_for_table(entity, entities, locks));
    policies.extend(immediate_action_target_policies_for_table(
        entity, actions, locks,
    ));
    policies.extend(proposal::target_policies(entity, actions, locks));
    policies.extend(spatial_bbox_select_policies(entity));
    policies.extend(disclosure_record_policies(entity, entities));
    policies.extend(hierarchy_move_count_policies(entity, entities));
    policies
}

/// One policy per hierarchy this Record type refers to, for the
/// `SECURITY DEFINER` move-count function alone. It names the owner that the
/// function runs as, so no request role ever evaluates it.
fn hierarchy_move_count_policies(
    entity: &CompiledEntity,
    entities: &BTreeMap<String, CompiledEntity>,
) -> Vec<DdlPolicy> {
    crate::hierarchy::referenced_hierarchy_entities(entity, entities)
        .into_iter()
        .map(|hierarchy_id| DdlPolicy {
            name: crate::hierarchy::move_count_policy_name(&entity.id, &hierarchy_id),
            permissive: true,
            command: PolicyCommand::Select,
            access_profile: String::new(),
            applies_to: DdlPolicyRole::Owner,
            using_expression: Some(crate::hierarchy::move_count_policy_using_sql(&hierarchy_id)),
            check_expression: None,
        })
        .collect()
}

/// Return the ungrouped legacy Proposal target policies emitted by v0.58-v0.60.
#[doc(hidden)]
pub fn legacy_proposal_policies(
    entity: &CompiledEntity,
    actions: &CompiledActionInventory,
) -> Vec<DdlPolicy> {
    proposal::legacy_target_policies(entity, actions)
}

/// One restrictive policy per `record` disclosure condition. It names no role,
/// so it binds every role that reads the table, the spatial bbox role included.
fn disclosure_record_policies(
    entity: &CompiledEntity,
    entities: &BTreeMap<String, CompiledEntity>,
) -> Vec<DdlPolicy> {
    let hierarchy_ids = crate::hierarchy::referenced_hierarchy_entities(entity, entities);
    entity
        .disclosure_conditions
        .iter()
        .filter(|condition| condition.withhold == DisclosureWithhold::Record)
        .map(|condition| DdlPolicy {
            name: disclosure_policy_name(&entity.id, &condition.id),
            permissive: false,
            command: PolicyCommand::All,
            access_profile: String::new(),
            applies_to: DdlPolicyRole::Public,
            using_expression: Some(crate::disclosure::record_guard_sql_with_hierarchy_counts(
                entity,
                condition,
                &hierarchy_ids,
            )),
            check_expression: None,
        })
        .collect()
}

pub(crate) fn disclosure_policy_name(entity_id: &str, condition_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"breg/disclosure-rls-policy/v1");
    for value in [entity_id, condition_id] {
        hasher.update((value.len() as u64).to_be_bytes());
        hasher.update(value.as_bytes());
    }
    format!("registry_disclosure_{}", hex_prefix(&hasher.finalize(), 20))
}

fn membership_source_policies(
    entity: &CompiledEntity,
    probes: &[crate::membership::MembershipProbe<'_>],
    locks: MembershipLocks,
) -> Vec<DdlPolicy> {
    let mut policies = Vec::new();
    for probe in probes
        .iter()
        .filter(|probe| probe.boundary.membership_entity == entity.id)
    {
        let applies_to = if locks == MembershipLocks::Current {
            DdlPolicyRole::PolicyRoles(probe.roles.clone())
        } else {
            DdlPolicyRole::Runtime
        };
        let select = DdlPolicy {
            permissive: true,
            name: format!("registry_{}", probe.name),
            command: PolicyCommand::Select,
            access_profile: probe.profile.to_owned(),
            applies_to,
            using_expression: Some(format!(
                "({}) AND ({})",
                crate::membership::source_guard(&probe.name, probe.profile),
                crate::membership::source_predicate(
                    probe,
                    &quote_identifier(&entity.physical_table)
                )
            )),
            check_expression: None,
        };
        if probe.locks {
            policies.push(DdlPolicy {
                name: format!("{}_update", select.name),
                command: PolicyCommand::Update,
                check_expression: Some("false".to_owned()),
                ..select.clone()
            });
        }
        policies.push(select);
    }
    if let Some(declaration) = entity.membership.as_ref() {
        if !declaration.profiles.is_empty() {
            if let Some(predicate) = crate::membership::parties_source_predicate(
                entity,
                &quote_identifier(&entity.physical_table),
            ) {
                let name = crate::membership::parties_function_name(&entity.id);
                let applies_to = if locks == MembershipLocks::Current {
                    DdlPolicyRole::policy_roles(
                        declaration.profiles.iter().map(PolicyRoleKey::record),
                    )
                } else {
                    DdlPolicyRole::Runtime
                };
                policies.push(DdlPolicy {
                    permissive: true,
                    name: format!("registry_{name}"),
                    command: PolicyCommand::Select,
                    access_profile: declaration
                        .profiles
                        .iter()
                        .next()
                        .cloned()
                        .unwrap_or_default(),
                    applies_to,
                    using_expression: Some(format!(
                        "({}) AND ({predicate})",
                        crate::membership::source_profiles_guard(&name, &declaration.profiles),
                    )),
                    check_expression: None,
                });
            }
        }
    }
    policies
}

/// One SELECT policy per consent probe reading this consent table. It has no
/// decision, validity or boundary filter: the probe's query restricts to the
/// key, and hiding revokes here would resurrect withdrawn consent.
fn consent_source_policies(
    entity: &CompiledEntity,
    entities: &BTreeMap<String, CompiledEntity>,
    locks: MembershipLocks,
) -> Vec<DdlPolicy> {
    let mut policies = Vec::new();
    for root in entities.values() {
        for (profile, requirements) in &root.consent_requirements {
            for (index, requirement) in requirements.iter().enumerate() {
                if requirement.record != entity.id {
                    continue;
                }
                let applies_to = if locks == MembershipLocks::Current {
                    DdlPolicyRole::policy_role(PolicyRoleKey::record(profile))
                } else {
                    DdlPolicyRole::Runtime
                };
                policies.push(DdlPolicy {
                    permissive: true,
                    name: format!(
                        "registry_{}",
                        crate::consent::function_name(&root.id, profile, index)
                    ),
                    command: PolicyCommand::Select,
                    access_profile: profile.clone(),
                    applies_to,
                    using_expression: Some(format!(
                        "({}) AND ({})",
                        crate::consent::source_guard(&root.id, profile, index),
                        crate::consent::source_predicate(&quote_identifier(&entity.physical_table))
                    )),
                    check_expression: None,
                });
            }
        }
    }
    policies
}

fn spatial_bbox_select_policies(entity: &CompiledEntity) -> Vec<DdlPolicy> {
    let mut policies = Vec::new();
    let Some(geojson) = entity.geojson.as_ref() else {
        return policies;
    };
    for profile in entity.access_profiles.values() {
        if !profile.operations.contains(&Operation::List) {
            continue;
        }
        let Some(bbox) = profile
            .spatial_queries
            .as_ref()
            .and_then(|spatial| spatial.bbox.as_ref())
        else {
            continue;
        };
        let geometry_field = &geojson.geometry_field;
        let spatial = spatial_bbox_predicate(entity, geometry_field, bbox);
        policies.push(DdlPolicy {
            permissive: true,
            name: spatial_bbox_policy_name(&entity.id, &profile.id),
            command: PolicyCommand::Select,
            access_profile: profile.id.clone(),
            applies_to: DdlPolicyRole::SpatialBbox,
            using_expression: Some(format!(
                "({}) AND record_lifecycle = 'active' AND ({spatial})",
                policy_authority_expression(entity, profile),
            )),
            check_expression: None,
        });
    }
    policies
}

pub(crate) fn spatial_candidate_view_statement(entity: &CompiledEntity) -> Option<DdlStatement> {
    let predicates = spatial_candidate_predicates(entity);
    if predicates.is_empty() {
        return None;
    }
    Some(DdlStatement {
        id: format!("entity.{}.spatial-candidates-view", entity.id),
        kind: DdlStatementKind::View,
        sql: format!(
            "CREATE VIEW registry_context.{}
             WITH (security_invoker=false, security_barrier=true)
             AS SELECT record_id AS id
                  FROM registry_data.{}
                 WHERE {}",
            quote_identifier(&spatial_candidate_view_name(&entity.id)),
            quote_identifier(&entity.physical_table),
            predicates.join(" OR "),
        ),
    })
}

#[cfg(feature = "runtime")]
pub(crate) fn drop_spatial_candidate_view_statement(
    entity: &CompiledEntity,
) -> Option<DdlStatement> {
    spatial_candidate_view_statement(entity).map(|_| DdlStatement {
        id: format!("entity.{}.spatial-candidates-view.drop", entity.id),
        kind: DdlStatementKind::View,
        sql: format!(
            "DROP VIEW IF EXISTS registry_context.{}",
            quote_identifier(&spatial_candidate_view_name(&entity.id)),
        ),
    })
}

fn spatial_candidate_predicates(entity: &CompiledEntity) -> Vec<String> {
    let Some(geojson) = entity.geojson.as_ref() else {
        return Vec::new();
    };
    let geometry_field = &geojson.geometry_field;
    entity
        .access_profiles
        .values()
        .filter_map(|profile| {
            let bbox = profile
                .spatial_queries
                .as_ref()
                .and_then(|spatial| spatial.bbox.as_ref())?;
            if !profile.operations.contains(&Operation::List) {
                return None;
            }
            Some(format!(
                "(({}) AND record_lifecycle = 'active' AND ({}))",
                policy_authority_expression(entity, profile),
                spatial_bbox_predicate(entity, geometry_field, bbox),
            ))
        })
        .collect()
}

fn spatial_bbox_predicate(
    entity: &CompiledEntity,
    geometry_field: &str,
    bbox: &crate::contract::SpatialBboxPermissionSource,
) -> String {
    let geometry = quote_identifier(&spatial_geometry_column_name(&entity.id, geometry_field));
    let west = "NULLIF(current_setting('registry.bbox_west', true), '')::numeric";
    let south = "NULLIF(current_setting('registry.bbox_south', true), '')::numeric";
    let east = "NULLIF(current_setting('registry.bbox_east', true), '')::numeric";
    let north = "NULLIF(current_setting('registry.bbox_north', true), '')::numeric";
    // Points already promise exact numeric bbox edge checks. The PostGIS
    // predicate uses doubles, so retain that residual on Point fields.
    let point_residual = if matches!(
        entity.fields[geometry_field].field_type,
        FieldTypeSource::Crs84Point { .. }
    ) {
        let source = quote_identifier(&entity.fields[geometry_field].physical_name);
        format!(
            "
         AND ({source} -> 'coordinates' ->> 0)::numeric >= {west}
         AND ({source} -> 'coordinates' ->> 0)::numeric <= {east}
         AND ({source} -> 'coordinates' ->> 1)::numeric >= {south}
         AND ({source} -> 'coordinates' ->> 1)::numeric <= {north}"
        )
    } else {
        String::new()
    };
    format!(
        "{geometry} IS NOT NULL
         AND ({east} - {west}) BETWEEN 0 AND {}
         AND ({north} - {south}) BETWEEN 0 AND {}
         AND {geometry} OPERATOR({POSTGIS_EXTENSION_SCHEMA}.&&) registry_context.{SPATIAL_BBOX_FUNCTION_NAME}()
         AND {POSTGIS_EXTENSION_SCHEMA}.ST_Intersects({geometry}, registry_context.{SPATIAL_BBOX_FUNCTION_NAME}()){point_residual}",
        bbox.maximum_longitude_span_degrees,
        bbox.maximum_latitude_span_degrees,
    )
}

/// A profile inserts rows through `create`, or through `import` chunks of a
/// durable ingestion run. Neither grants a standing read: a create-only
/// profile reads back only the row it just created.
fn profile_inserts(operations: &BTreeSet<Operation>) -> bool {
    operations.contains(&Operation::Create) || operations.contains(&Operation::Import)
}

fn profile_supports_command(operations: &BTreeSet<Operation>, command: PolicyCommand) -> bool {
    match command {
        // A reference grant serves no read route, but a direct write naming a
        // record reads it under this policy to check the caller's reach.
        PolicyCommand::Select => operations.iter().any(|operation| {
            matches!(
                operation,
                Operation::Get
                    | Operation::Lookup
                    | Operation::List
                    | Operation::Batch
                    | Operation::Revisions
                    | Operation::Snapshot
                    | Operation::Reference
            )
        }),
        PolicyCommand::Insert => profile_inserts(operations),
        PolicyCommand::Update => operations
            .iter()
            .any(|operation| matches!(operation, Operation::Patch | Operation::Tombstone)),
        PolicyCommand::All => true,
    }
}

/// Whether a grant with these operations carries the row-security policy that
/// lets its profile's requests read the record type's rows, as derived SQL
/// does through `registry_source`.
pub(crate) fn grant_reads_rows(operations: &BTreeSet<Operation>) -> bool {
    profile_supports_command(operations, PolicyCommand::Select)
}

fn path_select_entities(entities: &BTreeMap<String, CompiledEntity>) -> BTreeSet<String> {
    let mut selected = BTreeSet::new();
    for source in entities.values() {
        for profile in source.access_profiles.values() {
            for grant in &profile.read_paths {
                let Some(path) = source.read_paths.get(&grant.path) else {
                    continue;
                };
                selected.insert(source.id.clone());
                selected.insert(path.through.clone());
                selected.insert(path.to.clone());
            }
        }
    }
    selected
}

fn read_path_policies_for_table(
    table_entity: &CompiledEntity,
    entities: &BTreeMap<String, CompiledEntity>,
    locks: MembershipLocks,
) -> Vec<DdlPolicy> {
    let mut policies = Vec::new();
    for source in entities.values() {
        for profile in source.access_profiles.values() {
            for grant in &profile.read_paths {
                let Some(path) = source.read_paths.get(&grant.path) else {
                    continue;
                };
                if table_entity.id == source.id {
                    policies.push(read_path_source_policy(table_entity, profile, path, locks));
                } else if table_entity.id == path.through {
                    policies.push(read_path_through_policy(
                        table_entity,
                        source,
                        profile,
                        path,
                        locks,
                    ));
                } else if table_entity.id == path.to {
                    let Some(through) = entities.get(&path.through) else {
                        continue;
                    };
                    policies.push(read_path_target_policy(
                        table_entity,
                        through,
                        source,
                        profile,
                        path,
                        locks,
                    ));
                }
            }
        }
    }
    policies
}

fn read_path_source_policy(
    source: &CompiledEntity,
    profile: &crate::contract::AccessProfileSource,
    path: &crate::model::CompiledReadPath,
    locks: MembershipLocks,
) -> DdlPolicy {
    let root_id_eq = uuid_equality_scalar(
        RECORD_ID_COLUMN,
        "SELECT NULLIF(current_setting('registry.read_path_root_id', true), '') AS v",
        "_ctx.v",
        None,
    );
    let authority = policy_authority_expression(source, profile);
    let setting = read_path_setting_expression(path);
    // A consent probe scans the consent table once per query that reaches
    // it, so the path's own setting is tested first, as `IS TRUE` because an
    // unset path is NULL and AND only stops early on false: a query outside
    // this path never runs that scan. Without a consent probe the order is
    // left as it was, so the DDL of registries without consent is unchanged.
    let using_expression = if crate::consent::requirements(source, &profile.id).is_empty() {
        format!("({authority}) AND {setting} AND {root_id_eq} AND record_lifecycle = 'active'")
    } else {
        format!(
            "({setting}) IS TRUE AND ({authority}) AND {root_id_eq} AND record_lifecycle = 'active'"
        )
    };
    DdlPolicy {
        permissive: true,
        name: read_path_policy_name(&source.id, &source.id, &profile.id, &path.id, "source"),
        command: PolicyCommand::Select,
        access_profile: profile.id.clone(),
        applies_to: if locks == MembershipLocks::Current {
            DdlPolicyRole::policy_role(PolicyRoleKey::record(&profile.id))
        } else {
            DdlPolicyRole::Public
        },
        using_expression: Some(using_expression),
        check_expression: None,
    }
}

fn read_path_through_policy(
    through: &CompiledEntity,
    source: &CompiledEntity,
    profile: &crate::contract::AccessProfileSource,
    path: &crate::model::CompiledReadPath,
    locks: MembershipLocks,
) -> DdlPolicy {
    let source_ref = field_name(through, &path.source_ref);
    let root_id_eq = uuid_equality_scalar(
        &source_ref,
        "SELECT NULLIF(current_setting('registry.read_path_root_id', true), '') AS v",
        "_ctx.v",
        None,
    );
    let source_authority =
        policy_authority_expression_for_alias(source, profile, Some("path_source"));
    DdlPolicy {
        permissive: true,
        name: read_path_policy_name(&through.id, &source.id, &profile.id, &path.id, "through"),
        command: PolicyCommand::Select,
        access_profile: profile.id.clone(),
        applies_to: if locks == MembershipLocks::Current {
            DdlPolicyRole::policy_role(PolicyRoleKey::record(&profile.id))
        } else {
            DdlPolicyRole::Public
        },
        using_expression: Some(format!(
            "({}) AND {} AND record_lifecycle = 'active' AND {root_id_eq}
             AND EXISTS (
                 SELECT 1
                   FROM registry_data.{} AS path_source
                  WHERE path_source.record_id = {source_ref}
                    AND path_source.record_lifecycle = 'active'
                    AND ({source_authority})
             )",
            session_authority_expression(profile),
            read_path_setting_expression(path),
            quote_identifier(&source.physical_table),
        )),
        check_expression: None,
    }
}

fn read_path_target_policy(
    target: &CompiledEntity,
    through: &CompiledEntity,
    source: &CompiledEntity,
    profile: &crate::contract::AccessProfileSource,
    path: &crate::model::CompiledReadPath,
    locks: MembershipLocks,
) -> DdlPolicy {
    let through_source_ref = format!("path_edge.{}", field_name(through, &path.source_ref));
    let through_target_ref = format!("path_edge.{}", field_name(through, &path.target_ref));
    let target_table = quote_identifier(&target.physical_table);
    let target_record_id =
        field_name_with_alias(target, &target.canonical_id.id, Some(target_table.as_str()));
    let root_id_eq = uuid_equality_scalar(
        &through_source_ref,
        "SELECT NULLIF(current_setting('registry.read_path_root_id', true), '') AS v",
        "_ctx.v",
        None,
    );
    let source_authority =
        policy_authority_expression_for_alias(source, profile, Some("path_source"));
    DdlPolicy {
        permissive: true,
        name: read_path_policy_name(&target.id, &source.id, &profile.id, &path.id, "target"),
        command: PolicyCommand::Select,
        access_profile: profile.id.clone(),
        applies_to: if locks == MembershipLocks::Current {
            DdlPolicyRole::policy_role(PolicyRoleKey::record(&profile.id))
        } else {
            DdlPolicyRole::Public
        },
        using_expression: Some(format!(
            "({}) AND {} AND record_lifecycle = 'active'
             AND EXISTS (
                 SELECT 1
                   FROM registry_data.{} AS path_edge
                   JOIN registry_data.{} AS path_source
                     ON path_source.record_id = {through_source_ref}
                  WHERE {through_target_ref} = {target_record_id}
                    AND {root_id_eq}
                    AND path_edge.record_lifecycle = 'active'
                    AND path_source.record_lifecycle = 'active'
                    AND ({source_authority})
             )",
            session_authority_expression(profile),
            read_path_setting_expression(path),
            quote_identifier(&through.physical_table),
            quote_identifier(&source.physical_table),
        )),
        check_expression: None,
    }
}

fn read_path_setting_expression(path: &crate::model::CompiledReadPath) -> String {
    format!(
        "(SELECT COALESCE(NULLIF(current_setting('registry.read_path_id', true), '') = {}, false))",
        quote_literal(&path.id)
    )
}

fn immediate_action_target_policies_for_table(
    target_entity: &CompiledEntity,
    actions: &CompiledActionInventory,
    locks: MembershipLocks,
) -> Vec<DdlPolicy> {
    let mut policies = Vec::new();
    for action in &actions.actions {
        if action.execution.is_proposal() {
            continue;
        }
        let target_effects = action
            .effects
            .iter()
            .filter(|effect| effect.target.entity_id == target_entity.id)
            .collect::<Vec<_>>();
        let mut emitted_profiles = BTreeSet::new();
        for grant in action.permissions.iter().filter(|grant| {
            grant.operations.contains(&Operation::Invoke)
                && grant
                    .targets
                    .iter()
                    .any(|target| target.entity_id == target_entity.id)
        }) {
            if !emitted_profiles.insert(grant.profile_id.as_str()) || target_effects.is_empty() {
                continue;
            }
            let first_policy = policies.len();
            let expressions = immediate_action_application_expressions(
                target_entity,
                action,
                &target_effects,
                &grant.profile_id,
            );
            let select_expression = expressions
                .iter()
                .map(|(_, expression)| format!("({expression} AND record_lifecycle = 'active')"))
                .collect::<Vec<_>>()
                .join(" OR ");
            policies.push(DdlPolicy {
                permissive: true,
                name: immediate_action_policy_name(
                    &action.id,
                    &target_entity.id,
                    &grant.profile_id,
                    PolicyCommand::Select,
                ),
                command: PolicyCommand::Select,
                access_profile: grant.profile_id.clone(),
                applies_to: action_policy_role(target_entity, &grant.profile_id, locks),
                using_expression: Some(select_expression),
                check_expression: None,
            });

            let write_context = immediate_action_write_context_scalar();
            let lock_context = immediate_action_lock_context_scalar();
            let expected_revision = bigint_value_scalar(
                IMMEDIATE_ACTION_CTX_FROM,
                "_ctx.ctx ->> 'expectedRevision'",
                Some("jsonb_typeof(_ctx.ctx) = 'object'"),
            );
            let create_expressions = expressions
                .iter()
                .filter(|(operation, _)| *operation == Operation::Create)
                .map(|(_, expression)| {
                    format!("({expression} AND record_lifecycle = 'active' AND {write_context})")
                })
                .collect::<Vec<_>>();
            if !create_expressions.is_empty() {
                policies.push(DdlPolicy {
                    permissive: true,
                    name: immediate_action_policy_name(
                        &action.id,
                        &target_entity.id,
                        &grant.profile_id,
                        PolicyCommand::Insert,
                    ),
                    command: PolicyCommand::Insert,
                    access_profile: grant.profile_id.clone(),
                    applies_to: action_policy_role(target_entity, &grant.profile_id, locks),
                    using_expression: None,
                    check_expression: Some(create_expressions.join(" OR ")),
                });
            }
            let patch_expressions = expressions
                .iter()
                .filter(|(operation, _)| *operation == Operation::Patch)
                .map(|(_, expression)| expression)
                .collect::<Vec<_>>();
            if !patch_expressions.is_empty() {
                let writable = patch_expressions
                    .iter()
                    .map(|expression| {
                        format!(
                            "({expression} AND record_lifecycle = 'active' AND {write_context})"
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(" OR ");
                let current = patch_expressions
                    .iter()
                    .map(|expression| {
                        format!(
                            "({expression} AND record_lifecycle = 'active' AND {write_context} AND record_revision = {expected_revision})"
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(" OR ");
                let lockable = patch_expressions
                    .iter()
                    .map(|expression| {
                        format!("({expression} AND record_lifecycle = 'active' AND {lock_context})")
                    })
                    .collect::<Vec<_>>()
                    .join(" OR ");
                policies.push(DdlPolicy {
                    permissive: true,
                    name: immediate_action_policy_name(
                        &action.id,
                        &target_entity.id,
                        &grant.profile_id,
                        PolicyCommand::Update,
                    ),
                    command: PolicyCommand::Update,
                    access_profile: grant.profile_id.clone(),
                    applies_to: action_policy_role(target_entity, &grant.profile_id, locks),
                    using_expression: Some(format!("({current}) OR ({lockable})")),
                    check_expression: Some(writable),
                });
            }
            append_action_target_probes(target_entity, grant, &mut policies[first_policy..]);
        }

        for target_use in action.target_uses.iter().filter(|target_use| {
            target_use.entity_id == target_entity.id
                && (target_use.operation == Operation::Get
                    || (target_use.operation == Operation::Invoke && target_use.fields.is_empty()))
                && matches!(
                    &target_use.source,
                    CompiledActionTargetUseSource::Input { .. }
                )
        }) {
            let CompiledActionTargetUseSource::Input { input } = &target_use.source else {
                continue;
            };
            for grant in action.permissions.iter().filter(|grant| {
                grant.operations.contains(&Operation::Invoke)
                    && grant
                        .targets
                        .iter()
                        .any(|target| target.entity_id == target_entity.id)
            }) {
                let first_policy = policies.len();
                let expression = immediate_action_link_expression(
                    target_entity,
                    action,
                    target_use,
                    input,
                    &grant.profile_id,
                );
                policies.push(DdlPolicy {
                    permissive: true,
                    name: immediate_action_link_policy_name(
                        &action.id,
                        &target_entity.id,
                        &grant.profile_id,
                        input,
                    ),
                    command: PolicyCommand::Select,
                    access_profile: grant.profile_id.clone(),
                    applies_to: action_policy_role(target_entity, &grant.profile_id, locks),
                    using_expression: Some(format!("{expression} AND record_lifecycle = 'active'")),
                    check_expression: None,
                });
                policies.push(DdlPolicy {
                    permissive: true,
                    name: immediate_action_link_lock_policy_name(
                        &action.id,
                        &target_entity.id,
                        &grant.profile_id,
                        input,
                    ),
                    command: PolicyCommand::Update,
                    access_profile: grant.profile_id.clone(),
                    applies_to: action_policy_role(target_entity, &grant.profile_id, locks),
                    using_expression: Some(format!("{expression} AND record_lifecycle = 'active'")),
                    check_expression: Some("false".to_owned()),
                });
                append_action_target_probes(target_entity, grant, &mut policies[first_policy..]);
            }
        }
    }
    policies
}

fn append_action_target_probes(
    entity: &CompiledEntity,
    grant: &crate::model::CompiledActionPermission,
    policies: &mut [DdlPolicy],
) {
    if let Some(target) = grant
        .entity_target_locks()
        .find(|target| target.entity_id == entity.id)
    {
        crate::membership::append_target_probes(
            entity,
            &grant.profile_id,
            &target.membership_boundaries,
            policies,
        );
    }
}

const UUID_REGEX: &str = "'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'";

/// Guard a text expression before casting to `bigint`, rejecting values above
/// PostgreSQL `i64::MAX` (`9223372036854775807`) so malformed inputs yield
/// `NULL` instead of raising SQLSTATE `22003`.
pub(crate) fn bigint_range_guard(expr: &str) -> String {
    format!(
        "(({expr}) ~ '^[0-9]{{1,18}}$' OR (({expr}) ~ '^[0-9]{{19}}$' AND ({expr}) <= '9223372036854775807'))"
    )
}
const ROW_BOUNDARIES_CTX_FROM: &str =
    "SELECT NULLIF(current_setting('registry.row_boundaries', true), '')::jsonb AS rb";
const IMMEDIATE_ACTION_CTX_FROM: &str =
    "SELECT NULLIF(current_setting('registry.immediate_action_target_context', true), '')::jsonb AS ctx";
const IMMEDIATE_ACTION_LINK_CTX_FROM: &str =
    "SELECT NULLIF(current_setting('registry.immediate_action_link_context', true), '')::jsonb AS ctx";

pub(super) fn uuid_equality_scalar(
    column: &str,
    from_select: &str,
    json_expr: &str,
    extra_guard: Option<&str>,
) -> String {
    let guard = match extra_guard {
        Some(extra) => format!("({extra}) AND ({json_expr}) ~* {UUID_REGEX}"),
        None => format!("({json_expr}) ~* {UUID_REGEX}"),
    };
    format!(
        "{column} = (SELECT CASE WHEN {guard} THEN ({json_expr})::uuid END FROM ({from_select}) AS _ctx)"
    )
}

pub(super) fn bigint_value_scalar(
    from_select: &str,
    json_expr: &str,
    extra_guard: Option<&str>,
) -> String {
    let range_guard = bigint_range_guard(json_expr);
    let guard = match extra_guard {
        Some(extra) => format!("({extra}) AND {range_guard}"),
        None => range_guard,
    };
    format!(
        "(SELECT CASE WHEN {guard} THEN ({json_expr})::bigint END FROM ({from_select}) AS _ctx)"
    )
}

fn immediate_action_application_expressions(
    target_entity: &CompiledEntity,
    action: &CompiledAction,
    effects: &[&CompiledPlanEffect],
    profile_id: &str,
) -> Vec<(Operation, String)> {
    let boundaries = action
        .permissions
        .iter()
        .find(|grant| grant.profile_id == profile_id)
        .and_then(|grant| {
            grant
                .targets
                .iter()
                .find(|target| target.entity_id == target_entity.id)
        })
        .map(|target| target.row_boundaries.as_slice())
        .unwrap_or(&[]);
    let mut remaining = effects.to_vec();
    let mut expressions = Vec::new();
    while let Some(representative) = remaining.first().copied() {
        let compatible = remaining
            .iter()
            .copied()
            .filter(|candidate| action_effects_can_share_target(representative, candidate))
            .collect::<Vec<_>>();
        remaining.retain(|candidate| !action_effects_can_share_target(representative, candidate));
        let mut checks = immediate_action_common_checks(
            target_entity,
            action,
            representative,
            &compatible,
            profile_id,
        );
        checks.extend(row_boundary_context_checks(
            "(_ctx.ctx -> 'targetRowBoundaries')",
            boundaries,
        ));
        let mut parts = vec![
            format!(
                "(SELECT COALESCE(({}), false) FROM ({IMMEDIATE_ACTION_CTX_FROM}) AS _ctx)",
                checks.join(" AND ")
            ),
            uuid_equality_scalar(
                &field_name(target_entity, "id"),
                IMMEDIATE_ACTION_CTX_FROM,
                "_ctx.ctx ->> 'targetRecordId'",
                Some("jsonb_typeof(_ctx.ctx) = 'object'"),
            ),
        ];
        parts.extend(row_boundary_value_predicates(
            IMMEDIATE_ACTION_CTX_FROM,
            "(_ctx.ctx -> 'targetRowBoundaries')",
            target_entity,
            boundaries,
            None,
            Some("jsonb_typeof(_ctx.ctx) = 'object'"),
        ));
        expressions.push((representative.operation, parts.join(" AND ")));
    }
    expressions
}

fn immediate_action_link_expression(
    target_entity: &CompiledEntity,
    action: &CompiledAction,
    target_use: &CompiledActionTargetUse,
    input_id: &str,
    profile_id: &str,
) -> String {
    let boundaries = action
        .permissions
        .iter()
        .find(|grant| grant.profile_id == profile_id)
        .and_then(|grant| {
            grant
                .targets
                .iter()
                .find(|target| target.entity_id == target_entity.id)
        })
        .map(|target| target.row_boundaries.as_slice())
        .unwrap_or(&[]);
    let mut checks = immediate_action_link_common_checks(action, target_use, input_id, profile_id);
    checks.extend(row_boundary_context_checks(
        "(_ctx.ctx -> 'targetRowBoundaries')",
        boundaries,
    ));
    let mut parts = vec![
        format!(
            "(SELECT COALESCE(({}), false) FROM ({IMMEDIATE_ACTION_LINK_CTX_FROM}) AS _ctx)",
            checks.join(" AND ")
        ),
        uuid_equality_scalar(
            &field_name(target_entity, "id"),
            IMMEDIATE_ACTION_LINK_CTX_FROM,
            "_ctx.ctx ->> 'targetRecordId'",
            Some("jsonb_typeof(_ctx.ctx) = 'object'"),
        ),
    ];
    parts.extend(row_boundary_value_predicates(
        IMMEDIATE_ACTION_LINK_CTX_FROM,
        "(_ctx.ctx -> 'targetRowBoundaries')",
        target_entity,
        boundaries,
        None,
        Some("jsonb_typeof(_ctx.ctx) = 'object'"),
    ));
    parts.join(" AND ")
}

fn immediate_action_link_common_checks(
    action: &CompiledAction,
    target_use: &CompiledActionTargetUse,
    input_id: &str,
    profile_id: &str,
) -> Vec<String> {
    let context = "_ctx.ctx";
    vec![
        format!("jsonb_typeof({context}) = 'object'"),
        format!("{context} ->> 'version' = '1'"),
        format!("{context} ->> 'actionId' = {}", quote_literal(&action.id)),
        format!(
            "{context} ->> 'contractFingerprint' = {}",
            quote_literal(&action.definition_revision)
        ),
        format!(
            "{context} ->> 'selectedAccessProfile' = {}",
            quote_literal(profile_id)
        ),
        format!(
            "({context} ->> 'selectedAccessProfile') = NULLIF(current_setting('registry.access_profile', true), '')"
        ),
        format!(
            "({context} ->> 'principal') = NULLIF(current_setting('registry.principal', true), '')"
        ),
        format!(
            "(({context} ->> 'purpose') IS NULL OR ({context} ->> 'purpose') = NULLIF(current_setting('registry.purpose', true), ''))"
        ),
        format!("{context} ->> 'inputId' = {}", quote_literal(input_id)),
        format!(
            "{context} ->> 'targetEntityId' = {}",
            quote_literal(&target_use.entity_id)
        ),
        format!(
            "{context} ->> 'operation' = {}",
            quote_literal(operation_name(target_use.operation))
        ),
        format!(
            "{context} ->> 'activePackageRevision' = NULLIF(current_setting('registry.active_package_revision', true), '')"
        ),
    ]
}

fn immediate_action_common_checks(
    target_entity: &CompiledEntity,
    action: &CompiledAction,
    effect: &CompiledPlanEffect,
    compatible: &[&CompiledPlanEffect],
    profile_id: &str,
) -> Vec<String> {
    let context = "_ctx.ctx";
    vec![
        format!("jsonb_typeof({context}) = 'object'"),
        format!("{context} ->> 'version' = '1'"),
        format!("{context} ->> 'actionId' = {}", quote_literal(&action.id)),
        format!(
            "{context} ->> 'contractFingerprint' = {}",
            quote_literal(&action.definition_revision)
        ),
        format!(
            "{context} ->> 'selectedAccessProfile' = {}",
            quote_literal(profile_id)
        ),
        format!(
            "({context} ->> 'selectedAccessProfile') = NULLIF(current_setting('registry.access_profile', true), '')"
        ),
        format!(
            "({context} ->> 'principal') = NULLIF(current_setting('registry.principal', true), '')"
        ),
        format!(
            "(({context} ->> 'purpose') IS NULL OR ({context} ->> 'purpose') = NULLIF(current_setting('registry.purpose', true), ''))"
        ),
        immediate_action_effect_group_expression(context, compatible, target_entity),
        format!(
            "{context} ->> 'targetEntityId' = {}",
            quote_literal(&effect.target.entity_id)
        ),
        format!(
            "{context} ->> 'operation' = {}",
            quote_literal(operation_name(effect.operation))
        ),
        format!(
            "{context} ->> 'activePackageRevision' = NULLIF(current_setting('registry.active_package_revision', true), '')"
        ),
    ]
}

fn immediate_action_effect_group_expression(
    context: &str,
    compatible: &[&CompiledPlanEffect],
    target_entity: &CompiledEntity,
) -> String {
    let allowed_effects = compatible
        .iter()
        .map(|candidate| quote_literal(&candidate.id))
        .collect::<Vec<_>>()
        .join(", ");
    let field_rows = compatible
        .iter()
        .flat_map(|candidate| {
            let authored = candidate.mutations.iter().map(|mutation| match mutation {
                CompiledPlanMutation::Set { field, .. } | CompiledPlanMutation::Clear { field } => {
                    field.as_str()
                }
            });
            let generated = target_entity
                .fields
                .values()
                .filter(|field| {
                    candidate.operation == Operation::Create && field.generate.is_some()
                })
                .map(|field| field.id.as_str());
            authored.chain(generated).map(|field| {
                format!(
                    "({}, {})",
                    quote_literal(&candidate.id),
                    quote_literal(field)
                )
            })
        })
        .collect::<Vec<_>>()
        .join(", ");
    // The context's `fields` array is a byte-ordered set written by Rust, and
    // jsonb array equality is order-sensitive, so the aggregate orders by the
    // "C" collation rather than the database's locale-dependent default.
    format!(
        "jsonb_typeof({context} -> 'effectIds') = 'array' \
         AND jsonb_array_length({context} -> 'effectIds') BETWEEN 1 AND 128 \
         AND jsonb_array_length({context} -> 'effectIds') = ( \
             SELECT count(DISTINCT context_effects.effect_id) \
               FROM jsonb_array_elements_text({context} -> 'effectIds') AS context_effects(effect_id) \
         ) \
         AND jsonb_typeof({context} -> 'fields') = 'array' \
         AND NOT EXISTS ( \
             SELECT 1 \
               FROM jsonb_array_elements_text({context} -> 'effectIds') AS context_effects(effect_id) \
              WHERE context_effects.effect_id NOT IN ({allowed_effects}) \
         ) \
         AND {context} -> 'fields' = ( \
             SELECT COALESCE(jsonb_agg(selected_fields.field ORDER BY selected_fields.field COLLATE \"C\"), '[]'::jsonb) \
               FROM ( \
                   SELECT DISTINCT effect_fields.field \
                     FROM (VALUES {field_rows}) AS effect_fields(effect_id, field) \
                    WHERE EXISTS ( \
                         SELECT 1 \
                           FROM jsonb_array_elements_text({context} -> 'effectIds') AS context_effects(effect_id) \
                          WHERE context_effects.effect_id = effect_fields.effect_id \
                    ) \
               ) AS selected_fields \
         )",
    )
}

fn action_effects_can_share_target(left: &CompiledPlanEffect, right: &CompiledPlanEffect) -> bool {
    if left.target.entity_id != right.target.entity_id || left.operation != right.operation {
        return false;
    }
    match (&left.target.binding, &right.target.binding) {
        (
            crate::model::CompiledPlanTargetBinding::Create,
            crate::model::CompiledPlanTargetBinding::Create,
        ) => left.id == right.id,
        (
            crate::model::CompiledPlanTargetBinding::Existing { .. },
            crate::model::CompiledPlanTargetBinding::Existing { .. },
        ) => true,
        _ => false,
    }
}

pub(super) fn row_boundary_context_checks(
    context: &str,
    boundaries: &[crate::contract::RowBoundarySource],
) -> Vec<String> {
    let mut predicates = vec![
        format!("jsonb_typeof({context}) = 'array'"),
        format!("jsonb_array_length({context}) = {}", boundaries.len()),
    ];
    for (index, boundary) in boundaries.iter().enumerate() {
        let entry = format!("({context} -> {index})");
        let values = format!("({entry} -> 'values')");
        predicates.push(format!("jsonb_typeof({entry}) = 'object'"));
        predicates.push(format!(
            "({entry} - 'field' - 'operator' - 'values') = '{{}}'::jsonb"
        ));
        predicates.push(format!(
            "{entry} ->> 'field' = {}",
            quote_literal(&boundary.field)
        ));
        predicates.push(format!(
            "{entry} ->> 'operator' = {}",
            quote_literal(match boundary.operator {
                BoundaryOperator::Equals => "equals",
                BoundaryOperator::In => "in",
            })
        ));
        predicates.push(format!("jsonb_typeof({values}) = 'array'"));
        if let RowBoundaryOperand::Fixed { value } = &boundary.operand {
            let literal = format!(
                "E{}",
                quote_literal(&value.as_wire_value().replace('\\', "\\\\"))
            );
            predicates.push(format!("{values} = jsonb_build_array({literal}::text)"));
            continue;
        }
        match boundary.operator {
            BoundaryOperator::Equals => {
                predicates.push(format!("jsonb_array_length({values}) = 1"));
            }
            BoundaryOperator::In => {
                predicates.push(format!("jsonb_array_length({values}) BETWEEN 1 AND 64"));
            }
        }
    }
    predicates
}

pub(super) fn row_boundary_value_predicates(
    from_select: &str,
    context: &str,
    entity: &CompiledEntity,
    boundaries: &[crate::contract::RowBoundarySource],
    alias: Option<&str>,
    extra_guard: Option<&str>,
) -> Vec<String> {
    let mut predicates = Vec::new();
    for (index, boundary) in boundaries.iter().enumerate() {
        let entry = format!("({context} -> {index})");
        let values = format!("({entry} -> 'values')");
        let column = field_name_with_alias(entity, &boundary.field, alias);
        let value_type = policy_value_type(&logical_field_type(entity, &boundary.field));
        if let RowBoundaryOperand::Fixed { value } = &boundary.operand {
            let literal = format!(
                "E{}",
                quote_literal(&value.as_wire_value().replace('\\', "\\\\"))
            );
            predicates.push(format!("{column} = {literal}::{value_type}"));
            continue;
        }
        let mut shape_checks = Vec::new();
        if let Some(extra) = extra_guard {
            shape_checks.push(extra.to_owned());
        }
        shape_checks.push(format!("jsonb_typeof({context}) = 'array'"));
        shape_checks.push(format!(
            "jsonb_array_length({context}) = {}",
            boundaries.len()
        ));
        shape_checks.push(format!("jsonb_typeof({entry}) = 'object'"));
        shape_checks.push(format!(
            "({entry} - 'field' - 'operator' - 'values') = '{{}}'::jsonb"
        ));
        shape_checks.push(format!(
            "{entry} ->> 'field' = {}",
            quote_literal(&boundary.field)
        ));
        shape_checks.push(format!(
            "{entry} ->> 'operator' = {}",
            quote_literal(match boundary.operator {
                BoundaryOperator::Equals => "equals",
                BoundaryOperator::In => "in",
            })
        ));
        shape_checks.push(format!("jsonb_typeof({values}) = 'array'"));
        match boundary.operator {
            BoundaryOperator::Equals => {
                shape_checks.push(format!("jsonb_array_length({values}) = 1"));
                predicates.push(format!(
                    "{column} = (SELECT CASE WHEN {} THEN ({values} ->> 0)::{value_type} END FROM ({from_select}) AS _ctx)",
                    shape_checks.join(" AND ")
                ));
            }
            BoundaryOperator::In => {
                shape_checks.push(format!("jsonb_array_length({values}) BETWEEN 1 AND 64"));
                predicates.push(format!(
                    "{column} = ANY (ARRAY(SELECT boundary_value::{value_type} FROM ({from_select}) AS _ctx CROSS JOIN LATERAL jsonb_array_elements_text(CASE WHEN {} THEN {values} ELSE '[]'::jsonb END) AS boundary_values(boundary_value)))",
                    shape_checks.join(" AND ")
                ));
            }
        }
    }
    predicates
}

fn immediate_action_write_context_scalar() -> String {
    format!(
        "(SELECT COALESCE((jsonb_typeof(_ctx.ctx) = 'object' AND _ctx.ctx -> 'lockOnly' = 'false'::jsonb AND {}), false) FROM ({IMMEDIATE_ACTION_CTX_FROM}) AS _ctx)",
        immediate_action_application_id_context_expression("_ctx.ctx")
    )
}

fn immediate_action_lock_context_scalar() -> String {
    format!(
        "(SELECT COALESCE((jsonb_typeof(_ctx.ctx) = 'object' AND _ctx.ctx -> 'lockOnly' = 'true'::jsonb AND (_ctx.ctx ->> 'expectedRevision') IS NULL AND {}), false) FROM ({IMMEDIATE_ACTION_CTX_FROM}) AS _ctx)",
        immediate_action_application_id_context_expression("_ctx.ctx")
    )
}

fn immediate_action_application_id_context_expression(context: &str) -> String {
    format!("({context} ->> 'applicationId') ~* {UUID_REGEX}")
}

fn operation_name(operation: Operation) -> &'static str {
    match operation {
        Operation::Get => "get",
        Operation::Create => "create",
        Operation::Patch => "patch",
        Operation::Invoke => "invoke",
        _ => "unsupported",
    }
}

fn immediate_action_policy_name(
    action_id: &str,
    target_entity_id: &str,
    profile_id: &str,
    command: PolicyCommand,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"breg/immediate-action-target-rls-policy/v2");
    for value in [action_id, target_entity_id, profile_id, command.as_sql()] {
        hasher.update((value.len() as u64).to_be_bytes());
        hasher.update(value.as_bytes());
    }
    let digest = hasher.finalize();
    let suffix = digest[..12]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!(
        "registry_action_rls_{}_{}",
        command.as_sql().to_ascii_lowercase(),
        suffix
    )
}

fn immediate_action_link_policy_name(
    action_id: &str,
    target_entity_id: &str,
    profile_id: &str,
    input_id: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"breg/immediate-action-link-rls-policy/v1");
    for value in [action_id, target_entity_id, profile_id, input_id] {
        hasher.update((value.len() as u64).to_be_bytes());
        hasher.update(value.as_bytes());
    }
    let digest = hasher.finalize();
    let suffix = digest[..12]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!("registry_action_link_rls_select_{suffix}")
}

fn immediate_action_link_lock_policy_name(
    action_id: &str,
    target_entity_id: &str,
    profile_id: &str,
    input_id: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"breg/immediate-action-link-lock-rls-policy/v1");
    for value in [action_id, target_entity_id, profile_id, input_id] {
        hasher.update((value.len() as u64).to_be_bytes());
        hasher.update(value.as_bytes());
    }
    let digest = hasher.finalize();
    let suffix = digest[..12]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!("registry_action_link_rls_lock_update_{suffix}")
}

fn policy_authority_expression(
    entity: &CompiledEntity,
    profile: &crate::contract::AccessProfileSource,
) -> String {
    policy_authority_expression_for_alias(entity, profile, None)
}

fn policy_authority_expression_for_alias(
    entity: &CompiledEntity,
    profile: &crate::contract::AccessProfileSource,
    alias: Option<&str>,
) -> String {
    let mut context_checks = vec![format!(
        "NULLIF(current_setting('registry.access_profile', true), '') = {}",
        quote_literal(&profile.id)
    )];
    context_checks
        .push("NULLIF(current_setting('registry.principal', true), '') IS NOT NULL".to_owned());
    if !profile.required_purposes.is_empty() {
        let purposes = profile
            .required_purposes
            .iter()
            .map(|purpose| quote_literal(purpose))
            .collect::<Vec<_>>()
            .join(", ");
        context_checks.push(format!(
            "NULLIF(current_setting('registry.purpose', true), '') IN ({purposes})"
        ));
    }
    context_checks.extend(row_boundary_context_checks(
        "_ctx.rb",
        &profile.row_boundaries,
    ));
    let mut predicates = vec![format!(
        "(SELECT COALESCE(({}), false) FROM ({ROW_BOUNDARIES_CTX_FROM}) AS _ctx)",
        context_checks.join(" AND ")
    )];
    predicates.extend(row_boundary_value_predicates(
        ROW_BOUNDARIES_CTX_FROM,
        "_ctx.rb",
        entity,
        &profile.row_boundaries,
        alias,
        None,
    ));

    // Consent (one scan per query, hash lookup per row) and membership
    // (per row) remain outside the scalar context check so PostgreSQL never
    // hoists table reads into an InitPlan.
    let consent = crate::membership::predicate(
        entity,
        &profile.id,
        crate::membership::RowProbeForm::KeySet,
        |field| field_name_with_alias(entity, field, alias),
    );
    if !consent.is_empty() {
        predicates.push(consent);
    }
    let membership = crate::membership::predicate(
        entity,
        &profile.id,
        crate::membership::RowProbeForm::PerKey,
        |field| field_name_with_alias(entity, field, alias),
    );
    if !membership.is_empty() {
        predicates.push(membership);
    }
    let within = crate::membership::predicate(
        entity,
        &profile.id,
        crate::membership::RowProbeForm::WithinReach,
        |field| field_name_with_alias(entity, field, alias),
    );
    if !within.is_empty() {
        predicates.push(within);
    }
    predicates.join(" AND ")
}

fn session_authority_expression(profile: &crate::contract::AccessProfileSource) -> String {
    let mut predicates = vec![format!(
        "NULLIF(current_setting('registry.access_profile', true), '') = {}",
        quote_literal(&profile.id)
    )];
    predicates
        .push("NULLIF(current_setting('registry.principal', true), '') IS NOT NULL".to_owned());
    if !profile.required_purposes.is_empty() {
        let purposes = profile
            .required_purposes
            .iter()
            .map(|purpose| quote_literal(purpose))
            .collect::<Vec<_>>()
            .join(", ");
        predicates.push(format!(
            "NULLIF(current_setting('registry.purpose', true), '') IN ({purposes})"
        ));
    }
    format!("(SELECT COALESCE(({}), false))", predicates.join(" AND "))
}

fn policy_value_type(field_type: &FieldTypeSource) -> &'static str {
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

fn policy_name(entity_id: &str, profile_id: &str, command: PolicyCommand) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"breg/rls-policy/v1");
    hasher.update((entity_id.len() as u64).to_be_bytes());
    hasher.update(entity_id.as_bytes());
    hasher.update((profile_id.len() as u64).to_be_bytes());
    hasher.update(profile_id.as_bytes());
    hasher.update(command.as_sql().as_bytes());
    let digest = hasher.finalize();
    let suffix = digest[..12]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!(
        "registry_rls_{}_{}",
        command.as_sql().to_ascii_lowercase(),
        suffix
    )
}

fn create_returning_policy_name(entity_id: &str, profile_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"breg/create-returning-rls-policy/v1");
    for value in [entity_id, profile_id] {
        hasher.update((value.len() as u64).to_be_bytes());
        hasher.update(value.as_bytes());
    }
    let digest = hasher.finalize();
    let suffix = digest[..12]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!("registry_create_returning_rls_{suffix}")
}

fn spatial_bbox_policy_name(entity_id: &str, profile_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"breg/spatial-bbox-rls-policy/v1");
    hasher.update((entity_id.len() as u64).to_be_bytes());
    hasher.update(entity_id.as_bytes());
    hasher.update((profile_id.len() as u64).to_be_bytes());
    hasher.update(profile_id.as_bytes());
    let digest = hasher.finalize();
    format!("registry_spatial_bbox_rls_{}", hex_prefix(&digest, 12))
}

fn read_path_policy_name(
    table_entity_id: &str,
    source_entity_id: &str,
    profile_id: &str,
    path_id: &str,
    role: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"breg/read-path-rls-policy/v1");
    for value in [table_entity_id, source_entity_id, profile_id, path_id, role] {
        hasher.update((value.len() as u64).to_be_bytes());
        hasher.update(value.as_bytes());
    }
    let digest = hasher.finalize();
    let suffix = digest[..12]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!("registry_path_rls_select_{suffix}")
}

pub(crate) fn policy_sql(table: &str, policy: &DdlPolicy, role: Option<&str>) -> String {
    match role {
        Some(role) => policy_sql_for_roles(table, policy, &[role]),
        None => policy_sql_for_roles(table, policy, &[]),
    }
}

pub(crate) fn policy_sql_for_roles(table: &str, policy: &DdlPolicy, roles: &[&str]) -> String {
    let definition = policy_definition_sql_for_roles(table, policy, roles);
    format!(
        "{definition};\nCOMMENT ON POLICY {} ON registry_data.{table} IS {}",
        quote_identifier(&policy.name),
        quote_literal(&policy_marker(&definition))
    )
}

pub(crate) fn policy_definition_sql_for_roles(
    table: &str,
    policy: &DdlPolicy,
    roles: &[&str],
) -> String {
    let mut sql = format!(
        "CREATE POLICY {} ON registry_data.{table}{} FOR {}",
        quote_identifier(&policy.name),
        // PERMISSIVE is PostgreSQL's default and stays implicit so a
        // permissive policy keeps its definition marker.
        if policy.permissive {
            ""
        } else {
            " AS RESTRICTIVE"
        },
        policy.command.as_sql()
    );
    if !roles.is_empty() {
        sql.push_str(" TO ");
        sql.push_str(
            &roles
                .iter()
                .map(|role| quote_identifier(role))
                .collect::<Vec<_>>()
                .join(", "),
        );
    }
    if let Some(expression) = &policy.using_expression {
        sql.push_str(" USING (");
        sql.push_str(expression);
        sql.push(')');
    }
    if let Some(expression) = &policy.check_expression {
        sql.push_str(" WITH CHECK (");
        sql.push_str(expression);
        sql.push(')');
    }
    sql
}

pub(crate) fn policy_marker(definition: &str) -> String {
    let digest = Sha256::digest(definition.as_bytes());
    format!("breg/policy/v1/{}", hex_prefix(&digest, 32))
}

/// Stable managed identity, independent of the expression being enforced.
pub fn field_pattern_constraint_name(entity_id: &str, field_id: &str) -> String {
    let digest = Sha256::digest(format!("breg/field-pattern/v1/{entity_id}/{field_id}").as_bytes());
    format!("breg_pattern_{}", hex_prefix(&digest, 20))
}

/// Explicit escape strings preserve regex backslashes independently of the
/// migration session's standard_conforming_strings setting.
fn field_pattern_literal(pattern: &str) -> String {
    format!("E'{}'", pattern.replace('\\', "\\\\").replace('\'', "''"))
}

/// Canonical `DdlStatement` identifier for a Record field rule `CHECK` constraint (#3523 D12).
pub(crate) fn field_rule_statement_id(entity_id: &str, field_id: &str, kind: &str) -> String {
    format!("entity.{entity_id}.field.{field_id}.rule.{kind}")
}

/// Render the PostgreSQL `CHECK` expression for a Record field rule
/// (`requiredWhen` or `allowedWhen`, #3523 D12).
pub(crate) fn field_rule_check_sql(
    entity: &CompiledEntity,
    field: &crate::model::CompiledField,
    required_when: bool,
    expr: &registry_platform_predicate::PredicateExpr,
) -> Result<String, crate::predicate::SqlRenderError> {
    let columns: BTreeMap<String, (String, FieldTypeSource)> = entity
        .fields
        .iter()
        .map(|(id, col)| {
            (
                id.clone(),
                (quote_identifier(&col.physical_name), col.field_type.clone()),
            )
        })
        .collect();
    let resolve = crate::predicate::sql::map_resolver(&columns);
    let resolver = crate::predicate::SqlColumnResolver {
        resolve: &resolve,
        inputs: None,
        today: None,
    };
    crate::predicate::render_check_sql(
        expr,
        &quote_identifier(&field.physical_name),
        required_when,
        &resolver,
    )
}

/// Stable managed identity for the unique blind index of an encrypted field.
pub fn field_lookup_index_name(entity_id: &str, field_id: &str) -> String {
    let digest = Sha256::digest(format!("breg/field-lookup/v1/{entity_id}/{field_id}").as_bytes());
    format!("breg_lookup_{}", hex_prefix(&digest, 20))
}

fn derived_reference_name<'a>(
    names: &'a crate::physical_names::EntityPhysicalNames,
    field: &str,
) -> &'a str {
    names.constraints[&format!("reference:{field}")].as_str()
}

fn constraint_sql(
    entity: &CompiledEntity,
    names: &crate::physical_names::EntityPhysicalNames,
    constraint_id: &str,
    constraint: &ConstraintSource,
) -> String {
    let table = quote_identifier(&entity.physical_table);
    let name = quote_identifier(&names.constraints[constraint_id]);
    match constraint {
        ConstraintSource::Unique {
            fields,
            active_only: false,
            when: None,
            ..
        } => {
            let fields = field_list(entity, fields);
            format!("ALTER TABLE registry_data.{table} ADD CONSTRAINT {name} UNIQUE ({fields})")
        }
        ConstraintSource::Unique {
            fields,
            active_only,
            when,
            ..
        } => {
            let fields = field_list(entity, fields);
            let predicate = partial_unique_predicate(entity, *active_only, when.as_ref());
            format!(
                "CREATE UNIQUE INDEX {name} ON registry_data.{table} ({fields}) WHERE {predicate}"
            )
        }
        ConstraintSource::Compare { .. }
        | ConstraintSource::IntRange { .. }
        | ConstraintSource::Vocabulary { .. } => {
            let check = row_constraint_check_sql(entity, constraint);
            format!("ALTER TABLE registry_data.{table} ADD CONSTRAINT {name} CHECK ({check})")
        }
        ConstraintSource::TemporalNonOverlap { scope_fields, .. } => {
            let mut elements = scope_fields
                .iter()
                .map(|field| format!("{} WITH =", field_name(entity, field)))
                .collect::<Vec<_>>();
            elements.push(format!("{} WITH &&", interval_sql(entity, "")));
            format!(
                "ALTER TABLE registry_data.{table} ADD CONSTRAINT {name} EXCLUDE USING gist ({}) DEFERRABLE INITIALLY IMMEDIATE",
                elements.join(", ")
            )
        }
    }
}

/// The `CHECK` expression of a constraint that one Record keeps or breaks on
/// its own.
fn row_constraint_check_sql(entity: &CompiledEntity, constraint: &ConstraintSource) -> String {
    match constraint {
        ConstraintSource::Compare {
            left,
            operator,
            right,
            ..
        } => format!(
            "{} {} {}",
            field_name(entity, left),
            comparison_operator(*operator),
            field_name(entity, right)
        ),
        ConstraintSource::IntRange {
            field,
            minimum,
            maximum,
            ..
        } => {
            let column = field_name(entity, field);
            let mut parts = Vec::new();
            if let Some(minimum) = minimum {
                parts.push(format!("{column} >= {minimum}"));
            }
            if let Some(maximum) = maximum {
                parts.push(format!("{column} <= {maximum}"));
            }
            parts.join(" AND ")
        }
        ConstraintSource::Vocabulary { field, values, .. } => {
            let values = values
                .iter()
                .map(|value| quote_literal(value))
                .collect::<Vec<_>>()
                .join(", ");
            format!("{} IN ({values})", field_name(entity, field))
        }
        ConstraintSource::Unique { .. } | ConstraintSource::TemporalNonOverlap { .. } => {
            unreachable!("this constraint compares Records with each other")
        }
    }
}

/// The valid-time interval of a Record as a PostgreSQL range, with `qualifier`
/// before each column.
fn interval_sql(entity: &CompiledEntity, qualifier: &str) -> String {
    let (valid_from, valid_to) = temporal_boundary_fields(entity);
    // A last day is in force, so two intervals sharing one overlap.
    let bounds = if interval_has_last_day(entity) {
        "[]"
    } else {
        "[)"
    };
    let function = match valid_from.field_type {
        FieldTypeSource::Date => "daterange",
        FieldTypeSource::Timestamp => "tstzrange",
        _ => unreachable!("valid-time field kind was validated"),
    };
    format!(
        "{function}({qualifier}{}, {qualifier}{}, '{bounds}')",
        quote_identifier(&valid_from.physical_name),
        quote_identifier(&valid_to.physical_name)
    )
}

/// The fields a constraint reads, by ID.
#[cfg(feature = "runtime")]
pub(crate) fn constraint_fields(
    entity: &CompiledEntity,
    constraint: &ConstraintSource,
) -> BTreeSet<String> {
    match constraint {
        ConstraintSource::Unique { fields, when, .. } => fields
            .iter()
            .cloned()
            .chain(
                when.iter()
                    .flat_map(registry_platform_predicate::PredicateExpr::subjects),
            )
            .collect(),
        ConstraintSource::Compare { left, right, .. } => {
            BTreeSet::from([left.clone(), right.clone()])
        }
        ConstraintSource::IntRange { field, .. } | ConstraintSource::Vocabulary { field, .. } => {
            BTreeSet::from([field.clone()])
        }
        ConstraintSource::TemporalNonOverlap { scope_fields, .. } => {
            let (valid_from, valid_to) = temporal_boundary_fields(entity);
            scope_fields
                .iter()
                .chain([&valid_from.id, &valid_to.id])
                .cloned()
                .collect()
        }
    }
}

/// Counts the rows that break a constraint, as PostgreSQL judges them when it
/// adds the constraint. `stored` selects the columns of [`constraint_fields`]
/// with `record_id` and `record_lifecycle`.
#[cfg(feature = "runtime")]
pub(crate) fn constraint_violation_count_sql(
    entity: &CompiledEntity,
    constraint: &ConstraintSource,
    stored: &str,
) -> String {
    match constraint {
        ConstraintSource::Unique {
            fields,
            active_only,
            when,
            ..
        } => {
            // A row that lacks one of the values equals no other row.
            let mut conditions = fields
                .iter()
                .map(|field| format!("{} IS NOT NULL", field_name(entity, field)))
                .collect::<Vec<_>>();
            if *active_only || when.is_some() {
                let predicate = partial_unique_predicate(entity, *active_only, when.as_ref());
                conditions.push(format!("({predicate})"));
            }
            format!(
                "SELECT coalesce(sum(repeated), 0)::bigint FROM (SELECT count(*) AS repeated FROM ({stored}) AS stored WHERE {} GROUP BY {} HAVING count(*) > 1) AS groups",
                conditions.join(" AND "),
                field_list(entity, fields)
            )
        }
        ConstraintSource::Compare { .. }
        | ConstraintSource::IntRange { .. }
        | ConstraintSource::Vocabulary { .. } => {
            row_violation_count_sql(&row_constraint_check_sql(entity, constraint), stored)
        }
        ConstraintSource::TemporalNonOverlap { scope_fields, .. } => {
            // Comparing every pair of a scope takes quadratic time. In start
            // order, a row overlaps an earlier one when the latest end so far
            // lies after its start, and a later one when the next start lies
            // before its end. A row without a scope value shares its scope
            // with no other. The upper bound of a date range is exclusive,
            // also when the last day is stored. PostgreSQL makes no range of
            // an interval that ends before it starts, so such a row breaks the
            // constraint by itself, whatever its scope. A range without a start
            // begins before all others, and an empty one overlaps nothing.
            let has_scope = scope_fields
                .iter()
                .map(|field| format!("{} IS NOT NULL", field_name(entity, field)))
                .collect::<Vec<_>>();
            let (valid_from, valid_to) = temporal_boundary_fields(entity);
            let inverted = format!(
                "{} < {}",
                quote_identifier(&valid_to.physical_name),
                quote_identifier(&valid_from.physical_name)
            );
            let interval = interval_sql(entity, "");
            let comparable = has_scope
                .into_iter()
                .chain([format!(
                    "CASE WHEN {inverted} THEN false ELSE NOT isempty({interval}) END"
                )])
                .collect::<Vec<_>>()
                .join(" AND ");
            let scope = if scope_fields.is_empty() {
                String::new()
            } else {
                format!("PARTITION BY {} ", field_list(entity, scope_fields))
            };
            format!(
                "SELECT count(*)::bigint + (SELECT count(*) FROM ({stored}) AS stored WHERE {inverted}) FROM (SELECT interval_start, interval_end, max(interval_end) OVER (in_start_order ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING) AS earlier_end, lead(interval_start) OVER in_start_order AS later_start FROM (SELECT *, coalesce(lower({interval}), '-infinity') AS interval_start, coalesce(upper({interval}), 'infinity') AS interval_end FROM ({stored}) AS stored WHERE {comparable}) AS intervals WINDOW in_start_order AS ({scope}ORDER BY interval_start, record_id)) AS neighbours WHERE earlier_end > interval_start OR later_start < interval_end"
            )
        }
    }
}

/// Counts the rows for which a `CHECK` expression is false.
#[cfg(feature = "runtime")]
pub(crate) fn row_violation_count_sql(check_sql: &str, stored: &str) -> String {
    format!("SELECT count(*)::bigint FROM ({stored}) AS stored WHERE NOT ({check_sql})")
}

/// The `CHECK` expression of a stored field pattern.
pub(crate) fn field_pattern_check_sql(
    field: &crate::model::CompiledField,
    pattern: &str,
) -> String {
    format!(
        "{} ~ {}",
        quote_identifier(&field.physical_name),
        field_pattern_literal(pattern)
    )
}

fn temporal_order_constraint_sql(entity: &CompiledEntity) -> String {
    let table = quote_identifier(&entity.physical_table);
    let name = quote_identifier(&temporal_order_constraint_name(&entity.id));
    let (valid_from, valid_to) = temporal_boundary_fields(entity);
    // A last day may equal the start: the interval is then one day long.
    let order = if interval_has_last_day(entity) {
        "<="
    } else {
        "<"
    };
    format!(
        "ALTER TABLE registry_data.{table} ADD CONSTRAINT {name} CHECK ({} IS NULL OR {} {order} {})",
        quote_identifier(&valid_to.physical_name),
        quote_identifier(&valid_from.physical_name),
        quote_identifier(&valid_to.physical_name)
    )
}

fn interval_has_last_day(entity: &CompiledEntity) -> bool {
    entity
        .temporal
        .as_ref()
        .is_some_and(|temporal| temporal.last_day)
}

fn temporal_order_constraint_name(entity_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"breg/temporal-order/v1");
    hasher.update((entity_id.len() as u64).to_be_bytes());
    hasher.update(entity_id.as_bytes());
    let digest = hasher.finalize();
    format!("registry_temporal_order_{}", hex_prefix(&digest, 12))
}

fn temporal_boundary_fields(
    entity: &CompiledEntity,
) -> (&crate::model::CompiledField, &crate::model::CompiledField) {
    let valid_from = entity
        .fields
        .values()
        .find(|field| field.valid_time_role == Some(ValidTimeRole::ValidFrom))
        .expect("validated valid_from field");
    let valid_to = entity
        .fields
        .values()
        .find(|field| field.valid_time_role == Some(ValidTimeRole::ValidTo))
        .expect("validated valid_to field");
    (valid_from, valid_to)
}

fn partial_unique_predicate(
    entity: &CompiledEntity,
    active_only: bool,
    when: Option<&registry_platform_predicate::PredicateExpr>,
) -> String {
    let resolve = |field: &str| {
        let compiled = entity.fields.get(field)?;
        Some((
            quote_identifier(&compiled.physical_name),
            compiled.field_type.clone(),
        ))
    };
    let resolver = crate::predicate::sql::SqlColumnResolver {
        resolve: &resolve,
        inputs: None,
        today: None,
    };
    let render = |expr| {
        crate::predicate::sql::render_where_sql(expr, &resolver, 0, true)
            .expect("validated partial unique predicate renders to SQL")
            .sql
    };
    let lifecycle = || "record_lifecycle = 'active'".to_owned();
    // The schema fingerprint covers the text of this predicate, so a condition
    // an earlier release could write keeps the order that release gave it.
    if let Some(tests) = crate::compiler::closed_unique_tests(active_only, when) {
        return tests
            .iter()
            .map(|test| test.expr.map_or_else(lifecycle, render))
            .collect::<Vec<_>>()
            .join(" AND ");
    }
    when.map(render)
        .into_iter()
        .chain(active_only.then(lifecycle))
        .collect::<Vec<_>>()
        .join(" AND ")
}

fn sql_type(field_type: &FieldTypeSource) -> String {
    match field_type {
        FieldTypeSource::Boolean => "boolean".to_owned(),
        FieldTypeSource::String { max_length, .. } => format!("varchar({max_length})"),
        FieldTypeSource::Text { .. } | FieldTypeSource::VocabularyCode { .. } => "text".to_owned(),
        FieldTypeSource::Int64 => "bigint".to_owned(),
        FieldTypeSource::Decimal {
            precision, scale, ..
        } => {
            format!("numeric({precision},{scale})")
        }
        FieldTypeSource::Date => "date".to_owned(),
        FieldTypeSource::Timestamp => "timestamptz".to_owned(),
        FieldTypeSource::Uuid | FieldTypeSource::Reference { .. } => "uuid".to_owned(),
        FieldTypeSource::Crs84Point { .. }
        | FieldTypeSource::Crs84Polygon { .. }
        | FieldTypeSource::Structured { .. } => "jsonb".to_owned(),
    }
}

/// Cast one reviewed-SQL result only after checking the parts of its declared
/// contract that PostgreSQL casts would otherwise silently discard. The
/// failure branch depends on the row, so the planner cannot fold it while
/// creating or planning the view. Its deliberately invalid integer contains
/// only governed identifiers; PostgreSQL never includes the source value in
/// the resulting error.
fn derived_field_projection(entity_id: &str, field: &CompiledLogicalField) -> String {
    let identifier = quote_identifier(&field.sql_name);
    let target_type = sql_type(&field.field_type);
    let invalid = derived_field_contract_error(entity_id, &field.id, &identifier, &target_type);
    match &field.field_type {
        FieldTypeSource::String {
            min_length,
            max_length,
        } => format!(
            "CASE WHEN {identifier} IS NULL THEN NULL::{target_type} \
             WHEN pg_catalog.char_length({identifier}::text) BETWEEN {min_length} AND {max_length} \
             THEN {identifier}::{target_type} ELSE {invalid} END"
        ),
        FieldTypeSource::Text { max_length } => format!(
            "CASE WHEN {identifier} IS NULL THEN NULL::{target_type} \
             WHEN pg_catalog.char_length({identifier}::text) <= {max_length} \
             THEN {identifier}::{target_type} ELSE {invalid} END"
        ),
        FieldTypeSource::VocabularyCode { values, .. } => {
            let values = values
                .iter()
                .map(|value| quote_literal(value))
                .collect::<Vec<_>>()
                .join(", ");
            format!(
                "CASE WHEN {identifier} IS NULL THEN NULL::{target_type} \
                 WHEN {identifier}::text IN ({values}) \
                 THEN {identifier}::{target_type} ELSE {invalid} END"
            )
        }
        FieldTypeSource::Int64 => {
            let parsed = format!("({identifier}::text)::numeric");
            format!(
                "CASE WHEN {identifier} IS NULL THEN NULL::{target_type} \
                 WHEN pg_catalog.pg_input_is_valid({identifier}::text, 'numeric') THEN \
                   CASE WHEN {parsed} = pg_catalog.trunc({parsed}) \
                             AND {parsed} BETWEEN -9223372036854775808 AND 9223372036854775807 \
                        THEN {parsed}::{target_type} ELSE {invalid} END \
                 ELSE {invalid} END"
            )
        }
        FieldTypeSource::Decimal {
            precision,
            scale,
            minimum,
            maximum,
        } => {
            let parsed = format!("({identifier}::text)::numeric");
            let magnitude = format!("1{}", "0".repeat(usize::from(precision - scale)));
            let mut checks = vec![
                format!("{parsed} = pg_catalog.trunc({parsed}, {scale})"),
                format!("{parsed} > -{magnitude}"),
                format!("{parsed} < {magnitude}"),
            ];
            if let Some(minimum) = minimum {
                checks.push(format!("{parsed} >= {minimum}"));
            }
            if let Some(maximum) = maximum {
                checks.push(format!("{parsed} <= {maximum}"));
            }
            format!(
                "CASE WHEN {identifier} IS NULL THEN NULL::{target_type} \
                 WHEN pg_catalog.pg_input_is_valid({identifier}::text, 'numeric') THEN \
                   CASE WHEN {} THEN {parsed}::{target_type} ELSE {invalid} END \
                 ELSE {invalid} END",
                checks.join(" AND ")
            )
        }
        _ => format!("{identifier}::{target_type}"),
    }
}

fn derived_field_contract_error(
    entity_id: &str,
    field_id: &str,
    identifier: &str,
    target_type: &str,
) -> String {
    let label = quote_literal(&format!(
        "derived field {entity_id}.{field_id} violates declared type"
    ));
    format!("(({label} || pg_catalog.left({identifier}::text, 0))::bigint)::text::{target_type}")
}

/// Whether the column added for `field` carries a CHECK. PostgreSQL validates
/// it against every row while it holds the table's exclusive lock, even
/// though the new column is empty.
#[cfg(all(feature = "runtime", feature = "tooling"))]
pub(crate) fn added_column_has_check(field: &crate::model::CompiledField) -> bool {
    field.encryption.is_none() && field_check("", &field.field_type).is_some()
}

fn field_check(identifier: &str, field_type: &FieldTypeSource) -> Option<String> {
    match field_type {
        FieldTypeSource::String { min_length, .. } if *min_length > 0 => {
            Some(format!("char_length({identifier}) >= {min_length}"))
        }
        FieldTypeSource::Text { max_length } => {
            Some(format!("char_length({identifier}) <= {max_length}"))
        }
        FieldTypeSource::VocabularyCode { values, .. } => Some(format!(
            "{identifier} IN ({})",
            values
                .iter()
                .map(|value| quote_literal(value))
                .collect::<Vec<_>>()
                .join(", ")
        )),
        FieldTypeSource::Decimal {
            minimum, maximum, ..
        } => {
            let mut parts = Vec::new();
            if let Some(minimum) = minimum {
                parts.push(format!("{identifier} >= {minimum}"));
            }
            if let Some(maximum) = maximum {
                parts.push(format!("{identifier} <= {maximum}"));
            }
            (!parts.is_empty()).then(|| parts.join(" AND "))
        }
        FieldTypeSource::Crs84Point { precision, bbox } => {
            let mut parts = vec![
                format!("jsonb_typeof({identifier}) = 'object'"),
                format!("{identifier} ->> 'type' = 'Point'"),
                format!("({identifier} - 'type' - 'coordinates') = '{{}}'::jsonb"),
                format!("jsonb_typeof({identifier} -> 'coordinates') = 'array'"),
                format!("jsonb_array_length({identifier} -> 'coordinates') = 2"),
                format!("jsonb_typeof({identifier} -> 'coordinates' -> 0) = 'number'"),
                format!("jsonb_typeof({identifier} -> 'coordinates' -> 1) = 'number'"),
                format!("({identifier} -> 'coordinates' ->> 0)::numeric BETWEEN -180 AND 180"),
                format!("({identifier} -> 'coordinates' ->> 1)::numeric BETWEEN -90 AND 90"),
                format!(
                    "({identifier} -> 'coordinates' ->> 0) ~ {}",
                    quote_literal(&coordinate_pattern(*precision, 180))
                ),
                format!(
                    "({identifier} -> 'coordinates' ->> 1) ~ {}",
                    quote_literal(&coordinate_pattern(*precision, 90))
                ),
            ];
            if let Some(bbox) = bbox {
                parts.push(format!(
                    "({identifier} -> 'coordinates' ->> 0)::numeric BETWEEN {} AND {}",
                    quote_literal(&bbox.west),
                    quote_literal(&bbox.east)
                ));
                parts.push(format!(
                    "({identifier} -> 'coordinates' ->> 1)::numeric BETWEEN {} AND {}",
                    quote_literal(&bbox.south),
                    quote_literal(&bbox.north)
                ));
            }
            Some(parts.join(" AND "))
        }
        FieldTypeSource::Structured { max_bytes, .. } => {
            Some(format!("octet_length({identifier}::text) <= {max_bytes}"))
        }
        _ => None,
    }
}

fn coordinate_pattern(precision: u8, maximum_abs: u16) -> String {
    let integer = match maximum_abs {
        180 => "(0|[1-9][0-9]?|1[0-7][0-9]|180)",
        90 => "(0|[1-9]|[1-8][0-9]|90)",
        _ => unreachable!("only CRS84 coordinate axes are generated"),
    };
    if precision == 0 {
        format!("^-?{integer}$")
    } else {
        format!("^-?{integer}(\\.[0-9]{{1,{precision}}})?$")
    }
}

fn field_list(entity: &CompiledEntity, fields: &[String]) -> String {
    fields
        .iter()
        .map(|field| field_name(entity, field))
        .collect::<Vec<_>>()
        .join(", ")
}

fn field_name(entity: &CompiledEntity, field: &str) -> String {
    quote_identifier(physical_field_name(entity, field))
}

fn physical_field_name<'a>(entity: &'a CompiledEntity, field: &str) -> &'a str {
    if field == entity.canonical_id.id {
        RECORD_ID_COLUMN
    } else {
        &entity.fields[field].physical_name
    }
}

fn logical_field_type(entity: &CompiledEntity, field: &str) -> FieldTypeSource {
    if field == entity.canonical_id.id {
        return entity.canonical_id.field_type.clone();
    }
    entity.fields[field].field_type.clone()
}

fn field_name_with_alias(entity: &CompiledEntity, field: &str, alias: Option<&str>) -> String {
    let field = field_name(entity, field);
    match alias {
        Some(alias) => format!("{alias}.{field}"),
        None => field,
    }
}

pub(crate) fn comparison_operator(operator: ComparisonOperator) -> &'static str {
    match operator {
        ComparisonOperator::LessThan => "<",
        ComparisonOperator::LessThanOrEqual => "<=",
        ComparisonOperator::GreaterThan => ">",
        ComparisonOperator::GreaterThanOrEqual => ">=",
    }
}

pub(crate) fn quote_identifier(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

pub(crate) fn quote_literal(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

#[cfg(test)]
use crate as breg_fixture_crate;

#[cfg(test)]
#[path = "../tests/support/membership_targets.rs"]
mod membership_targets;

#[cfg(test)]
pub(crate) fn compile_membership_with_unreferenced_source() -> crate::CompiledRegistry {
    let mut source = registry_platform_yaml::Reader::new("registry.yaml")
        .scan(include_bytes!(
            "../tests/fixtures/membership-proposal-target.yaml"
        ))
        .expect("membership fixture scans")
        .expect("membership fixture has a document")
        .to_json_value();
    source["recordTypes"]["membership"]["membership"]["profiles"] = serde_json::json!(["clerk"]);
    let mut reserve = source["recordTypes"]["membership"].clone();
    reserve["route"] = serde_json::json!("reserves");
    source["recordTypes"]["reserve"] = reserve;
    let bytes = serde_json::to_vec(&source)
        .expect("membership project with unreferenced source serializes");
    let project = crate::contract::parse_project_json(&bytes)
        .expect("membership project with unreferenced source parses");
    crate::compiler::compile_project(&project, &[], crate::compiler::CompileProfile::Authoring)
        .expect("membership project with unreferenced source compiles")
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::compiler::{compile_project, CompileProfile};
    use crate::contract::parse_project_json;
    use crate::generated_ddl::{
        drop_spatial_bbox_function_statement, drop_spatial_polygon_contract_statement,
        quote_identifier, spatial_bbox_function_statement, spatial_polygon_contract_statement,
        spatial_projection_fields, spatial_projection_statements, DdlStatementKind,
        SPATIAL_BBOX_FUNCTION_NAME, SPATIAL_POLYGON_CONTRACT_FUNCTION_NAME,
    };

    #[test]
    fn action_target_policies_append_the_membership_probe() {
        let (registry, mut actions) = super::membership_targets::immediate(false);
        let mut patch = actions.actions[0].effects[0].clone();
        patch.id = "patch-child".into();
        patch.operation = super::Operation::Patch;
        patch.target.binding = crate::model::CompiledPlanTargetBinding::Existing {
            input: "child".into(),
        };
        actions.actions[0].effects.push(patch);
        let ddl = super::generate_ddl_with_actions(
            registry.entities(),
            registry.physical_names(),
            &actions,
            &registry.access().mandate_checks,
        );
        let probe = ddl
            .functions
            .iter()
            .find(|f| f.name.starts_with("membership_target_"))
            .unwrap();
        assert_eq!(
            ddl.functions
                .iter()
                .filter(|f| f.name.starts_with("membership_target_"))
                .count(),
            1
        );
        for (entity, commands) in [
            (
                "child",
                vec![
                    super::PolicyCommand::Select,
                    super::PolicyCommand::Insert,
                    super::PolicyCommand::Update,
                ],
            ),
            (
                "parent",
                vec![super::PolicyCommand::Select, super::PolicyCommand::Update],
            ),
        ] {
            let table = ddl
                .tables
                .iter()
                .find(|table| table.entity_id == entity)
                .unwrap();
            let field = if entity == "child" {
                "parent"
            } else {
                "directory"
            };
            let suffix = format!(
                " AND registry_context.{}({})",
                quote_identifier(&probe.name),
                quote_identifier(&registry.entities()[entity].fields[field].physical_name)
            );
            assert_eq!(
                table
                    .policies
                    .iter()
                    .map(|policy| policy.command)
                    .collect::<Vec<_>>(),
                commands
            );
            for expression in table.policies.iter().flat_map(|policy| {
                policy
                    .using_expression
                    .iter()
                    .chain(&policy.check_expression)
            }) {
                assert!(
                    expression == "false" || expression.ends_with(&suffix),
                    "{expression}"
                );
            }
        }
    }

    #[test]
    fn proposal_target_policies_append_the_membership_probe() {
        for automatic in [false, true] {
            let source = crate::proposal_hooks::test_model::source(json!([]));
            let (registry, actions) = super::membership_targets::proposal(source, automatic);
            let lockable = crate::membership::lockable_membership_tables(
                registry.entities(),
                &actions,
                super::MembershipLocks::Current,
            );
            // Both manual-apply and automatic-apply Proposals include membership-bounded
            // Proposal writes (edit, submit, cancel, apply), each of which locks admitting
            // membership rows FOR SHARE so audit records their revisions.
            assert!(lockable.contains_key(&("clerk", "membership", false)));
            let before = super::proposal::target_policies(
                &registry.entities()["target"],
                registry.actions(),
                super::MembershipLocks::Current,
            );
            let after = super::proposal::target_policies(
                &registry.entities()["target"],
                &actions,
                super::MembershipLocks::Current,
            );
            assert_eq!(before.len(), after.len());
            let mut caller_checks = 0;
            let mut system_checks = 0;
            for (base, guarded) in before.iter().zip(&after) {
                for (base, guarded) in base
                    .using_expression
                    .iter()
                    .chain(&base.check_expression)
                    .zip(
                        guarded
                            .using_expression
                            .iter()
                            .chain(&guarded.check_expression),
                    )
                {
                    if base.contains("'actorKind' = 'caller'") {
                        assert!(guarded.starts_with(&format!(
                            "({base}) AND registry_context.\"membership_target_"
                        )));
                        caller_checks += 1;
                    } else {
                        assert_eq!(base, guarded);
                        system_checks += usize::from(base.contains("'system-proposal-apply'"));
                    }
                }
            }
            assert!(caller_checks > 0);
            assert_eq!(system_checks > 0, automatic);
        }
    }

    #[test]
    fn the_membership_lock_helper_is_volatile_and_takes_for_share() {
        let (registry, actions) = super::membership_targets::immediate(false);
        let ddl = super::generate_ddl_with_actions(
            registry.entities(),
            registry.physical_names(),
            &actions,
            &registry.access().mandate_checks,
        );
        let name = crate::membership::lock_function_name("registrar", "membership");
        let mut helper = ddl
            .statements
            .iter()
            .filter(|statement| statement.id == format!("registry_context.{name}"));
        let sql = &helper.next().unwrap().sql;
        assert!(helper.next().is_none());
        assert!(sql.contains("(uuid) RETURNS TABLE(record_id uuid, record_revision bigint) LANGUAGE plpgsql VOLATILE STRICT SECURITY INVOKER SET search_path = pg_catalog"));
        assert!(sql.contains("ORDER BY membership.record_id FOR SHARE;"));
    }

    #[test]
    fn v058_runtime_privileges_skip_unreferenced_membership_source() {
        let registry = super::compile_membership_with_unreferenced_source();
        let mut v058_entities = registry.entities().clone();
        for entity_id in ["membership", "reserve"] {
            v058_entities
                .get_mut(entity_id)
                .unwrap()
                .membership
                .as_mut()
                .unwrap()
                .profiles
                .clear();
        }
        let table_privileges = |ddl: &super::DdlInventory, entity_id: &str| {
            ddl.tables
                .iter()
                .find(|table| table.entity_id == entity_id)
                .expect("compiled entity table")
                .runtime_privileges
                .clone()
        };
        let select_only = std::collections::BTreeSet::from([super::TablePrivilege::Select]);
        let empty = std::collections::BTreeSet::new();

        for entities in [registry.entities(), &v058_entities] {
            let historical = super::generate_ddl_with_locks(
                entities,
                registry.physical_names(),
                registry.actions(),
                &registry.access().mandate_checks,
                super::MembershipLocks::V058,
            );
            assert_eq!(table_privileges(&historical, "membership"), select_only);
            assert_eq!(table_privileges(&historical, "reserve"), empty);

            let current = super::generate_ddl_with_locks(
                entities,
                registry.physical_names(),
                registry.actions(),
                &registry.access().mandate_checks,
                super::MembershipLocks::Current,
            );
            assert_eq!(table_privileges(&current, "membership"), select_only);
            assert_eq!(table_privileges(&current, "reserve"), select_only);
        }
    }

    #[cfg(feature = "runtime")]
    #[test]
    fn an_added_required_column_carries_its_requiredness_in_a_separate_statement() {
        use crate::generated_ddl::{add_column_statement, set_column_not_null_statement};

        let registry = compile_spatial_registry();
        let entity = &registry.entities()["site"];
        let field = &entity.fields["code"];

        let add_column = add_column_statement(entity, field);
        assert_eq!(add_column.kind, DdlStatementKind::Column);
        assert!(add_column.sql.contains(" ADD COLUMN "));
        assert!(
            !add_column.sql.contains("NOT NULL"),
            "an added required column must accept NULL until the backfill commits"
        );

        let set_not_null =
            set_column_not_null_statement(entity, field).expect("requiredness is deferred");
        assert_eq!(set_not_null.kind, DdlStatementKind::Column);
        assert_eq!(
            set_not_null.sql,
            format!(
                "ALTER TABLE registry_data.\"{}\" ALTER COLUMN \"{}\" SET NOT NULL",
                entity.physical_table, field.physical_name
            )
        );
        assert_ne!(add_column.id, set_not_null.id);

        let create_table = registry
            .ddl()
            .statements
            .iter()
            .find(|statement| statement.id == "entity.site.table")
            .expect("compiled table DDL exists");
        assert!(
            create_table.sql.contains(&format!(
                "\"{}\" varchar(32) COLLATE pg_catalog.pg_c_utf8 NOT NULL",
                field.physical_name
            )),
            "a fresh database keeps the required column inline"
        );
    }

    #[test]
    fn generated_text_columns_use_the_cross_major_builtin_collation() {
        let registry = compile_spatial_registry();
        let entity = &registry.entities()["site"];
        let code = &entity.fields["code"];
        let create_table = registry
            .ddl()
            .statements
            .iter()
            .find(|statement| statement.id == "entity.site.table")
            .expect("compiled table DDL exists");

        assert!(
            create_table.sql.contains(&format!(
                "\"{}\" varchar(32) COLLATE pg_catalog.pg_c_utf8 NOT NULL",
                code.physical_name
            )),
            "authored string columns have an explicit stable collation: {}",
            create_table.sql
        );
        for generated in ["record_lifecycle", "active_package_revision"] {
            assert!(
                create_table.sql.contains(&format!(
                    "{generated} text COLLATE pg_catalog.pg_c_utf8 NOT NULL"
                )),
                "generated text columns have an explicit stable collation: {}",
                create_table.sql
            );
        }
    }

    #[test]
    fn immediate_action_policies_scale_linearly_with_effects() {
        fn action_policies(registry: &crate::CompiledRegistry) -> Vec<&super::DdlPolicy> {
            registry
                .ddl()
                .tables
                .iter()
                .flat_map(|table| &table.policies)
                .filter(|policy| policy.name.starts_with("registry_action_rls_"))
                .collect()
        }

        let narrow = compile_wide_action_registry(16);
        let wide = compile_wide_action_registry(128);
        let narrow = action_policies(&narrow);
        let wide = action_policies(&wide);
        assert_eq!(wide.len(), 2, "one SELECT and one UPDATE policy");
        assert_eq!(
            wide.iter()
                .map(|policy| policy.command)
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            wide.len(),
            "an action/entity/profile has at most one policy per command"
        );
        let narrow_text = narrow
            .iter()
            .map(|policy| format!("{policy:?}").len())
            .sum::<usize>();
        let wide_text = wide
            .iter()
            .map(|policy| format!("{policy:?}").len())
            .sum::<usize>();
        assert!(
            wide_text <= narrow_text * 9,
            "eight times as many effects stays linear: {narrow_text} -> {wide_text}"
        );
    }

    #[test]
    fn spatial_projection_helpers_are_deterministic_and_reversible() {
        let registry = compile_spatial_registry();
        let entity = &registry.entities()["site"];
        assert_eq!(
            spatial_projection_fields(entity)
                .into_iter()
                .collect::<Vec<_>>(),
            vec!["location"]
        );

        let statements = spatial_projection_statements(entity, "location");
        assert_eq!(statements.add_column.kind, DdlStatementKind::Column);
        assert!(statements
            .add_column
            .sql
            .contains("registry_spatial_ext.geometry(Point,4326)"));
        assert!(statements.add_column.sql.contains("GENERATED ALWAYS AS"));
        assert!(statements
            .add_column
            .sql
            .contains("registry_spatial_ext.ST_SetSRID"));
        assert!(statements
            .add_column
            .sql
            .contains("registry_spatial_ext.ST_MakePoint"));
        assert!(statements.create_index.sql.contains("USING gist"));
        assert!(statements.create_index.sql.contains("WHERE \"breg_spgeom_"));
        assert!(statements
            .drop_index
            .sql
            .starts_with("DROP INDEX IF EXISTS registry_data."));
        assert!(statements.drop_column.sql.contains("DROP COLUMN IF EXISTS"));

        let create_function = spatial_bbox_function_statement();
        assert_eq!(create_function.kind, DdlStatementKind::Function);
        assert!(create_function
            .sql
            .contains("RETURNS registry_spatial_ext.geometry"));
        assert!(create_function.sql.contains("SECURITY INVOKER"));
        assert!(create_function
            .sql
            .contains("registry_spatial_ext.ST_MakeEnvelope"));
        assert!(drop_spatial_bbox_function_statement()
            .sql
            .contains(&format!(
                "DROP FUNCTION IF EXISTS registry_context.{SPATIAL_BBOX_FUNCTION_NAME}()"
            )));
    }

    #[test]
    fn polygon_projection_uses_the_compiler_owned_structural_contract() {
        let registry = compile_polygon_registry();
        assert!(registry.ddl().requires_spatial_polygon_contract());
        assert!(registry
            .ddl()
            .functions
            .iter()
            .any(|function| function.name == SPATIAL_POLYGON_CONTRACT_FUNCTION_NAME));
        let entity = &registry.entities()["area"];
        let add = spatial_projection_statements(entity, "boundary").add_column;
        assert!(add.sql.contains("registry_context.valid_crs84_polygon("));
        let source_argument = format!(
            "{}, 6",
            quote_identifier(&entity.fields["boundary"].physical_name)
        );
        for argument in [
            &source_argument,
            "'100.000000'::numeric",
            "'10.000000'::numeric",
            "'110.000000'::numeric",
            "'20.000000'::numeric",
            ", 32",
        ] {
            assert!(
                add.sql.contains(argument),
                "missing {argument}: {}",
                add.sql
            );
        }
        assert!(add.sql.contains("pg_catalog.octet_length"));
        assert!(add.sql.contains("pg_catalog.octet_length"));
        assert!(add.sql.contains("registry_spatial_ext.ST_IsValid"));

        let helper = spatial_polygon_contract_statement();
        assert!(helper.sql.contains("LANGUAGE plpgsql IMMUTABLE STRICT"));
        assert!(helper.sql.contains("SECURITY INVOKER"));
        assert!(helper.sql.contains("SET search_path = pg_catalog"));
        assert!(helper.sql.contains("pg_catalog.trunc"));
        assert!(helper.sql.contains("> 180"));
        assert!(drop_spatial_polygon_contract_statement()
            .sql
            .contains("DROP FUNCTION IF EXISTS registry_context.valid_crs84_polygon(jsonb, integer, numeric, numeric, numeric, numeric, integer)"));

        assert!(!compile_spatial_registry()
            .ddl()
            .requires_spatial_polygon_contract());
    }

    fn compile_polygon_registry() -> crate::CompiledRegistry {
        let project = parse_project_json(
            br#"{
              "apiVersion":"id.registrystack.org/formats/breg/project/v1",
              "kind":"BRegProject",
              "project":{"id":"polygon-ddl","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://polygon-ddl.example.test"},
              "datasets":{"test-dataset": {}}, "recordTypes":{"area": {"primaryDataset":"test-dataset","route":"areas","mutationMode":"mutable","classification":"internal",
                "fields":[
                  {"id":"boundary","type":"crs84-polygon","precision":6,"maximumPositions":32,"bbox":{"west":"100.000000","south":"10.000000","east":"110.000000","north":"20.000000"},"required":true,"classification":"internal"}
                ],
                "geojson":{"geometryField":"boundary"}
              }}
            }"#,
        )
        .expect("polygon DDL project parses");
        compile_project(&project, &[], CompileProfile::Authoring)
            .expect("polygon DDL project compiles")
    }

    fn compile_spatial_registry() -> crate::CompiledRegistry {
        let project = parse_project_json(
            br#"{
              "apiVersion":"id.registrystack.org/formats/breg/project/v1",
              "kind":"BRegProject",
              "project":{"id":"spatial-ddl","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://spatial-ddl.example.test"},
              "datasets":{"test-dataset": {}}, "recordTypes":{"site": {"primaryDataset":"test-dataset","route":"sites","mutationMode":"mutable","classification":"internal",
                "fields":[
                  {"id":"code","type":"string","maximumLength":32,"required":true,"classification":"internal"},
                  {"id":"location","type":"crs84-point","precision":6,"required":true,"classification":"internal"}
                ],
                "geojson":{"geometryField":"location"}
              }},
              "accessProfiles":{"map-reader": {"default":true,"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{"records":[{
                  "recordType":"site","operations":["get","list"],"readableFields":["code","location"],
                  "spatialQueries":{"bbox":{"maximumLongitudeSpanDegrees":0.25,"maximumLatitudeSpanDegrees":1.5}},
                  "rowBoundaries": "unrestricted"
                }]}
              }}
            }"#,
        )
        .expect("spatial source parses");
        compile_project(&project, &[], CompileProfile::Authoring).expect("spatial project compiles")
    }

    fn compile_wide_action_registry(effect_count: usize) -> crate::CompiledRegistry {
        let fields = (1..=effect_count)
            .map(|index| {
                json!({
                    "id": format!("flag-{index}"),
                    "type": "boolean",
                    "required": true,
                    "classification": "restricted"
                })
            })
            .collect::<Vec<_>>();
        let mut record_fields = vec![json!({
            "id": "jurisdiction",
            "type": "string",
            "maximumLength": 64,
            "required": true,
            "classification": "restricted"
        })];
        record_fields.extend(fields.clone());
        let mut inputs = vec![json!({
            "id": "record",
            "type": "reference",
            "target": "wide-record",
            "required": true,
            "classification": "restricted"
        })];
        inputs.extend(fields);
        let effects = (1..=effect_count)
            .map(|index| {
                json!({
                    "id": format!("patch-{index}"),
                    "target": {"fromInput": "record"},
                    "operation": "patch",
                    "set": {format!("flag-{index}"): {"fromInput": format!("flag-{index}")}}
                })
            })
            .collect::<Vec<_>>();
        let project = json!({
            "apiVersion": "id.registrystack.org/formats/breg/project/v1",
            "kind": "BRegProject",
            "project": {
                "id": "wide-action-ddl",
                "version": "1",
                "defaultLanguage": "en",
                "canonicalBaseIri": "https://wide-action-ddl.example.test"
            },
            "datasets": {"test-dataset": {}},
            "recordTypes": {"wide-record": {
                "primaryDataset": "test-dataset",
                "route": "wide-records",
                "mutationMode": "mutable",
                "fields": record_fields
            }},
            "actions": {"patch-wide": {
                "execution": {"mode": "immediate"},
                "inputs": inputs,
                "plan": {"type": "fixed", "effects": effects}
            }},
            "accessProfiles": {"wide-runner": {
                "default": true,
                "principalClaim": "principal",
                "requiredScopes": ["registry:wide:patch"],
                "requiredPurposes": ["wide-patch"],
                "permissions": {"actions": [{
                    "action": "patch-wide",
                    "operations": ["invoke"],
                    "targets": [{
                        "recordType": "wide-record",
                        "rowBoundaries": [{
                            "field": "jurisdiction",
                            "claim": "jurisdiction",
                            "operator": "equals"
                        }]
                    }],
                    "results": (1..=effect_count)
                        .map(|index| format!("patch-{index}"))
                        .collect::<Vec<_>>()
                }]}
            }}
        });
        let bytes = serde_json::to_vec(&project).expect("wide action source serializes");
        let project = parse_project_json(&bytes).expect("wide action source parses");
        compile_project(&project, &[], CompileProfile::Authoring)
            .expect("wide action source compiles")
    }
}
